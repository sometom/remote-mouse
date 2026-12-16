package com.example.server

import android.util.Base64
import com.example.security.ControllerSession
import com.example.security.PinCheckResult
import com.example.security.SecurityManager
import com.example.security.TlsMaterial
import com.example.service.SystemActionDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLServerSocket

class EmbeddedTlsServer(
    private val wifiIp: String,
    private val port: Int,
    private val tlsMaterial: TlsMaterial,
    private val securityManager: SecurityManager,
    private val dispatcher: SystemActionDispatcher
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val openSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val sessionSockets = ConcurrentHashMap<String, MutableSet<Socket>>()

    @Volatile
    private var serverSocket: SSLServerSocket? = null

    @Volatile
    private var running = false

    fun start() {
        if (running) return
        val ss = (tlsMaterial.serverSocketFactory.createServerSocket() as SSLServerSocket).apply {
            reuseAddress = true
            bind(InetSocketAddress(InetAddress.getByName(wifiIp), port), 50)
        }
        serverSocket = ss
        running = true

        scope.launch {
            while (running) {
                val client = try {
                    ss.accept()
                } catch (_: Exception) {
                    break
                }
                openSockets.add(client)
                scope.launch {
                    try {
                        client.soTimeout = 30_000
                        handleClient(client)
                    } catch (e: Exception) {
                        if (running) e.printStackTrace()
                    } finally {
                        openSockets.remove(client)
                        try {
                            client.close()
                        } catch (_: Exception) {
                        }
                    }
                }
            }
        }
    }

    fun stop() {
        running = false
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        val sockets = openSockets.toList()
        openSockets.clear()
        sessionSockets.clear()
        for (s in sockets) {
            try {
                s.close()
            } catch (_: Exception) {
            }
        }
        scope.cancel()
    }

    fun closeConnectionsForSession(sessionId: String) {
        val sockets = sessionSockets.remove(sessionId)?.toList() ?: return
        for (s in sockets) {
            try {
                s.close()
            } catch (_: Exception) {
            }
        }
    }

    private suspend fun handleClient(socket: Socket) {
        val input = BufferedInputStream(socket.getInputStream(), 8192)
        val output = socket.getOutputStream()
        val remoteIp = (socket.remoteSocketAddress as? InetSocketAddress)?.address?.hostAddress ?: "unknown"

        val req = readHttpRequest(input) ?: return
        val host = req.headers["host"]
        val origin = req.headers["origin"]
        val isPostOrUpgrade = req.method == "POST" || req.headers["upgrade"].equals("websocket", ignoreCase = true)

        if (!securityManager.isSameOriginRequest(host, origin, wifiIp, port, requireOrigin = isPostOrUpgrade)) {
            writeHttpResponse(
                output,
                403,
                "Forbidden",
                "application/json",
                """{"ok":false,"error":"origin_mismatch"}"""
            )
            return
        }

        val session = securityManager.findSessionByCookieHeader(req.headers["cookie"])

        if (req.path == "/ws" && req.headers["upgrade"].equals("websocket", ignoreCase = true)) {
            if (session == null) {
                writeHttpResponse(output, 401, "Unauthorized", "text/plain", "Unauthorized")
                return
            }
            val wsKey = req.headers["sec-websocket-key"]
            if (wsKey.isNullOrBlank()) {
                writeHttpResponse(output, 400, "Bad Request", "text/plain", "Missing Sec-WebSocket-Key")
                return
            }
            handleWebSocketSession(socket, input, output, wsKey, session)
            return
        }

        when {
            req.method == "GET" && req.path == "/" -> {
                val html = WebRemoteHtml.render(
                    authenticated = session != null,
                    controllerLabel = session?.browserName ?: ""
                )
                writeHttpResponse(
                    output,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    html,
                    extraHeaders = listOf(
                        "Cache-Control: no-store",
                        "X-Content-Type-Options: nosniff",
                        "Content-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self' wss://$wifiIp:$port https://$wifiIp:$port"
                    )
                )
            }

            req.method == "GET" && req.path == "/api/status" -> {
                if (session == null) {
                    writeHttpResponse(output, 401, "Unauthorized", "application/json", """{"ok":false}""")
                } else {
                    val body = JSONObject()
                        .put("ok", true)
                        .put("controller", session.browserName)
                        .toString()
                    writeHttpResponse(output, 200, "OK", "application/json", body)
                }
            }

            req.method == "POST" && req.path == "/api/pair" -> {
                handlePairRequest(req, remoteIp, output)
            }

            req.method == "POST" && req.path == "/api/input" -> {
                if (session == null) {
                    writeHttpResponse(output, 401, "Unauthorized", "application/json", """{"ok":false,"error":"unauthorized"}""")
                    return
                }
                val json = runCatching { JSONObject(req.body) }.getOrNull()
                if (json == null) {
                    writeHttpResponse(output, 400, "Bad Request", "application/json", """{"ok":false,"error":"bad_json"}""")
                    return
                }
                val result = processCommand(session, json)
                when (result) {
                    CommandOutcome.OK -> writeHttpResponse(output, 200, "OK", "application/json", """{"ok":true}""")
                    CommandOutcome.BUSY -> writeHttpResponse(output, 423, "Locked", "application/json", """{"ok":false,"error":"busy"}""")
                    CommandOutcome.BAD -> writeHttpResponse(output, 400, "Bad Request", "application/json", """{"ok":false,"error":"invalid_cmd"}""")
                }
            }

            req.method == "POST" && req.path == "/api/logout" -> {
                if (session != null) {
                    securityManager.revokeSessionById(session.id)
                }
                writeHttpResponse(
                    output,
                    200,
                    "OK",
                    "application/json",
                    """{"ok":true}""",
                    extraHeaders = listOf("Set-Cookie: ${securityManager.buildClearCookieHeader()}")
                )
            }

            else -> {
                writeHttpResponse(output, 404, "Not Found", "text/plain", "Not Found")
            }
        }
    }

    private suspend fun handlePairRequest(req: HttpRequest, remoteIp: String, output: OutputStream) {
        val json = runCatching { JSONObject(req.body) }.getOrNull()
        val pin = json?.optString("pin", "") ?: ""
        when (val check = securityManager.verifyPin(pin)) {
            is PinCheckResult.LockedOut -> {
                val body = JSONObject()
                    .put("ok", false)
                    .put("error", "locked")
                    .put("retryAfter", check.retryAfterSeconds)
                    .toString()
                writeHttpResponse(output, 429, "Too Many Requests", "application/json", body)
            }

            is PinCheckResult.Invalid -> {
                val body = JSONObject()
                    .put("ok", false)
                    .put("error", "invalid_pin")
                    .put("remaining", check.remainingAttempts)
                    .toString()
                writeHttpResponse(output, 401, "Unauthorized", "application/json", body)
            }

            is PinCheckResult.Valid -> {
                val ua = req.headers["user-agent"] ?: "Unknown Browser"
                val pending = securityManager.createPendingPairing(remoteIp, ua)
                val approved = withTimeoutOrNull(60_000L) {
                    pending.decision.await()
                }
                if (approved == null) {
                    securityManager.cancelPendingPairing(pending.requestId)
                    securityManager.rotatePin()
                }
                if (approved == true) {
                    val active = securityManager.getActiveSessions().firstOrNull {
                        it.ip == remoteIp && it.userAgent == pending.userAgent
                    }
                    if (active != null) {
                        val body = JSONObject()
                            .put("ok", true)
                            .put("controller", active.browserName)
                            .toString()
                        writeHttpResponse(
                            output,
                            200,
                            "OK",
                            "application/json",
                            body,
                            extraHeaders = listOf("Set-Cookie: ${securityManager.buildSessionCookieHeader(active.token)}")
                        )
                    } else {
                        writeHttpResponse(output, 403, "Forbidden", "application/json", """{"ok":false,"error":"revoked"}""")
                    }
                } else {
                    writeHttpResponse(output, 403, "Forbidden", "application/json", """{"ok":false,"error":"denied"}""")
                }
            }
        }
    }

    private fun handleWebSocketSession(
        socket: Socket,
        input: InputStream,
        output: OutputStream,
        wsKey: String,
        session: ControllerSession
    ) {
        val acceptRaw = (wsKey.trim() + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII)
        val acceptHash = MessageDigest.getInstance("SHA-1").digest(acceptRaw)
        val acceptB64 = Base64.encodeToString(acceptHash, Base64.NO_WRAP)

        val handshake = buildString {
            append("HTTP/1.1 101 Switching Protocols\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Accept: ").append(acceptB64).append("\r\n\r\n")
        }
        output.write(handshake.toByteArray(StandardCharsets.US_ASCII))
        output.flush()

        // Longer read timeout for idle WebSocket connection
        socket.soTimeout = 0
        val set = sessionSockets.computeIfAbsent(session.id) { ConcurrentHashMap.newKeySet() }
        set.add(socket)
        val dis = DataInputStream(input)

        try {
            while (running) {
                // Check whether session is still active before processing next frame
                if (securityManager.getActiveSessions().none { it.id == session.id }) {
                    sendWsFrame(output, 0x8, byteArrayOf(0x03, 0xF0.toByte())) // 1008 Policy Violation
                    break
                }

                val b0: Int
                val b1: Int
                try {
                    b0 = dis.readUnsignedByte()
                    b1 = dis.readUnsignedByte()
                } catch (_: EOFException) {
                    break
                }

                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                var payloadLen = (b1 and 0x7F).toLong()
                if (payloadLen == 126L) {
                    payloadLen = dis.readUnsignedShort().toLong()
                } else if (payloadLen == 127L) {
                    payloadLen = dis.readLong()
                }

                if (payloadLen < 0 || payloadLen > 65_536L) {
                    sendWsFrame(output, 0x8, byteArrayOf(0x03, 0xF1.toByte())) // 1009 Too Big
                    break
                }

                val maskKey = if (masked) ByteArray(4).also { dis.readFully(it) } else null
                val payload = ByteArray(payloadLen.toInt())
                if (payload.isNotEmpty()) {
                    dis.readFully(payload)
                }
                if (maskKey != null) {
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor maskKey[i % 4].toInt()).toByte()
                    }
                }

                when (opcode) {
                    0x8 -> { // Close
                        sendWsFrame(output, 0x8, ByteArray(0))
                        break
                    }
                    0x9 -> { // Ping -> Pong
                        sendWsFrame(output, 0xA, payload)
                    }
                    0xA -> { // Pong
                    }
                    0x1 -> { // Text frame
                        if (securityManager.getActiveSessions().none { it.id == session.id }) {
                            sendWsFrame(output, 0x8, byteArrayOf(0x03, 0xF0.toByte()))
                            break
                        }
                        val text = String(payload, StandardCharsets.UTF_8)
                        val json = runCatching { JSONObject(text) }.getOrNull() ?: continue
                        val outcome = processCommand(session, json)
                        if (outcome == CommandOutcome.BUSY) {
                            sendWsFrame(output, 0x1, """{"type":"busy"}""".toByteArray(StandardCharsets.UTF_8))
                        } else if (outcome == CommandOutcome.OK) {
                            sendWsFrame(output, 0x1, """{"type":"ack"}""".toByteArray(StandardCharsets.UTF_8))
                        }
                    }
                }
            }
        } finally {
            set.remove(socket)
        }
    }

    private enum class CommandOutcome { OK, BUSY, BAD }

    private fun processCommand(session: ControllerSession, json: JSONObject): CommandOutcome {
        val type = json.optString("type", "")
        if (type.isEmpty()) return CommandOutcome.BAD
        securityManager.touchSession(session)

        val requiresInputLock = type in setOf("move", "tap", "drag_start", "drag_move", "drag_end", "scroll")
        if (requiresInputLock && !securityManager.tryAcquireInputLock(session.id, type)) {
            return CommandOutcome.BUSY
        }
        return if (dispatcher.dispatchCommand(json)) CommandOutcome.OK else CommandOutcome.BAD
    }

    private fun sendWsFrame(output: OutputStream, opcode: Int, payload: ByteArray) {
        synchronized(output) {
            output.write(0x80 or (opcode and 0x0F))
            val len = payload.size
            when {
                len < 126 -> output.write(len)
                len <= 65_535 -> {
                    output.write(126)
                    output.write((len ushr 8) and 0xFF)
                    output.write(len and 0xFF)
                }
                else -> {
                    output.write(127)
                    for (shift in 56 downTo 0 step 8) {
                        output.write(((len.toLong() ushr shift) and 0xFF).toInt())
                    }
                }
            }
            if (len > 0) output.write(payload)
            output.flush()
        }
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: String
    )

    private fun readHttpRequest(input: BufferedInputStream): HttpRequest? {
        val headerBytes = ByteArrayOutputStream()
        var prev3 = 0
        var prev2 = 0
        var prev1 = 0
        var total = 0
        while (total < 16_384) {
            val b = input.read()
            if (b < 0) return null
            headerBytes.write(b)
            total++
            if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
        }
        val headerText = String(headerBytes.toByteArray(), StandardCharsets.US_ASCII)
        val lines = headerText.split("\r\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null

        val parts = lines[0].split(" ")
        if (parts.size < 2) return null
        val method = parts[0].uppercase(Locale.US)
        val rawPath = parts[1].substringBefore('?')

        val headers = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val colon = lines[i].indexOf(':')
            if (colon > 0) {
                val k = lines[i].substring(0, colon).trim().lowercase(Locale.US)
                val v = lines[i].substring(colon + 1).trim()
                headers[k] = v
            }
        }

        val contentLength = headers["content-length"]?.toIntOrNull()?.coerceIn(0, 32_768) ?: 0
        val body = if (contentLength > 0) {
            val buf = ByteArray(contentLength)
            DataInputStream(input).readFully(buf)
            String(buf, StandardCharsets.UTF_8)
        } else {
            ""
        }
        return HttpRequest(method, rawPath, headers, body)
    }

    private fun writeHttpResponse(
        output: OutputStream,
        code: Int,
        reason: String,
        contentType: String,
        body: String,
        extraHeaders: List<String> = emptyList()
    ) {
        val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n")
        sb.append("Content-Type: ").append(contentType).append("\r\n")
        sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
        sb.append("Connection: close\r\n")
        for (h in extraHeaders) {
            sb.append(h).append("\r\n")
        }
        sb.append("\r\n")
        output.write(sb.toString().toByteArray(StandardCharsets.US_ASCII))
        output.write(bodyBytes)
        output.flush()
    }
}
