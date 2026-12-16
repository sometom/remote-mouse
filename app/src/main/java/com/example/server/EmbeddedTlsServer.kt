package com.example.server

import android.util.Log
import com.example.security.ControllerSession
import com.example.security.PinCheckResult
import com.example.security.SecurityManager
import com.example.security.TlsMaterial
import com.example.service.SystemActionDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

class EmbeddedTlsServer(
    private val wifiIp: String,
    private val port: Int,
    private val tlsMaterial: TlsMaterial,
    private val securityManager: SecurityManager,
    private val dispatcher: SystemActionDispatcher
) {
    companion object {
        private const val WS_MAGIC_GUID = "258EAFA5-E914-47D9-95AB-C5AB0DC85B11"
        private const val MAX_HEADER_BYTES = 16 * 1024
        private const val MAX_BODY_BYTES = 16 * 1024
        private const val MAX_WS_PAYLOAD_BYTES = 64 * 1024
        private const val HTTP_READ_TIMEOUT_MS = 15_000
    }

    private val running = AtomicBoolean(false)
    private var serverSocket: SSLServerSocket? = null
    private var acceptThread: Thread? = null
    private val workerPool: ExecutorService = Executors.newCachedThreadPool()
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val sessionSockets = ConcurrentHashMap<String, MutableSet<Socket>>()

    fun start() {
        if (!running.compareAndSet(false, true)) return

        val bindAddr = InetAddress.getByName(wifiIp)
        val ss = tlsMaterial.serverSocketFactory.createServerSocket(port, 32, bindAddr) as SSLServerSocket
        ss.reuseAddress = true
        val supported = ss.supportedProtocols
        val preferred = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
        if (preferred.isNotEmpty()) {
            ss.enabledProtocols = preferred.toTypedArray()
        }
        serverSocket = ss

        val thread = Thread({
            while (running.get()) {
                val client = try {
                    ss.accept()
                } catch (_: Exception) {
                    break
                }
                activeSockets.add(client)
                workerPool.execute {
                    handleConnection(client)
                }
            }
        }, "SimpleRemoteHost-Accept")
        thread.isDaemon = true
        acceptThread = thread
        thread.start()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        runCatching { serverSocket?.close() }
        serverSocket = null
        sessionSockets.clear()
        for (sock in activeSockets.toList()) {
            runCatching { sock.close() }
        }
        activeSockets.clear()
        workerPool.shutdownNow()
    }

    fun closeConnectionsForSession(sessionId: String) {
        val sockets = sessionSockets.remove(sessionId)?.toList() ?: return
        for (sock in sockets) {
            runCatching { sock.close() }
        }
    }

    private fun handleConnection(socket: Socket) {
        var sessionIdForWs: String? = null
        try {
            socket.soTimeout = HTTP_READ_TIMEOUT_MS
            (socket as? SSLSocket)?.startHandshake()
            val inp = BufferedInputStream(socket.getInputStream())
            val out = socket.getOutputStream()

            val request = readHttpRequest(inp) ?: return
            val remoteIp = socket.inetAddress?.hostAddress ?: "unknown"
            val hostHeader = request.headers["host"]
            val originHeader = request.headers["origin"]
            val isWsUpgrade = request.headers["upgrade"]?.equals("websocket", ignoreCase = true) == true
            val isPostOrWs = request.method == "POST" || isWsUpgrade

            if (!securityManager.isSameOriginRequest(
                    hostHeader = hostHeader,
                    originHeader = originHeader,
                    expectedIp = wifiIp,
                    port = port,
                    requireOrigin = isPostOrWs
                )
            ) {
                writeJsonResponse(out, 403, "Forbidden", """{"ok":false,"error":"origin_mismatch"}""")
                return
            }

            if (request.method == "GET" && request.path == "/ws" && isWsUpgrade) {
                val session = securityManager.findSessionByCookieHeader(request.headers["cookie"])
                if (session == null) {
                    writeJsonResponse(out, 401, "Unauthorized", """{"ok":false,"error":"unauthorized"}""")
                    return
                }
                val wsKey = request.headers["sec-websocket-key"]?.trim()
                if (wsKey.isNullOrEmpty()) {
                    writeJsonResponse(out, 400, "Bad Request", """{"ok":false,"error":"missing_ws_key"}""")
                    return
                }

                val accept = computeWsAccept(wsKey)
                val handshakeResp = buildString {
                    append("HTTP/1.1 101 Switching Protocols\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Accept: ").append(accept).append("\r\n\r\n")
                }
                out.write(handshakeResp.toByteArray(StandardCharsets.US_ASCII))
                out.flush()

                socket.soTimeout = 0
                sessionIdForWs = session.id
                sessionSockets.computeIfAbsent(session.id) { ConcurrentHashMap.newKeySet() }.add(socket)
                runWebSocketLoop(socket, inp, out, session)
                return
            }

            when {
                request.method == "GET" && request.path == "/" -> {
                    val session = securityManager.findSessionByCookieHeader(request.headers["cookie"])
                    val html = WebRemoteHtml.render(
                        authenticated = session != null,
                        controllerLabel = session?.browserName ?: ""
                    )
                    val extraHeaders = listOf(
                        "Cache-Control: no-store",
                        "X-Content-Type-Options: nosniff",
                        "Content-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self' wss://$wifiIp:$port https://$wifiIp:$port"
                    )
                    writeResponse(out, 200, "OK", "text/html; charset=utf-8", html.toByteArray(StandardCharsets.UTF_8), extraHeaders)
                }

                request.method == "GET" && request.path == "/api/status" -> {
                    val session = securityManager.findSessionByCookieHeader(request.headers["cookie"])
                    if (session == null) {
                        writeJsonResponse(out, 401, "Unauthorized", """{"ok":false}""")
                    } else {
                        val body = JSONObject()
                            .put("ok", true)
                            .put("controller", session.browserName)
                            .toString()
                        writeJsonResponse(out, 200, "OK", body)
                    }
                }

                request.method == "POST" && request.path == "/api/pair" -> {
                    handlePair(request, remoteIp, out)
                }

                request.method == "POST" && request.path == "/api/input" -> {
                    val session = securityManager.findSessionByCookieHeader(request.headers["cookie"])
                    if (session == null) {
                        writeJsonResponse(out, 401, "Unauthorized", """{"ok":false,"error":"unauthorized"}""")
                        return
                    }
                    val json = runCatching { JSONObject(request.bodyText) }.getOrNull()
                    if (json == null) {
                        writeJsonResponse(out, 400, "Bad Request", """{"ok":false,"error":"bad_json"}""")
                        return
                    }
                    when (processCommand(session, json)) {
                        CommandOutcome.OK -> writeJsonResponse(out, 200, "OK", """{"ok":true}""")
                        CommandOutcome.BUSY -> writeJsonResponse(out, 423, "Locked", """{"ok":false,"error":"busy"}""")
                        CommandOutcome.BAD -> writeJsonResponse(out, 400, "Bad Request", """{"ok":false,"error":"invalid_cmd"}""")
                    }
                }

                request.method == "POST" && request.path == "/api/logout" -> {
                    val session = securityManager.findSessionByCookieHeader(request.headers["cookie"])
                    if (session != null) {
                        securityManager.revokeSessionById(session.id)
                        closeConnectionsForSession(session.id)
                    }
                    writeJsonResponse(
                        out,
                        200,
                        "OK",
                        """{"ok":true}""",
                        listOf("Set-Cookie: ${securityManager.buildClearCookieHeader()}")
                    )
                }

                else -> {
                    writeJsonResponse(out, 404, "Not Found", """{"ok":false,"error":"not_found"}""")
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                Log.w("EmbeddedTlsServer", "Connection error: ${e.javaClass.simpleName}: ${e.message}")
            }
        } finally {
            if (sessionIdForWs != null) {
                sessionSockets[sessionIdForWs]?.remove(socket)
            }
            activeSockets.remove(socket)
            runCatching { socket.close() }
        }
    }

    private fun handlePair(request: HttpRequest, remoteIp: String, out: OutputStream) {
        val json = runCatching { JSONObject(request.bodyText) }.getOrNull()
        val pin = json?.optString("pin", "") ?: ""
        val userAgent = request.headers["user-agent"] ?: "Unknown Browser"

        when (val check = securityManager.verifyPin(pin)) {
            is PinCheckResult.LockedOut -> {
                val resp = JSONObject()
                    .put("ok", false)
                    .put("error", "locked")
                    .put("retryAfter", check.retryAfterSeconds)
                    .toString()
                writeJsonResponse(out, 429, "Too Many Requests", resp)
            }

            is PinCheckResult.Invalid -> {
                val resp = JSONObject()
                    .put("ok", false)
                    .put("error", "invalid_pin")
                    .put("remaining", check.remainingAttempts)
                    .toString()
                writeJsonResponse(out, 401, "Unauthorized", resp)
            }

            is PinCheckResult.Valid -> {
                val pending = securityManager.createPendingPairing(remoteIp, userAgent)
                val approved = runBlocking {
                    withTimeoutOrNull(60_000L) {
                        pending.decision.await()
                    }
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
                        val resp = JSONObject()
                            .put("ok", true)
                            .put("controller", active.browserName)
                            .toString()
                        writeJsonResponse(
                            out,
                            200,
                            "OK",
                            resp,
                            listOf("Set-Cookie: ${securityManager.buildSessionCookieHeader(active.token)}")
                        )
                    } else {
                        writeJsonResponse(out, 403, "Forbidden", """{"ok":false,"error":"revoked"}""")
                    }
                } else {
                    writeJsonResponse(out, 403, "Forbidden", """{"ok":false,"error":"denied"}""")
                }
            }
        }
    }

    private fun runWebSocketLoop(
        socket: Socket,
        inp: BufferedInputStream,
        out: OutputStream,
        session: ControllerSession
    ) {
        val dis = DataInputStream(inp)
        val writeLock = Any()

        while (running.get() && !socket.isClosed) {
            val b0 = try {
                dis.readUnsignedByte()
            } catch (_: EOFException) {
                break
            }
            val b1 = try {
                dis.readUnsignedByte()
            } catch (_: EOFException) {
                break
            }

            if (securityManager.getActiveSessions().none { it.id == session.id }) {
                sendWsFrame(out, writeLock, 0x8, byteArrayOf(0x03, 0xF0.toByte()))
                break
            }

            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            if (!masked) {
                // RFC 6455 requires client-to-server frames to be masked
                sendWsFrame(out, writeLock, 0x8, byteArrayOf(0x03, 0xEA.toByte()))
                break
            }

            var len = b1 and 0x7F
            if (len == 126) {
                len = dis.readUnsignedShort()
            } else if (len == 127) {
                val len64 = dis.readLong()
                if (len64 < 0 || len64 > MAX_WS_PAYLOAD_BYTES) {
                    sendWsFrame(out, writeLock, 0x8, byteArrayOf(0x03, 0xF1.toByte()))
                    break
                }
                len = len64.toInt()
            }
            if (len > MAX_WS_PAYLOAD_BYTES) {
                sendWsFrame(out, writeLock, 0x8, byteArrayOf(0x03, 0xF1.toByte()))
                break
            }

            val maskKey = ByteArray(4)
            dis.readFully(maskKey)
            val payload = ByteArray(len)
            dis.readFully(payload)
            for (i in 0 until len) {
                payload[i] = (payload[i].toInt() xor maskKey[i % 4].toInt()).toByte()
            }

            when (opcode) {
                0x8 -> { // Close
                    val closePayload = if (payload.size >= 2) payload.copyOfRange(0, 2) else ByteArray(0)
                    sendWsFrame(out, writeLock, 0x8, closePayload)
                    break
                }
                0x9 -> { // Ping -> Pong
                    sendWsFrame(out, writeLock, 0xA, payload)
                }
                0xA -> { // Pong -> ignore
                }
                0x1 -> { // Text
                    val text = String(payload, StandardCharsets.UTF_8)
                    val json = runCatching { JSONObject(text) }.getOrNull() ?: continue
                    when (processCommand(session, json)) {
                        CommandOutcome.OK -> sendWsFrame(out, writeLock, 0x1, """{"type":"ack"}""".toByteArray(StandardCharsets.UTF_8))
                        CommandOutcome.BUSY -> sendWsFrame(out, writeLock, 0x1, """{"type":"busy"}""".toByteArray(StandardCharsets.UTF_8))
                        CommandOutcome.BAD -> {}
                    }
                }
            }
        }
    }

    private fun sendWsFrame(out: OutputStream, writeLock: Any, opcode: Int, payload: ByteArray) {
        synchronized(writeLock) {
            out.write(0x80 or (opcode and 0x0F))
            val len = payload.size
            when {
                len < 126 -> out.write(len)
                len < 65536 -> {
                    out.write(126)
                    out.write((len ushr 8) and 0xFF)
                    out.write(len and 0xFF)
                }
                else -> {
                    out.write(127)
                    for (shift in 56 downTo 0 step 8) {
                        out.write(((len.toLong() ushr shift) and 0xFFL).toInt())
                    }
                }
            }
            if (payload.isNotEmpty()) {
                out.write(payload)
            }
            out.flush()
        }
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val bodyText: String
    )

    private fun readHttpRequest(inp: BufferedInputStream): HttpRequest? {
        val headerBuf = ByteArrayOutputStream()
        var matched = 0
        while (headerBuf.size() < MAX_HEADER_BYTES) {
            val b = inp.read()
            if (b < 0) return null
            headerBuf.write(b)
            matched = when {
                b == '\r'.code && (matched == 0 || matched == 2) -> matched + 1
                b == '\n'.code && (matched == 1 || matched == 3) -> matched + 1
                b == '\r'.code -> 1
                else -> 0
            }
            if (matched == 4) break
        }
        if (matched != 4) return null

        val rawHeaders = String(headerBuf.toByteArray(), StandardCharsets.US_ASCII)
        val lines = rawHeaders.split("\r\n")
        val requestLine = lines.firstOrNull() ?: return null
        val parts = requestLine.split(" ")
        if (parts.size < 2) return null
        val method = parts[0].uppercase()
        val rawTarget = parts[1]
        val path = rawTarget.substringBefore('?')

        val headers = HashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon > 0) {
                val name = line.substring(0, colon).trim().lowercase()
                val value = line.substring(colon + 1).trim()
                headers[name] = value
            }
        }

        val contentLength = headers["content-length"]?.toIntOrNull()?.coerceIn(0, MAX_BODY_BYTES) ?: 0
        val bodyText = if (contentLength > 0) {
            val bodyBytes = ByteArray(contentLength)
            DataInputStream(inp).readFully(bodyBytes)
            String(bodyBytes, StandardCharsets.UTF_8)
        } else {
            ""
        }

        return HttpRequest(method, path, headers, bodyText)
    }

    private fun writeJsonResponse(
        out: OutputStream,
        status: Int,
        reason: String,
        jsonBody: String,
        extraHeaders: List<String> = emptyList()
    ) {
        writeResponse(
            out = out,
            status = status,
            reason = reason,
            contentType = "application/json; charset=utf-8",
            body = jsonBody.toByteArray(StandardCharsets.UTF_8),
            extraHeaders = extraHeaders
        )
    }

    private fun writeResponse(
        out: OutputStream,
        status: Int,
        reason: String,
        contentType: String,
        body: ByteArray,
        extraHeaders: List<String> = emptyList()
    ) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n")
        sb.append("Content-Type: ").append(contentType).append("\r\n")
        sb.append("Content-Length: ").append(body.size).append("\r\n")
        sb.append("Connection: close\r\n")
        for (h in extraHeaders) {
            sb.append(h).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.US_ASCII))
        out.write(body)
        out.flush()
    }

    private fun computeWsAccept(clientKey: String): String {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((clientKey + WS_MAGIC_GUID).toByteArray(StandardCharsets.US_ASCII))
        return encodeBase64(digest)
    }

    private fun encodeBase64(bytes: ByteArray): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val out = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i].toInt() and 0xFF
            val b1 = if (i + 1 < bytes.size) bytes[i + 1].toInt() and 0xFF else 0
            val b2 = if (i + 2 < bytes.size) bytes[i + 2].toInt() and 0xFF else 0
            val triplet = (b0 shl 16) or (b1 shl 8) or b2

            out.append(alphabet[(triplet ushr 18) and 0x3F])
            out.append(alphabet[(triplet ushr 12) and 0x3F])
            out.append(if (i + 1 < bytes.size) alphabet[(triplet ushr 6) and 0x3F] else '=')
            out.append(if (i + 2 < bytes.size) alphabet[triplet and 0x3F] else '=')
            i += 3
        }
        return out.toString()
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
}
