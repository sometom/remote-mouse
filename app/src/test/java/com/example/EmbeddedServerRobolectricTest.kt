package com.example

import android.content.Context
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import com.example.security.SecurityManager
import com.example.security.TlsCertificateManager
import com.example.security.TlsMaterial
import com.example.server.EmbeddedTlsServer
import com.example.service.SystemActionDispatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class EmbeddedServerRobolectricTest {

    private fun buildTestSslContext(ip: String): Pair<TlsMaterial, SSLContext> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val cert = TlsCertificateManager.buildSelfSignedSanCert(ip, kp)

        val km = object : X509ExtendedKeyManager() {
            override fun getClientAliases(k: String?, i: Array<out java.security.Principal>?) = null
            override fun chooseClientAlias(k: Array<out String>?, i: Array<out java.security.Principal>?, s: Socket?) = null
            override fun getServerAliases(k: String?, i: Array<out java.security.Principal>?) = arrayOf("t")
            override fun chooseServerAlias(k: String?, i: Array<out java.security.Principal>?, s: Socket?) = "t"
            override fun getCertificateChain(alias: String?): Array<X509Certificate>? = arrayOf(cert)
            override fun getPrivateKey(alias: String?): PrivateKey? = kp.private
        }
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(cert)
        }
        val serverCtx = SSLContext.getInstance("TLS").apply { init(arrayOf(km), null, SecureRandom()) }
        val clientCtx = SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(trustAll), SecureRandom()) }

        val fullFp = TlsCertificateManager.computeSha256Fingerprint(cert.encoded)
        val material = TlsMaterial(
            sslContext = serverCtx,
            serverSocketFactory = serverCtx.serverSocketFactory,
            sha256ShortFingerprint = fullFp.split(":").take(8).joinToString(":"),
            sha256FullFingerprint = fullFp,
            boundIp = ip
        )
        return material to clientCtx
    }

    @Test
    fun fullHttpsPairInputFallbackAndWssFlowWorks() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val ip = "127.0.0.1"
        val port = 18443
        val (material, clientCtx) = buildTestSslContext(ip)
        val security = SecurityManager()
        val dispatcher = SystemActionDispatcher(context)
        val server = EmbeddedTlsServer(ip, port, material, security, dispatcher)
        server.start()

        try {
            // 1. Cross-origin POST rejected with 403
            val crossRes = sendRawHttp(
                clientCtx, ip, port,
                "POST /api/pair HTTP/1.1\r\nHost: $ip:$port\r\nOrigin: https://evil.example\r\nContent-Length: 13\r\n\r\n{\"pin\":\"000\"}"
            )
            assertTrue("Expected 403, got: '${crossRes.first}'", crossRes.first.startsWith("HTTP/1.1 403"))

            // 2. Pair with valid 3-digit PIN and approve on-phone
            val pin = security.getPin()
            val approver = thread {
                val deadline = System.currentTimeMillis() + 3000L
                while (System.currentTimeMillis() < deadline) {
                    val pending = security.getPendingPairings().firstOrNull()
                    if (pending != null) {
                        security.resolvePendingPairing(pending.requestId, allow = true)
                        break
                    }
                    Thread.sleep(20)
                }
            }
            val pairBody = """{"pin":"$pin"}"""
            val pairRes = sendRawHttp(
                clientCtx, ip, port,
                "POST /api/pair HTTP/1.1\r\nHost: $ip:$port\r\nOrigin: https://$ip:$port\r\nUser-Agent: Chrome/125.0 Windows\r\nContent-Length: ${pairBody.length}\r\n\r\n$pairBody"
            )
            approver.join(3000)
            assertTrue("Expected 200 pair response, got ${pairRes.first}", pairRes.first.startsWith("HTTP/1.1 200"))
            val cookieLine = pairRes.second["set-cookie"] ?: ""
            assertTrue(cookieLine.contains("HttpOnly"))
            assertTrue(cookieLine.contains("Secure"))
            assertTrue(cookieLine.contains("SameSite=Strict"))
            val cookiePair = cookieLine.substringBefore(";")

            // 3. HTTPS POST /api/input fallback with cookie succeeds
            val pingBody = """{"type":"ping"}"""
            val inputRes = sendRawHttp(
                clientCtx, ip, port,
                "POST /api/input HTTP/1.1\r\nHost: $ip:$port\r\nOrigin: https://$ip:$port\r\nCookie: $cookiePair\r\nContent-Length: ${pingBody.length}\r\n\r\n$pingBody"
            )
            assertTrue(inputRes.first.startsWith("HTTP/1.1 200"))

            // 4. WSS /ws upgrade + masked ping frame succeeds
            val wsKey = Base64.encodeToString(ByteArray(16) { 7 }, Base64.NO_WRAP)
            clientCtx.socketFactory.createSocket(ip, port).use { sock ->
                val out = sock.getOutputStream()
                val inp = BufferedInputStream(sock.getInputStream())
                val req = "GET /ws HTTP/1.1\r\nHost: $ip:$port\r\nOrigin: https://$ip:$port\r\nCookie: $cookiePair\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $wsKey\r\nSec-WebSocket-Version: 13\r\n\r\n"
                out.write(req.toByteArray(StandardCharsets.US_ASCII))
                out.flush()

                val statusAndHeaders = readHeadersOnly(inp)
                assertTrue("Expected 101 Switching Protocols, got $statusAndHeaders", statusAndHeaders.startsWith("HTTP/1.1 101"))

                // Send masked client text frame {"type":"ping"}
                val msg = """{"type":"ping"}""".toByteArray(StandardCharsets.UTF_8)
                val mask = byteArrayOf(1, 2, 3, 4)
                out.write(0x81)
                out.write(0x80 or msg.size)
                out.write(mask)
                for (i in msg.indices) {
                    out.write(msg[i].toInt() xor mask[i % 4].toInt())
                }
                out.flush()

                val dis = DataInputStream(inp)
                val b0 = dis.readUnsignedByte()
                val b1 = dis.readUnsignedByte()
                assertEquals(0x81, b0)
                val len = b1 and 0x7F
                val reply = ByteArray(len)
                dis.readFully(reply)
                assertEquals("""{"type":"ack"}""", String(reply, StandardCharsets.UTF_8))
            }
        } finally {
            server.stop()
        }
    }

    private fun readHeadersOnly(inp: BufferedInputStream): String {
        val sb = StringBuilder()
        while (true) {
            val b = inp.read()
            if (b < 0) break
            sb.append(b.toChar())
            if (sb.endsWith("\r\n\r\n")) break
        }
        return sb.toString()
    }

    private fun sendRawHttp(
        ctx: SSLContext,
        ip: String,
        port: Int,
        rawRequest: String
    ): Pair<String, Map<String, String>> {
        val reqWithClose = if (rawRequest.contains("Connection:", ignoreCase = true)) {
            rawRequest
        } else {
            rawRequest.replaceFirst("\r\n\r\n", "\r\nConnection: close\r\n\r\n")
        }
        ctx.socketFactory.createSocket(ip, port).use { sock ->
            sock.soTimeout = 5000
            val out = sock.getOutputStream()
            out.write(reqWithClose.toByteArray(StandardCharsets.UTF_8))
            out.flush()

            val inp = BufferedInputStream(sock.getInputStream())
            val raw = inp.readBytes().toString(StandardCharsets.UTF_8)
            val split = raw.indexOf("\r\n\r\n")
            val head = if (split >= 0) raw.substring(0, split) else raw
            val lines = head.split("\r\n")
            val status = lines.firstOrNull() ?: ""
            val headers = lines.drop(1).mapNotNull { line ->
                val idx = line.indexOf(':')
                if (idx > 0) line.substring(0, idx).trim().lowercase() to line.substring(idx + 1).trim() else null
            }.toMap()
            return status to headers
        }
    }
}
