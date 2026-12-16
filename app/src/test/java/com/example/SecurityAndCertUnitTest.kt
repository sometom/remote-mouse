package com.example

import com.example.security.PinCheckResult
import com.example.security.SecurityManager
import com.example.security.TlsCertificateManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class SecurityAndCertUnitTest {

    @Test
    fun pinIsThreeDigitsAndRotatesAfterPairing() {
        val mgr = SecurityManager()
        val initialPin = mgr.getPin()
        assertTrue(Regex("""\d{3}""").matches(initialPin))

        assertTrue(mgr.verifyPin(initialPin) is PinCheckResult.Valid)
        val req1 = mgr.createPendingPairing("192.168.1.25", "Mozilla/5.0 Chrome/125.0 Windows")
        val session = mgr.resolvePendingPairing(req1.requestId, allow = true)
        assertNotNull(session)
        assertEquals(1, mgr.getActiveSessions().size)

        val rotated1 = mgr.getPin()
        assertTrue(Regex("""\d{3}""").matches(rotated1))

        val req2 = mgr.createPendingPairing("192.168.1.26", "Mozilla/5.0 Safari/605.1 iPhone")
        val denied = mgr.resolvePendingPairing(req2.requestId, allow = false)
        assertNull(denied)
        assertEquals(1, mgr.getActiveSessions().size)
    }

    @Test
    fun pinRateLimiterLocksAfterFiveFailedAttempts() {
        var now = 10_000L
        val mgr = SecurityManager(clockMs = { now })
        val wrongPin = if (mgr.getPin() == "000") "999" else "000"

        for (remaining in 4 downTo 1) {
            val res = mgr.verifyPin(wrongPin)
            assertTrue(res is PinCheckResult.Invalid)
            assertEquals(remaining, (res as PinCheckResult.Invalid).remainingAttempts)
        }

        val locked = mgr.verifyPin(wrongPin)
        assertTrue(locked is PinCheckResult.LockedOut)
        assertEquals(60L, (locked as PinCheckResult.LockedOut).retryAfterSeconds)

        // Even the correct PIN is rejected while locked out
        assertTrue(mgr.verifyPin(mgr.getPin()) is PinCheckResult.LockedOut)

        // Advance past lockout duration
        now += 61_000L
        assertTrue(mgr.verifyPin(mgr.getPin()) is PinCheckResult.Valid)
    }

    @Test
    fun originHostAndSessionCookieChecksEnforced() {
        val mgr = SecurityManager()
        assertTrue(
            mgr.isSameOriginRequest(
                hostHeader = "192.168.1.50:8443",
                originHeader = "https://192.168.1.50:8443",
                expectedIp = "192.168.1.50",
                port = 8443,
                requireOrigin = true
            )
        )
        assertFalse(
            mgr.isSameOriginRequest(
                hostHeader = "192.168.1.50:8443",
                originHeader = "https://evil.example",
                expectedIp = "192.168.1.50",
                port = 8443,
                requireOrigin = true
            )
        )
        assertFalse(
            mgr.isSameOriginRequest(
                hostHeader = "192.168.1.50:8443",
                originHeader = null,
                expectedIp = "192.168.1.50",
                port = 8443,
                requireOrigin = true
            )
        )

        val req = mgr.createPendingPairing("192.168.1.80", "Firefox Linux")
        val session = mgr.resolvePendingPairing(req.requestId, allow = true)!!
        val cookieHeader = mgr.buildSessionCookieHeader(session.token)
        assertTrue(cookieHeader.contains("HttpOnly"))
        assertTrue(cookieHeader.contains("Secure"))
        assertTrue(cookieHeader.contains("SameSite=Strict"))

        assertNotNull(mgr.findSessionByCookieHeader("${SecurityManager.SESSION_COOKIE_NAME}=${session.token}"))
        assertTrue(mgr.revokeSessionById(session.id))
        assertNull(mgr.findSessionByCookieHeader("${SecurityManager.SESSION_COOKIE_NAME}=${session.token}"))
    }

    @Test
    fun inputArbitrationLockPreventsCollisionsAndHoldsDragLock() {
        var now = 1_000L
        val mgr = SecurityManager(clockMs = { now })

        assertTrue(mgr.tryAcquireInputLock("c1", "move"))
        assertFalse(mgr.tryAcquireInputLock("c2", "move"))

        now += 350L
        assertTrue(mgr.tryAcquireInputLock("c2", "drag_start"))
        now += 5_000L
        // Drag lock held across long pause until drag_end
        assertFalse(mgr.tryAcquireInputLock("c1", "move"))
        assertTrue(mgr.tryAcquireInputLock("c2", "drag_end"))

        now += 350L
        assertTrue(mgr.tryAcquireInputLock("c1", "tap"))
    }

    @Test
    fun selfSignedSanCertIncludesWifiIpAndVerifiesSignature() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()

        val cert = TlsCertificateManager.buildSelfSignedSanCert("192.168.42.17", kp)
        cert.verify(kp.public)
        cert.checkValidity()

        val sans = cert.subjectAlternativeNames
        assertNotNull(sans)
        val hasIp = sans.any { entry -> entry.size >= 2 && entry[0] == 7 && entry[1] == "192.168.42.17" }
        assertTrue("Expected SAN iPAddress 192.168.42.17", hasIp)

        val fp = TlsCertificateManager.computeSha256Fingerprint(cert.encoded)
        assertEquals(32, fp.split(":").size)
    }
}
