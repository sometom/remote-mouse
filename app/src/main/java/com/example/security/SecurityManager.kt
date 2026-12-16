package com.example.security

import kotlinx.coroutines.CompletableDeferred
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

data class ControllerSession(
    val id: String,
    val token: String,
    val ip: String,
    val browserName: String,
    val userAgent: String,
    val pairedAtMs: Long,
    @Volatile var lastActiveMs: Long
)

data class PendingPairRequest(
    val requestId: String,
    val ip: String,
    val browserName: String,
    val userAgent: String,
    val createdAtMs: Long,
    val decision: CompletableDeferred<Boolean> = CompletableDeferred()
)

sealed class PinCheckResult {
    data object Valid : PinCheckResult()
    data class Invalid(val remainingAttempts: Int) : PinCheckResult()
    data class LockedOut(val retryAfterSeconds: Long) : PinCheckResult()
}

class SecurityManager(
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        const val SESSION_COOKIE_NAME = "srh_session"
        const val MAX_PIN_ATTEMPTS = 5
        const val LOCKOUT_DURATION_MS = 60_000L
        const val INPUT_LOCK_IDLE_MS = 300L

        fun parseBrowserName(userAgent: String): String {
            val ua = userAgent.lowercase()
            val browser = when {
                "edg/" in ua || "edga/" in ua || "edgios/" in ua -> "Edge"
                "opr/" in ua || "opera" in ua -> "Opera"
                "firefox/" in ua || "fxios/" in ua -> "Firefox"
                "chrome/" in ua || "crios/" in ua -> "Chrome"
                "safari/" in ua -> "Safari"
                else -> "Browser"
            }
            val os = when {
                "iphone" in ua || "ipad" in ua -> "iOS"
                "android" in ua -> "Android"
                "windows" in ua -> "Windows"
                "mac os" in ua || "macintosh" in ua -> "macOS"
                "linux" in ua -> "Linux"
                else -> "Device"
            }
            return "$browser on $os"
        }
    }

    private val random = SecureRandom()
    private val pinLock = Any()

    @Volatile
    private var currentPin: String = generateThreeDigitPin()
    private var failedAttempts: Int = 0
    private var lockoutUntilMs: Long = 0L

    private val sessionsByToken = ConcurrentHashMap<String, ControllerSession>()
    private val pendingPairs = ConcurrentHashMap<String, PendingPairRequest>()

    private val inputLockMutex = Any()
    private var inputOwnerId: String? = null
    private var inputLockUntilMs: Long = 0L
    private var inputDragLocked: Boolean = false

    @Volatile
    var onStateChanged: (() -> Unit)? = null

    fun getPin(): String = currentPin

    fun getLockoutRemainingSeconds(): Long {
        synchronized(pinLock) {
            val rem = lockoutUntilMs - clockMs()
            return if (rem > 0L) (rem + 999L) / 1000L else 0L
        }
    }

    fun rotatePin(): String {
        val next = generateThreeDigitPin()
        synchronized(pinLock) {
            currentPin = next
            failedAttempts = 0
        }
        onStateChanged?.invoke()
        return next
    }

    private fun generateThreeDigitPin(): String {
        return String.format("%03d", random.nextInt(1000))
    }

    fun verifyPin(submittedPin: String): PinCheckResult {
        val now = clockMs()
        synchronized(pinLock) {
            if (now < lockoutUntilMs) {
                val remainingSec = ((lockoutUntilMs - now) + 999L) / 1000L
                return PinCheckResult.LockedOut(remainingSec)
            }

            val expectedBytes = currentPin.toByteArray(StandardCharsets.UTF_8)
            val normalizedInput = submittedPin.trim()
            val submittedBytes = normalizedInput.toByteArray(StandardCharsets.UTF_8)

            // Constant-time comparison via MessageDigest.isEqual
            val matches = submittedBytes.size == expectedBytes.size &&
                MessageDigest.isEqual(expectedBytes, submittedBytes)

            if (matches) {
                failedAttempts = 0
                return PinCheckResult.Valid
            }

            failedAttempts += 1
            if (failedAttempts >= MAX_PIN_ATTEMPTS) {
                lockoutUntilMs = now + LOCKOUT_DURATION_MS
                failedAttempts = 0
                onStateChanged?.invoke()
                return PinCheckResult.LockedOut(LOCKOUT_DURATION_MS / 1000L)
            }
            return PinCheckResult.Invalid(MAX_PIN_ATTEMPTS - failedAttempts)
        }
    }

    fun createPendingPairing(ip: String, userAgent: String): PendingPairRequest {
        val req = PendingPairRequest(
            requestId = generateRandomId(12),
            ip = ip,
            browserName = parseBrowserName(userAgent),
            userAgent = userAgent.take(240),
            createdAtMs = clockMs()
        )
        pendingPairs[req.requestId] = req
        onStateChanged?.invoke()
        return req
    }

    fun getPendingPairings(): List<PendingPairRequest> {
        return pendingPairs.values.sortedBy { it.createdAtMs }
    }

    fun resolvePendingPairing(requestId: String, allow: Boolean): ControllerSession? {
        val req = pendingPairs.remove(requestId) ?: return null
        val session = if (allow) {
            val now = clockMs()
            val created = ControllerSession(
                id = generateRandomId(8),
                token = generateRandomId(32),
                ip = req.ip,
                browserName = req.browserName,
                userAgent = req.userAgent,
                pairedAtMs = now,
                lastActiveMs = now
            )
            sessionsByToken[created.token] = created
            created
        } else {
            null
        }
        // Always rotate PIN after each pairing decision as requested
        rotatePin()
        req.decision.complete(allow)
        onStateChanged?.invoke()
        return session
    }

    fun cancelPendingPairing(requestId: String) {
        val req = pendingPairs.remove(requestId) ?: return
        req.decision.complete(false)
        onStateChanged?.invoke()
    }

    fun findSessionByCookieHeader(cookieHeader: String?): ControllerSession? {
        if (cookieHeader.isNullOrBlank()) return null
        val pairs = cookieHeader.split(";")
        for (pair in pairs) {
            val idx = pair.indexOf('=')
            if (idx <= 0) continue
            val name = pair.substring(0, idx).trim()
            if (name == SESSION_COOKIE_NAME) {
                val token = pair.substring(idx + 1).trim()
                return sessionsByToken[token]
            }
        }
        return null
    }

    fun getActiveSessions(): List<ControllerSession> {
        return sessionsByToken.values.sortedByDescending { it.lastActiveMs }
    }

    fun revokeSessionById(sessionId: String): Boolean {
        val target = sessionsByToken.values.firstOrNull { it.id == sessionId } ?: return false
        sessionsByToken.remove(target.token)
        synchronized(inputLockMutex) {
            if (inputOwnerId == sessionId) {
                inputOwnerId = null
                inputDragLocked = false
                inputLockUntilMs = 0L
            }
        }
        onStateChanged?.invoke()
        return true
    }

    fun touchSession(session: ControllerSession) {
        session.lastActiveMs = clockMs()
    }

    /**
     * Arbitrates concurrent trackpad/drag gestures across multiple controllers.
     * Prevents colliding movements and preserves drag-lock ownership until released.
     */
    fun tryAcquireInputLock(sessionId: String, actionType: String): Boolean {
        val now = clockMs()
        synchronized(inputLockMutex) {
            val currentOwner = inputOwnerId
            val ownerExpired = !inputDragLocked && now >= inputLockUntilMs

            if (currentOwner != null && currentOwner != sessionId && !ownerExpired) {
                return false
            }

            inputOwnerId = sessionId
            when (actionType) {
                "drag_start" -> {
                    inputDragLocked = true
                    inputLockUntilMs = now + 30_000L
                }
                "drag_move" -> {
                    inputDragLocked = true
                    inputLockUntilMs = now + 30_000L
                }
                "drag_end" -> {
                    inputDragLocked = false
                    inputLockUntilMs = now + INPUT_LOCK_IDLE_MS
                }
                else -> {
                    if (!inputDragLocked) {
                        inputLockUntilMs = now + INPUT_LOCK_IDLE_MS
                    }
                }
            }
            return true
        }
    }

    fun isSameOriginRequest(
        hostHeader: String?,
        originHeader: String?,
        expectedIp: String,
        port: Int,
        requireOrigin: Boolean
    ): Boolean {
        val expectedHost = "$expectedIp:$port"
        if (hostHeader == null || !hostHeader.trim().equals(expectedHost, ignoreCase = true)) {
            return false
        }
        if (originHeader.isNullOrBlank()) {
            return !requireOrigin
        }
        val expectedOrigin = "https://$expectedHost"
        return originHeader.trim().equals(expectedOrigin, ignoreCase = true)
    }

    fun buildSessionCookieHeader(token: String): String {
        return "$SESSION_COOKIE_NAME=$token; Path=/; HttpOnly; Secure; SameSite=Strict"
    }

    fun buildClearCookieHeader(): String {
        return "$SESSION_COOKIE_NAME=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
    }

    fun clearAll() {
        sessionsByToken.clear()
        val pendingKeys = pendingPairs.keys.toList()
        for (key in pendingKeys) {
            pendingPairs.remove(key)?.decision?.complete(false)
        }
        synchronized(inputLockMutex) {
            inputOwnerId = null
            inputDragLocked = false
            inputLockUntilMs = 0L
        }
        synchronized(pinLock) {
            failedAttempts = 0
            lockoutUntilMs = 0L
            currentPin = generateThreeDigitPin()
        }
        onStateChanged?.invoke()
    }

    private fun generateRandomId(numBytes: Int): String {
        val bytes = ByteArray(numBytes)
        random.nextBytes(bytes)
        val hex = StringBuilder(numBytes * 2)
        for (b in bytes) {
            hex.append(String.format("%02x", b))
        }
        return hex.toString()
    }
}
