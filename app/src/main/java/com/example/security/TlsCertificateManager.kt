package com.example.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import android.util.Log
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.X509ExtendedKeyManager

data class TlsMaterial(
    val sslContext: SSLContext,
    val serverSocketFactory: SSLServerSocketFactory,
    val sha256ShortFingerprint: String,
    val sha256FullFingerprint: String,
    val boundIp: String
)

object TlsCertificateManager {
    private const val TAG = "TlsCertificateManager"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "simpleremotehost_ec_tls_v2"
    private const val PREFS_NAME = "tls_cert_cache"
    private const val PREF_BOUND_IP = "bound_ip"
    private const val PREF_CERT_B64 = "cert_der_b64_v2"

    @Synchronized
    fun getOrCreateForIp(context: Context, wifiIp: String): TlsMaterial {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        val cachedIp = prefs.getString(PREF_BOUND_IP, null)
        val cachedCertB64 = prefs.getString(PREF_CERT_B64, null)

        var privateKey: PrivateKey? = null
        var cert: X509Certificate? = null

        if (cachedIp == wifiIp && !cachedCertB64.isNullOrEmpty() && keyStore.containsAlias(KEY_ALIAS)) {
            val entry = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
            if (entry != null) {
                val decoded = Base64.decode(cachedCertB64, Base64.NO_WRAP)
                val parsed = parseX509(decoded)
                if (parsed != null && isCurrentlyValid(parsed) && canSignTlsDigest(entry.privateKey)) {
                    privateKey = entry.privateKey
                    cert = parsed
                }
            }
        }

        if (privateKey == null || cert == null) {
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
            val (keyPair, fromKeyStore) = generateEcKeyPairWithTlsSupport()
            val generatedCert = buildSelfSignedSanCert(
                wifiIp = wifiIp,
                keyPair = keyPair
            )
            prefs.edit()
                .putString(PREF_BOUND_IP, wifiIp)
                .apply {
                    if (fromKeyStore) {
                        putString(PREF_CERT_B64, Base64.encodeToString(generatedCert.encoded, Base64.NO_WRAP))
                    } else {
                        remove(PREF_CERT_B64)
                    }
                }
                .apply()
            privateKey = keyPair.private
            cert = generatedCert
        }

        val finalKey = privateKey
        val finalCert = cert

        val keyManager = object : X509ExtendedKeyManager() {
            override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
            override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? = null
            override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
                if (isEcKeyType(keyType)) arrayOf(KEY_ALIAS) else null
            override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? =
                if (isEcKeyType(keyType)) KEY_ALIAS else null
            override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String? =
                if (isEcKeyType(keyType)) KEY_ALIAS else null
            override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
                if (alias == KEY_ALIAS) arrayOf(finalCert) else null
            override fun getPrivateKey(alias: String?): PrivateKey? =
                if (alias == KEY_ALIAS) finalKey else null
        }

        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(arrayOf(keyManager), null, SecureRandom())

        val fullFp = computeSha256Fingerprint(finalCert.encoded)
        val shortFp = fullFp.split(":").take(8).joinToString(":")

        return TlsMaterial(
            sslContext = sslContext,
            serverSocketFactory = sslContext.serverSocketFactory,
            sha256ShortFingerprint = shortFp,
            sha256FullFingerprint = fullFp,
            boundIp = wifiIp
        )
    }

    private fun isEcKeyType(keyType: String?): Boolean {
        return keyType == null || keyType.startsWith("EC", ignoreCase = true)
    }

    private fun canSignTlsDigest(privateKey: PrivateKey): Boolean {
        return try {
            val digest = ByteArray(32)
            Signature.getInstance("NONEwithECDSA").run {
                initSign(privateKey)
                update(digest)
                sign()
            }
            true
        } catch (e: Exception) {
            Log.w(TAG, "TLS NONEwithECDSA probe failed for key: ${e.message}")
            false
        }
    }

    private fun generateEcKeyPairWithTlsSupport(): Pair<KeyPair, Boolean> {
        val ksPair = runCatching { generateEcKeyPairInAndroidKeyStore() }.getOrNull()
        if (ksPair != null && canSignTlsDigest(ksPair.private)) {
            return ksPair to true
        }
        Log.w(TAG, "Falling back to software ECDSA P-256 keypair for TLS handshake compatibility")
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return generator.generateKeyPair() to false
    }

    private fun generateEcKeyPairInAndroidKeyStore(): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(
                KeyProperties.DIGEST_NONE,
                KeyProperties.DIGEST_SHA256,
                KeyProperties.DIGEST_SHA384,
                KeyProperties.DIGEST_SHA512
            )
            .build()
        generator.initialize(spec)
        return generator.generateKeyPair()
    }

    private fun isCurrentlyValid(cert: X509Certificate): Boolean {
        return try {
            cert.checkValidity()
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun parseX509(der: ByteArray): X509Certificate? {
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            factory.generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
        } catch (_: Exception) {
            null
        }
    }

    fun computeSha256Fingerprint(der: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(der)
        return digest.joinToString(":") { "%02X".format(it) }
    }

    /**
     * Builds a compact X.509 v3 self-signed certificate with SubjectAlternativeName (iPAddress)
     * signed by the AndroidKeyStore ECDSA private key, avoiding external crypto dependencies.
     */
    fun buildSelfSignedSanCert(
        wifiIp: String,
        keyPair: KeyPair,
        nowMs: Long = System.currentTimeMillis()
    ): X509Certificate {
        val ipBytes = InetAddress.getByName(wifiIp).address
        val serial = BigInteger(63, SecureRandom()).abs().let {
            if (it == BigInteger.ZERO) BigInteger.ONE else it
        }
        val notBefore = Date(nowMs - 86_400_000L)
        val notAfter = Date(nowMs + 365L * 86_400_000L)

        val sigAlgId = derSequence(
            derOid(intArrayOf(1, 2, 840, 10045, 4, 3, 2)) // ecdsa-with-SHA256
        )

        val nameDer = derSequence(
            derSet(
                derSequence(
                    derOid(intArrayOf(2, 5, 4, 10)), // O
                    derUtf8String("SimpleRemoteHost")
                )
            ),
            derSet(
                derSequence(
                    derOid(intArrayOf(2, 5, 4, 3)), // CN
                    derUtf8String(wifiIp)
                )
            )
        )

        val validityDer = derSequence(
            derUtcTime(notBefore),
            derUtcTime(notAfter)
        )

        val basicConstraintsExt = derSequence(
            derOid(intArrayOf(2, 5, 29, 19)), // basicConstraints
            derBoolean(true),
            derOctetString(derSequence()) // cA = FALSE (default)
        )

        val keyUsageExt = derSequence(
            derOid(intArrayOf(2, 5, 29, 15)), // keyUsage
            derBoolean(true),
            derOctetString(derBitString(byteArrayOf(0x80.toByte()), 7)) // digitalSignature
        )

        val extKeyUsageExt = derSequence(
            derOid(intArrayOf(2, 5, 29, 37)), // extKeyUsage
            derOctetString(
                derSequence(
                    derOid(intArrayOf(1, 3, 6, 1, 5, 5, 7, 3, 1)) // id-kp-serverAuth
                )
            )
        )

        val sanExt = derSequence(
            derOid(intArrayOf(2, 5, 29, 17)), // subjectAltName
            derOctetString(
                derSequence(
                    derTag(0x87, ipBytes) // [7] iPAddress IMPLICIT OCTET STRING
                )
            )
        )

        val extensionsBlock = derTag(
            0xA3, // [3] EXPLICIT
            derSequence(basicConstraintsExt, keyUsageExt, extKeyUsageExt, sanExt)
        )

        val tbsCertificate = derSequence(
            derTag(0xA0, derInteger(BigInteger.valueOf(2))), // v3
            derInteger(serial),
            sigAlgId,
            nameDer, // issuer
            validityDer,
            nameDer, // subject
            keyPair.public.encoded, // SubjectPublicKeyInfo
            extensionsBlock
        )

        val signatureBytes = Signature.getInstance("SHA256withECDSA").run {
            initSign(keyPair.private)
            update(tbsCertificate)
            sign()
        }

        val fullCertDer = derSequence(
            tbsCertificate,
            sigAlgId,
            derBitString(signatureBytes, 0)
        )

        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(fullCertDer)) as X509Certificate
    }

    private fun derSequence(vararg items: ByteArray): ByteArray = derTag(0x30, concat(*items))
    private fun derSet(vararg items: ByteArray): ByteArray = derTag(0x31, concat(*items))
    private fun derOctetString(bytes: ByteArray): ByteArray = derTag(0x04, bytes)
    private fun derUtf8String(text: String): ByteArray = derTag(0x0C, text.toByteArray(StandardCharsets.UTF_8))
    private fun derBoolean(value: Boolean): ByteArray = derTag(0x01, byteArrayOf(if (value) 0xFF.toByte() else 0x00))

    private fun derInteger(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())

    private fun derBitString(bytes: ByteArray, unusedBits: Int): ByteArray {
        val out = ByteArray(bytes.size + 1)
        out[0] = unusedBits.toByte()
        System.arraycopy(bytes, 0, out, 1, bytes.size)
        return derTag(0x03, out)
    }

    private fun derUtcTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return derTag(0x17, fmt.format(date).toByteArray(StandardCharsets.US_ASCII))
    }

    private fun derOid(arcs: IntArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(arcs[0] * 40 + arcs[1])
        for (i in 2 until arcs.size) {
            var v = arcs[i]
            val stack = IntArray(6)
            var len = 0
            do {
                stack[len++] = v and 0x7F
                v = v ushr 7
            } while (v > 0)
            for (j in len - 1 downTo 0) {
                var b = stack[j]
                if (j > 0) b = b or 0x80
                out.write(b)
            }
        }
        return derTag(0x06, out.toByteArray())
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 128 -> out.write(len)
            len < 256 -> {
                out.write(0x81)
                out.write(len)
            }
            len < 65536 -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((len ushr 16) and 0xFF)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        val total = arrays.sumOf { it.size }
        val result = ByteArray(total)
        var offset = 0
        for (arr in arrays) {
            System.arraycopy(arr, 0, result, offset, arr.size)
            offset += arr.size
        }
        return result
    }
}
