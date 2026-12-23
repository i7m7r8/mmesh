package io.github.i7m7r8.snimesh.core

import io.github.i7m7r8.snimesh.domain.model.SniProbeResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Performs real TLS handshake probes with an arbitrary custom SNI hostname
 * completely independent of the target server IP/hostname.
 */
object SniProbe {

    suspend fun probeTls(
        host: String,
        port: Int,
        customSni: String,
        expectedPinSha256: String = "",
        // Secure default: callers must explicitly opt into insecure probing.
        // A non-blank pin always overrides this and is strictly enforced.
        allowInsecure: Boolean = false,
        timeoutMs: Int = 5000
    ): SniProbeResult = withContext(Dispatchers.IO) {
        val cleanHost = host.trim().removeSurrounding("[", "]")
        val cleanSni = customSni.trim().ifBlank { cleanHost }
        if (!TrojanLinkCodec.isValidHost(cleanHost) || port !in 1..65535) {
            return@withContext SniProbeResult(ok = false, error = "Invalid host or port")
        }
        if (!TrojanLinkCodec.isValidSni(cleanSni)) {
            return@withContext SniProbeResult(ok = false, error = "Invalid SNI hostname")
        }

        val capturedLeafCert = arrayOfNulls<X509Certificate>(1)
        val cleanPin = TrojanLinkCodec.normalizePin(expectedPinSha256)
        if (cleanPin.isNotEmpty() && !TrojanLinkCodec.isValidPin(cleanPin)) {
            return@withContext SniProbeResult(ok = false, error = "Invalid certificate pin")
        }

        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                capturedLeafCert[0] = leaf
                if (cleanPin.isNotBlank()) {
                    // Pin present => strictly enforced, no insecure fallback,
                    // and an empty chain can never bypass it.
                    if (leaf == null) {
                        throw javax.net.ssl.SSLPeerUnverifiedException("Empty server certificate chain")
                    }
                    val actual = sha256Hex(leaf.encoded)
                    if (!actual.equals(cleanPin, ignoreCase = true)) {
                        throw javax.net.ssl.SSLPeerUnverifiedException("Pinned SHA-256 mismatch")
                    }
                } else if (!allowInsecure && leaf == null) {
                    throw javax.net.ssl.SSLPeerUnverifiedException("Empty server certificate chain")
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        val startNs = System.nanoTime()
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        try {
            val sslContext = if (!allowInsecure && cleanPin.isBlank()) {
                SSLContext.getInstance("TLS").apply { init(null, null, SecureRandom()) }
            } else {
                SSLContext.getInstance("TLS").apply {
                    init(null, arrayOf(trustManager), SecureRandom())
                }
            }

            rawSocket = Socket()
            rawSocket.connect(InetSocketAddress(cleanHost, port), timeoutMs)
            rawSocket.soTimeout = timeoutMs

            sslSocket = sslContext.socketFactory.createSocket(
                rawSocket,
                cleanSni,
                port,
                true
            ) as SSLSocket

            val sslParams = sslSocket.sslParameters
            if (isValidSniHostname(cleanSni)) {
                sslParams.serverNames = listOf(SNIHostName(cleanSni))
            }
            sslSocket.sslParameters = sslParams
            sslSocket.soTimeout = timeoutMs
            sslSocket.startHandshake()

            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            val session = sslSocket.session
            val cert = capturedLeafCert[0]
                ?: (session.peerCertificates.firstOrNull() as? X509Certificate)
            val fingerprint = cert?.let { sha256Hex(it.encoded) }

            AppLogStore.info(
                "SniProbe",
                "OK $cleanHost:$port (SNI=$cleanSni) in ${elapsedMs}ms [${session.protocol}]"
            )
            SniProbeResult(
                ok = true,
                latencyMs = elapsedMs,
                tlsProtocol = session.protocol,
                cipherSuite = session.cipherSuite,
                certSha256 = fingerprint
            )
        } catch (e: Exception) {
            AppLogStore.warn(
                "SniProbe",
                "FAIL $cleanHost:$port (SNI=$cleanSni): ${e.message ?: e.javaClass.simpleName}"
            )
            SniProbeResult(
                ok = false,
                error = e.message ?: e.javaClass.simpleName
            )
        } finally {
            try {
                sslSocket?.close()
            } catch (_: Exception) {
            }
            try {
                rawSocket?.close()
            } catch (_: Exception) {
            }
        }
    }

    suspend fun tcpPing(host: String, port: Int, timeoutMs: Int = 3500): Result<Long> =
        withContext(Dispatchers.IO) {
            val cleanHost = host.trim().removeSurrounding("[", "]")
            if (!TrojanLinkCodec.isValidHost(cleanHost) || port !in 1..65535) {
                return@withContext Result.failure(IllegalArgumentException("Invalid host or port"))
            }
            val startNs = System.nanoTime()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(cleanHost, port), timeoutMs)
                }
                val elapsed = (System.nanoTime() - startNs) / 1_000_000L
                Result.success(elapsed)
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    private fun isValidSniHostname(host: String): Boolean {
        if (host.isBlank() || host.contains(" ")) return false
        // IP literals are excluded per RFC 6066 SNI rules
        val ipv4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
        return !ipv4.matches(host) && !host.contains(":")
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
