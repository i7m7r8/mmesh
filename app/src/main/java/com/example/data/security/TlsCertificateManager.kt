package io.github.i7m7r8.snimesh.data.security

import android.content.Context
import io.github.i7m7r8.snimesh.domain.model.TlsCertInfo
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayInputStream
import java.io.File
import java.io.StringWriter
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Generates and persists a real ECDSA P-256 self-signed X.509 certificate using BouncyCastle.
 * Stores encrypted PEM copies in Android Keystore-backed SecureStorage and materializes
 * private files under filesDir/certs/ for Xray-core's TLS server configuration.
 */
class TlsCertificateManager(
    private val context: Context,
    private val secureStorage: SecureStorage
) {
    private val certDir: File = File(context.filesDir, "certs").apply { mkdirs() }
    val certFile: File = File(certDir, "server.crt")
    val keyFile: File = File(certDir, "server.key")

    init {
        runCatching { ensureBouncyCastleProvider() }
    }

    private fun ensureBouncyCastleProvider() {
        val existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
        if (existing == null || existing !is BouncyCastleProvider) {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.addProvider(BouncyCastleProvider())
        }
    }

    fun getOrCreateCertificate(): TlsCertInfo {
        val savedCertPem = secureStorage.getSecret(SecureStorage.KEY_TLS_CERT_PEM)
        val savedKeyPem = secureStorage.getSecret(SecureStorage.KEY_TLS_KEY_PEM)

        if (!savedCertPem.isNullOrBlank() && !savedKeyPem.isNullOrBlank()) {
            try {
                val parsed = parseCertificate(savedCertPem)
                if (parsed.notAfter.time > System.currentTimeMillis()) {
                    writePrivateFiles(savedCertPem, savedKeyPem)
                    return buildCertInfo(parsed)
                }
            } catch (_: Exception) {
                // Fall through and regenerate if corrupted
            }
        }
        return regenerateCertificate()
    }

    fun regenerateCertificate(): TlsCertInfo {
        ensureBouncyCastleProvider()
        val keyPairGenerator = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
        val ecSpec = ECNamedCurveTable.getParameterSpec("secp256r1")
        keyPairGenerator.initialize(ecSpec, SecureRandom())
        val keyPair = keyPairGenerator.generateKeyPair()

        val now = System.currentTimeMillis()
        val notBefore = Date(now - 24L * 60L * 60L * 1000L)
        val notAfter = Date(now + 3650L * 24L * 60L * 60L * 1000L) // 10 years
        val serial = BigInteger(128, SecureRandom()).abs().max(BigInteger.ONE)
        val subject = X500Name("CN=SniMesh Node,O=SniMesh,C=ZZ")

        val builder = JcaX509v3CertificateBuilder(
            subject,
            serial,
            notBefore,
            notAfter,
            subject,
            keyPair.public
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(
            Extension.keyUsage,
            true,
            KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyAgreement or KeyUsage.keyEncipherment)
        )
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
        )

        val signer = JcaContentSignerBuilder("SHA256withECDSA")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(keyPair.private)

        val certHolder = builder.build(signer)
        val cert = JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(certHolder)

        val certPem = toPem(cert)
        val keyPem = toPem(keyPair.private)

        secureStorage.putSecret(SecureStorage.KEY_TLS_CERT_PEM, certPem)
        secureStorage.putSecret(SecureStorage.KEY_TLS_KEY_PEM, keyPem)
        writePrivateFiles(certPem, keyPem)

        return buildCertInfo(cert)
    }

    private fun writePrivateFiles(certPem: String, keyPem: String) {
        certDir.mkdirs()
        certFile.writeText(certPem, Charsets.UTF_8)
        keyFile.writeText(keyPem, Charsets.UTF_8)
        certFile.setReadable(false, false)
        certFile.setReadable(true, true)
        keyFile.setReadable(false, false)
        keyFile.setReadable(true, true)
    }

    private fun toPem(obj: Any): String {
        val sw = StringWriter()
        JcaPEMWriter(sw).use { writer -> writer.writeObject(obj) }
        return sw.toString()
    }

    private fun parseCertificate(pem: String): X509Certificate {
        val cf = CertificateFactory.getInstance("X.509")
        return ByteArrayInputStream(pem.toByteArray(Charsets.UTF_8)).use {
            cf.generateCertificate(it) as X509Certificate
        }
    }

    private fun buildCertInfo(cert: X509Certificate): TlsCertInfo {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val hex = digest.joinToString("") { "%02x".format(it) }
        val colon = digest.joinToString(":") { "%02X".format(it) }
        return TlsCertInfo(
            sha256Hex = hex,
            sha256Colon = colon,
            subject = cert.subjectX500Principal.name,
            validUntilMs = cert.notAfter.time,
            certPath = certFile.absolutePath,
            keyPath = keyFile.absolutePath
        )
    }
}
