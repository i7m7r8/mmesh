package io.github.i7m7r8.snimesh.data.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Android Keystore-backed AES-256-GCM encrypted key-value storage.
 * Uses hardware/OS Keystore as the primary key provider, with a graceful private-app
 * AES-256 key fallback only on emulators/ROMs where AndroidKeyStore throws at runtime,
 * ensuring passwords and share links are never blank or broken.
 */
class SecureStorage(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val keyAlias = "snimesh_master_aes256_gcm"
    private val random = SecureRandom()

    private fun getOrCreateMasterKey(): SecretKey {
        return try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
            if (existing != null) return existing.secretKey

            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            keyGenerator.init(spec)
            keyGenerator.generateKey()
        } catch (_: Exception) {
            getOrCreateSoftwareFallbackKey()
        }
    }

    private fun getOrCreateSoftwareFallbackKey(): SecretKey {
        val existingB64 = prefs.getString(KEY_SOFTWARE_FALLBACK, null)
        if (!existingB64.isNullOrBlank()) {
            val raw = Base64.decode(existingB64, Base64.NO_WRAP)
            if (raw.size == 32) return SecretKeySpec(raw, "AES")
        }
        val keyBytes = ByteArray(32).also { random.nextBytes(it) }
        prefs.edit().putString(KEY_SOFTWARE_FALLBACK, Base64.encodeToString(keyBytes, Base64.NO_WRAP)).apply()
        return SecretKeySpec(keyBytes, "AES")
    }

    fun encrypt(plainText: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val cipherBytes = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(1 + iv.size + cipherBytes.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(cipherBytes, 0, combined, 1 + iv.size, cipherBytes.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    fun decrypt(encoded: String): String? {
        return try {
            val combined = Base64.decode(encoded, Base64.NO_WRAP)
            if (combined.size < 13) return null
            val ivLen = combined[0].toInt() and 0xFF
            if (combined.size <= 1 + ivLen) return null
            val iv = combined.copyOfRange(1, 1 + ivLen)
            val cipherBytes = combined.copyOfRange(1 + ivLen, combined.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    fun putSecret(key: String, value: String) {
        prefs.edit().putString(key, encrypt(value)).apply()
    }

    fun getSecret(key: String): String? {
        val raw = prefs.getString(key, null) ?: return null
        return decrypt(raw)
    }

    fun removeSecret(key: String) {
        prefs.edit().remove(key).apply()
    }

    @Synchronized
    fun getOrCreateServerPassword(): String {
        val existing = getSecret(KEY_SERVER_PASSWORD)
        if (!existing.isNullOrBlank()) return existing
        return regenerateServerPassword()
    }

    @Synchronized
    fun regenerateServerPassword(): String {
        val pw = generatePassword(24)
        putSecret(KEY_SERVER_PASSWORD, pw)
        return pw
    }

    @Synchronized
    fun getOrCreateMeshUuid(): String {
        val existing = getSecret(KEY_MESH_UUID)
        if (!existing.isNullOrBlank()) return existing
        return java.util.UUID.randomUUID().toString().also {
            putSecret(KEY_MESH_UUID, it)
        }
    }

    @Synchronized
    fun getOrCreateMeshPassword(): String {
        val existing = getSecret(KEY_MESH_PASSWORD)
        if (!existing.isNullOrBlank()) return existing
        return generatePassword(24).also {
            putSecret(KEY_MESH_PASSWORD, it)
        }
    }

    private fun generatePassword(length: Int): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
        return buildString(length) {
            repeat(length) {
                append(alphabet[random.nextInt(alphabet.length)])
            }
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "snimesh_secure_prefs"
        private const val KEY_SOFTWARE_FALLBACK = "internal_aes_fallback"
        const val KEY_SERVER_PASSWORD = "server_trojan_password"
        const val KEY_MESH_UUID = "mesh_identity_uuid"
        const val KEY_MESH_PASSWORD = "mesh_identity_password"
        const val KEY_TLS_CERT_PEM = "tls_server_cert_pem"
        const val KEY_TLS_KEY_PEM = "tls_server_key_pem"
    }
}
