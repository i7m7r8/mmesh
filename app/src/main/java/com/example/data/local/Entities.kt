package io.github.i7m7r8.snimesh.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "client_profiles")
data class ClientProfileEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val host: String,
    val port: Int,
    val encryptedPassword: String,
    val sni: String,
    val allowInsecure: Boolean,
    val fingerprint: String,
    val pinnedCertSha256: String,
    val lastLatencyMs: Long? = null,
    val lastPingError: String? = null,
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "mesh_nodes")
data class MeshNodeEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val nodeUuid: String,
    val name: String,
    val virtualIp: String,
    val host: String,
    val port: Int,
    val encryptedPassword: String,
    val sni: String,
    val pinnedCertSha256: String,
    val allowInsecure: Boolean,
    val isHub: Boolean,
    val isExitNode: Boolean,
    val isOnline: Boolean? = null,
    val latencyMs: Long? = null,
    val uploadBytes: Long = 0,
    val downloadBytes: Long = 0,
    val lastSeenAt: Long? = null
)

@Entity(tableName = "sni_presets")
data class SniPresetEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val label: String
)
