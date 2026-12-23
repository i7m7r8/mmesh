package io.github.i7m7r8.snimesh.data.repository

import io.github.i7m7r8.snimesh.core.TrojanLinkCodec
import io.github.i7m7r8.snimesh.data.local.ClientProfileEntity
import io.github.i7m7r8.snimesh.data.local.MeshNodeDao
import io.github.i7m7r8.snimesh.data.local.MeshNodeEntity
import io.github.i7m7r8.snimesh.data.local.ProfileDao
import io.github.i7m7r8.snimesh.data.local.SniPresetDao
import io.github.i7m7r8.snimesh.data.local.SniPresetEntity
import io.github.i7m7r8.snimesh.data.security.SecureStorage
import io.github.i7m7r8.snimesh.domain.model.ClientProfile
import io.github.i7m7r8.snimesh.domain.model.MeshNode
import io.github.i7m7r8.snimesh.domain.model.SniPreset
import io.github.i7m7r8.snimesh.domain.model.TlsFingerprint
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

class SniMeshRepository(
    private val profileDao: ProfileDao,
    private val meshNodeDao: MeshNodeDao,
    private val sniPresetDao: SniPresetDao,
    private val secureStorage: SecureStorage
) {
    val profiles: Flow<List<ClientProfile>> = profileDao.observeAll().map { list ->
        list.map { it.toDomain() }
    }

    val meshNodes: Flow<List<MeshNode>> = meshNodeDao.observeAll().map { list ->
        list.map { it.toDomain() }
    }

    val sniPresets: Flow<List<SniPreset>> = sniPresetDao.observeAll().map { list ->
        list.map { SniPreset(id = it.id, domain = it.domain, label = it.label) }
    }

    suspend fun ensureDefaultSniPresets() {
        if (sniPresetDao.count() == 0) {
            // Public TLS hostnames only (editable presets requested by the user; no fake servers or stats)
            sniPresetDao.insertAll(
                listOf(
                    SniPresetEntity(domain = "www.cloudflare.com", label = "Cloudflare"),
                    SniPresetEntity(domain = "cdn.jsdelivr.net", label = "jsDelivr CDN"),
                    SniPresetEntity(domain = "www.microsoft.com", label = "Microsoft"),
                    SniPresetEntity(domain = "ajax.googleapis.com", label = "Google APIs"),
                    SniPresetEntity(domain = "dl.google.com", label = "Google DL"),
                    SniPresetEntity(domain = "aws.amazon.com", label = "AWS")
                )
            )
        }
    }

    suspend fun saveProfile(profile: ClientProfile): Long {
        val entity = ClientProfileEntity(
            id = profile.id,
            name = profile.name.trim(),
            host = profile.host.trim(),
            port = profile.port,
            encryptedPassword = secureStorage.encrypt(profile.password),
            sni = profile.sni.trim(),
            // Storage invariant: a pin always wins over allow-insecure.
            allowInsecure = profile.allowInsecure &&
                TrojanLinkCodec.normalizePin(profile.pinnedCertSha256).isEmpty(),
            fingerprint = profile.fingerprint.value,
            pinnedCertSha256 = profile.pinnedCertSha256.replace(":", "").trim().lowercase(),
            lastLatencyMs = profile.lastLatencyMs,
            lastPingError = profile.lastPingError,
            updatedAt = System.currentTimeMillis()
        )
        return profileDao.upsert(entity)
    }

    suspend fun getProfileById(id: Long): ClientProfile? = profileDao.getById(id)?.toDomain()

    suspend fun getAllProfiles(): List<ClientProfile> = profileDao.getAll().map { it.toDomain() }

    suspend fun updateProfileLatency(id: Long, latencyMs: Long?, error: String?) {
        profileDao.updateLatency(id, latencyMs, error)
    }

    suspend fun deleteProfile(id: Long) = profileDao.deleteById(id)

    suspend fun saveMeshNode(node: MeshNode): Long {
        val entity = MeshNodeEntity(
            id = node.id,
            nodeUuid = node.nodeUuid,
            name = node.name.trim(),
            virtualIp = node.virtualIp.trim(),
            host = node.host.trim(),
            port = node.port,
            encryptedPassword = secureStorage.encrypt(node.password),
            sni = node.sni.trim(),
            pinnedCertSha256 = node.pinnedCertSha256.replace(":", "").trim().lowercase(),
            allowInsecure = node.allowInsecure &&
                TrojanLinkCodec.normalizePin(node.pinnedCertSha256).isEmpty(),
            isHub = node.isHub,
            isExitNode = node.isExitNode,
            isOnline = node.isOnline,
            latencyMs = node.latencyMs,
            uploadBytes = node.uploadBytes,
            downloadBytes = node.downloadBytes,
            lastSeenAt = node.lastSeenAt
        )
        return meshNodeDao.upsert(entity)
    }

    suspend fun getAllMeshNodes(): List<MeshNode> = meshNodeDao.getAll().map { it.toDomain() }

    /**
     * Next free mesh virtual IP, or null when 10.66.0.0/24 is exhausted.
     * [excludedIps] must include this device's own virtual IP so a peer is
     * never assigned the same address. Never returns a duplicate as a
     * silent fallback.
     */
    suspend fun allocateNextMeshIp(excludedIps: Set<String> = emptySet()): String? {
        val used = meshNodeDao.getAll().map { it.virtualIp.trim() }.toSet() + excludedIps
        for (octet in 2..254) {
            val candidate = "10.66.0.$octet"
            if (candidate !in used) return candidate
        }
        return null
    }

    suspend fun updateMeshNodePing(id: Long, online: Boolean, latencyMs: Long?) {
        meshNodeDao.updatePing(
            id = id,
            online = online,
            latencyMs = latencyMs,
            lastSeenAt = if (online) System.currentTimeMillis() else null
        )
    }

    suspend fun deleteMeshNode(id: Long) = meshNodeDao.deleteById(id)

    suspend fun addSniPreset(domain: String, label: String = "") {
        val clean = domain.trim().lowercase()
        if (clean.isNotEmpty()) {
            sniPresetDao.upsert(SniPresetEntity(domain = clean, label = label.trim().ifBlank { clean }))
        }
    }

    suspend fun deleteSniPreset(id: Long) = sniPresetDao.deleteById(id)

    private fun ClientProfileEntity.toDomain() = ClientProfile(
        id = id,
        name = name,
        host = host,
        port = port,
        password = secureStorage.decrypt(encryptedPassword).orEmpty(),
        sni = sni,
        allowInsecure = allowInsecure,
        fingerprint = TlsFingerprint.fromValue(fingerprint),
        pinnedCertSha256 = pinnedCertSha256,
        lastLatencyMs = lastLatencyMs,
        lastPingError = lastPingError,
        updatedAt = updatedAt
    )

    private fun MeshNodeEntity.toDomain() = MeshNode(
        id = id,
        nodeUuid = nodeUuid,
        name = name,
        virtualIp = virtualIp,
        host = host,
        port = port,
        password = secureStorage.decrypt(encryptedPassword).orEmpty(),
        sni = sni,
        pinnedCertSha256 = pinnedCertSha256,
        allowInsecure = allowInsecure,
        isHub = isHub,
        isExitNode = isExitNode,
        isOnline = isOnline,
        latencyMs = latencyMs,
        uploadBytes = uploadBytes,
        downloadBytes = downloadBytes,
        lastSeenAt = lastSeenAt
    )
}
