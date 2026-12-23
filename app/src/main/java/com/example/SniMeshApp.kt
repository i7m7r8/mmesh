package io.github.i7m7r8.snimesh

import android.app.Application
import io.github.i7m7r8.snimesh.core.XrayCoreBridge
import io.github.i7m7r8.snimesh.core.portforward.PortForwardManager
import io.github.i7m7r8.snimesh.data.local.SettingsRepository
import io.github.i7m7r8.snimesh.data.local.SniMeshDatabase
import io.github.i7m7r8.snimesh.data.repository.SniMeshRepository
import io.github.i7m7r8.snimesh.data.security.SecureStorage
import io.github.i7m7r8.snimesh.data.security.TlsCertificateManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class SniMeshApp : Application() {
    lateinit var secureStorage: SecureStorage
        private set
    lateinit var tlsCertificateManager: TlsCertificateManager
        private set
    lateinit var database: SniMeshDatabase
        private set
    lateinit var settingsRepository: SettingsRepository
        private set
    lateinit var repository: SniMeshRepository
        private set
    lateinit var portForwardManager: PortForwardManager
        private set
    lateinit var xrayCoreBridge: XrayCoreBridge
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        secureStorage = SecureStorage(this)
        tlsCertificateManager = TlsCertificateManager(this, secureStorage)
        database = SniMeshDatabase.getInstance(this)
        settingsRepository = SettingsRepository(this)
        repository = SniMeshRepository(
            profileDao = database.profileDao(),
            meshNodeDao = database.meshNodeDao(),
            sniPresetDao = database.sniPresetDao(),
            secureStorage = secureStorage
        )
        portForwardManager = PortForwardManager(this)
        xrayCoreBridge = XrayCoreBridge(this)

        appScope.launch {
            runCatching { repository.ensureDefaultSniPresets() }
                .onFailure { io.github.i7m7r8.snimesh.core.AppLogStore.warn("Init", "Preset seed failed: ${it.message}") }
            // Pre-generate self-signed ECDSA cert in background on first run
            runCatching { tlsCertificateManager.getOrCreateCertificate() }
                .onFailure { io.github.i7m7r8.snimesh.core.AppLogStore.warn("Init", "TLS cert init failed: ${it.message}") }
        }
    }
}
