package com.example

import android.app.Application
import com.example.core.XrayCoreBridge
import com.example.core.portforward.PortForwardManager
import com.example.data.local.SettingsRepository
import com.example.data.local.SniMeshDatabase
import com.example.data.repository.SniMeshRepository
import com.example.data.security.SecureStorage
import com.example.data.security.TlsCertificateManager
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
                .onFailure { com.example.core.AppLogStore.warn("Init", "Preset seed failed: ${it.message}") }
            // Pre-generate self-signed ECDSA cert in background on first run
            runCatching { tlsCertificateManager.getOrCreateCertificate() }
                .onFailure { com.example.core.AppLogStore.warn("Init", "TLS cert init failed: ${it.message}") }
        }
    }
}
