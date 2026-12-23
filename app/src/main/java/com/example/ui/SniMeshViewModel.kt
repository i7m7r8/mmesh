package io.github.i7m7r8.snimesh.ui

import android.app.Application
import android.content.Context
import android.net.VpnService
import android.os.PowerManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.i7m7r8.snimesh.SniMeshApp
import io.github.i7m7r8.snimesh.core.AppLogStore
import io.github.i7m7r8.snimesh.core.SniProbe
import io.github.i7m7r8.snimesh.core.TrojanLinkCodec
import io.github.i7m7r8.snimesh.core.XrayConfigBuilder
import io.github.i7m7r8.snimesh.core.portforward.NetworkInfoProvider
import io.github.i7m7r8.snimesh.domain.model.AppLanguage
import io.github.i7m7r8.snimesh.domain.model.AppSettings
import io.github.i7m7r8.snimesh.domain.model.ClientProfile
import io.github.i7m7r8.snimesh.domain.model.CoreAvailability
import io.github.i7m7r8.snimesh.domain.model.InstalledAppInfo
import io.github.i7m7r8.snimesh.domain.model.LogEntry
import io.github.i7m7r8.snimesh.domain.model.LogLevel
import io.github.i7m7r8.snimesh.domain.model.MeshNode
import io.github.i7m7r8.snimesh.domain.model.ServerRuntimeState
import io.github.i7m7r8.snimesh.domain.model.SniPreset
import io.github.i7m7r8.snimesh.domain.model.SniProbeResult
import io.github.i7m7r8.snimesh.domain.model.TlsCertInfo
import io.github.i7m7r8.snimesh.domain.model.TlsFingerprint
import io.github.i7m7r8.snimesh.domain.model.TunnelRuntimeState
import io.github.i7m7r8.snimesh.service.ServiceStateBus
import io.github.i7m7r8.snimesh.service.SniMeshServerService
import io.github.i7m7r8.snimesh.service.SniMeshVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

class SniMeshViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as SniMeshApp
    private val repository = app.repository
    private val settingsRepo = app.settingsRepository
    private val secureStorage = app.secureStorage
    private val certManager = app.tlsCertificateManager
    private val pfManager = app.portForwardManager
    private val xrayBridge = app.xrayCoreBridge

    val settings: StateFlow<AppSettings> = settingsRepo.settingsFlow
        .stateIn(viewModelScope, SharingStarted.Eagerly, AppSettings())

    val profiles: StateFlow<List<ClientProfile>> = repository.profiles
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val meshNodes: StateFlow<List<MeshNode>> = repository.meshNodes
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val sniPresets: StateFlow<List<SniPreset>> = repository.sniPresets
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val tunnelState: StateFlow<TunnelRuntimeState> = ServiceStateBus.tunnelState
    val serverState: StateFlow<ServerRuntimeState> = ServiceStateBus.serverState
    val logs: StateFlow<List<LogEntry>> = AppLogStore.logs
    val portForwardState = pfManager.state

    private val _coreAvailability = MutableStateFlow(xrayBridge.checkAvailability())
    val coreAvailability: StateFlow<CoreAvailability> = _coreAvailability.asStateFlow()

    private val _certInfo = MutableStateFlow<TlsCertInfo?>(null)
    val certInfo: StateFlow<TlsCertInfo?> = _certInfo.asStateFlow()

    private val _serverPassword = MutableStateFlow(
        runCatching { secureStorage.getOrCreateServerPassword() }.getOrDefault("")
    )
    val serverPassword: StateFlow<String> = _serverPassword.asStateFlow()

    private val _myMeshUuid = MutableStateFlow(
        runCatching { secureStorage.getOrCreateMeshUuid() }.getOrDefault("")
    )
    val myMeshUuid: StateFlow<String> = _myMeshUuid.asStateFlow()

    private val _sniProbeResult = MutableStateFlow<SniProbeResult?>(null)
    val sniProbeResult: StateFlow<SniProbeResult?> = _sniProbeResult.asStateFlow()

    private val _isProbingSni = MutableStateFlow(false)
    val isProbingSni: StateFlow<Boolean> = _isProbingSni.asStateFlow()

    private val _pingResult = MutableStateFlow<Result<Long>?>(null)
    val pingResult: StateFlow<Result<Long>?> = _pingResult.asStateFlow()

    private val _isPinging = MutableStateFlow(false)
    val isPinging: StateFlow<Boolean> = _isPinging.asStateFlow()

    private val _isTestingAllProfiles = MutableStateFlow(false)
    val isTestingAllProfiles: StateFlow<Boolean> = _isTestingAllProfiles.asStateFlow()

    private val _isPingingMesh = MutableStateFlow(false)
    val isPingingMesh: StateFlow<Boolean> = _isPingingMesh.asStateFlow()

    private val _isRefreshingNetwork = MutableStateFlow(false)
    val isRefreshingNetwork: StateFlow<Boolean> = _isRefreshingNetwork.asStateFlow()

    private val _isGeneratingCert = MutableStateFlow(false)
    val isGeneratingCert: StateFlow<Boolean> = _isGeneratingCert.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _batteryExempt = MutableStateFlow(false)
    val batteryExempt: StateFlow<Boolean> = _batteryExempt.asStateFlow()

    private val _snackbarMessage = MutableStateFlow<String?>(null)
    val snackbarMessage: StateFlow<String?> = _snackbarMessage.asStateFlow()

    init {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { _serverPassword.value = secureStorage.getOrCreateServerPassword() }
                .onFailure { AppLogStore.warn("Security", "Password init failed: ${it.message}") }
            runCatching { _myMeshUuid.value = secureStorage.getOrCreateMeshUuid() }
                .onFailure { AppLogStore.warn("Security", "Mesh UUID init failed: ${it.message}") }
            runCatching { _certInfo.value = certManager.getOrCreateCertificate() }
                .onFailure { AppLogStore.warn("TLS", "Cert init failed: ${it.message}") }
            runCatching { _coreAvailability.value = xrayBridge.checkAvailability() }
            runCatching { refreshBatteryStatus() }
            AppLogStore.info(
                "Core",
                if (_coreAvailability.value.xrayAvailable) {
                    "AndroidLibXrayLite loaded (${_coreAvailability.value.xrayVersion})"
                } else {
                    "libv2ray.aar not bundled in app/libs/; running diagnostic/server-prep modules only"
                }
            )
            // Initial local network info + STUN discovery
            runCatching { pfManager.refreshNetworkAndStun() }
                .onFailure { AppLogStore.debug("Network", "Initial STUN failed: ${it.message}") }
        }
    }

    fun clearSnackbar() {
        _snackbarMessage.value = null
    }

    fun showMessage(msg: String) {
        _snackbarMessage.value = msg
    }

    fun refreshBatteryStatus() {
        val pm = app.getSystemService(Context.POWER_SERVICE) as PowerManager
        _batteryExempt.value = pm.isIgnoringBatteryOptimizations(app.packageName)
    }

    fun loadInstalledApps() {
        viewModelScope.launch(Dispatchers.IO) {
            _installedApps.value = NetworkInfoProvider.listLaunchableApps(app)
        }
    }

    // --- Settings updates ---

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        viewModelScope.launch { settingsRepo.update(transform) }
    }

    fun setDarkTheme(dark: Boolean) = updateSettings { it.copy(darkTheme = dark) }
    fun setLanguage(lang: AppLanguage) = updateSettings { it.copy(language = lang) }
    fun setLogLevel(level: LogLevel) = updateSettings { it.copy(logLevel = level) }
    fun setCustomSni(sni: String) = updateSettings { it.copy(customSni = sni) }
    fun setAllowInsecure(allow: Boolean) = updateSettings {
        // A set pin always wins; insecure can never be armed alongside it.
        it.copy(allowInsecure = allow && TrojanLinkCodec.normalizePin(it.pinnedCertSha256).isEmpty())
    }
    fun setFingerprint(fp: TlsFingerprint) = updateSettings { it.copy(fingerprint = fp) }
    fun setPinnedCertSha256(pin: String) = updateSettings {
        it.copy(
            pinnedCertSha256 = pin,
            allowInsecure = it.allowInsecure && TrojanLinkCodec.normalizePin(pin).isEmpty()
        )
    }
    fun setSplitTunnel(enabled: Boolean) = updateSettings { it.copy(splitTunnelEnabled = enabled) }
    fun setRemoteDns(dns: String) = updateSettings { it.copy(remoteDns = dns) }
    fun setFakeDns(enabled: Boolean) = updateSettings { it.copy(fakeDnsEnabled = enabled) }
    fun setIpv6(enabled: Boolean) = updateSettings { it.copy(ipv6Enabled = enabled) }
    fun setSniffing(enabled: Boolean) = updateSettings { it.copy(sniffingEnabled = enabled) }
    fun setUseExitNode(nodeId: Long?) = updateSettings { it.copy(useExitNodeId = nodeId) }
    fun setAutostart(enabled: Boolean) = updateSettings { it.copy(autostartOnBoot = enabled) }
    fun setAutoStartServerOnLaunch(enabled: Boolean) = updateSettings { it.copy(autoStartServerOnLaunch = enabled) }

    fun toggleExcludedPackage(pkg: String) {
        updateSettings { current ->
            val next = if (pkg in current.excludedPackages) {
                current.excludedPackages - pkg
            } else {
                current.excludedPackages + pkg
            }
            current.copy(excludedPackages = next)
        }
    }

    // --- Client VPN control ---

    fun prepareVpnIntent(): android.content.Intent? = VpnService.prepare(app)

    fun startVpn() {
        SniMeshVpnService.start(app)
    }

    fun stopVpn() {
        SniMeshVpnService.stop(app)
    }

    fun pickRandomSni() {
        val list = sniPresets.value
        if (list.isNotEmpty()) {
            val chosen = list.random().domain
            setCustomSni(chosen)
            showMessage("SNI set to $chosen")
        }
    }

    fun addSniPreset(domain: String, label: String = "") {
        viewModelScope.launch(Dispatchers.IO) {
            repository.addSniPreset(domain, label)
        }
    }

    fun deleteSniPreset(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.deleteSniPreset(id)
        }
    }

    fun probeCustomSni(hostOverride: String? = null, portOverride: Int? = null) {
        val currentSettings = settings.value
        val activeProfile = profiles.value.firstOrNull { it.id == currentSettings.activeProfileId }
        val sni = currentSettings.customSni.trim()
            .ifBlank { activeProfile?.sni.orEmpty() }
            .ifBlank { activeProfile?.host.orEmpty() }
        val host = hostOverride?.trim().takeUnless { it.isNullOrBlank() }
            ?: activeProfile?.host?.takeIf { it.isNotBlank() }
            ?: sni
        val port = portOverride ?: activeProfile?.port ?: 443

        if (host.isBlank()) {
            _sniProbeResult.value = SniProbeResult(ok = false, error = "Enter an SNI domain or select a profile")
            return
        }

        viewModelScope.launch {
            _isProbingSni.value = true
            val expectedPin = TrojanLinkCodec.normalizePin(currentSettings.pinnedCertSha256)
                .ifBlank { TrojanLinkCodec.normalizePin(activeProfile?.pinnedCertSha256.orEmpty()) }
            val result = SniProbe.probeTls(
                host = host,
                port = port,
                customSni = sni.ifBlank { host },
                expectedPinSha256 = expectedPin,
                // Pin wins; insecure probing only when the user enabled it
                // AND no pin exists. Never silently insecure by default.
                allowInsecure = currentSettings.allowInsecure && expectedPin.isEmpty()
            )
            _sniProbeResult.value = result
            _isProbingSni.value = false
        }
    }

    fun runPingTest() {
        val currentSettings = settings.value
        val activeProfile = profiles.value.firstOrNull { it.id == currentSettings.activeProfileId }
        viewModelScope.launch {
            _isPinging.value = true
            val result = if (xrayBridge.isRunning()) {
                withContext(Dispatchers.IO) { xrayBridge.measureDelay() }
            } else if (activeProfile != null) {
                SniProbe.tcpPing(activeProfile.host, activeProfile.port)
            } else {
                Result.failure(IllegalStateException("Select a profile first"))
            }
            _pingResult.value = result
            if (activeProfile != null) {
                repository.updateProfileLatency(
                    id = activeProfile.id,
                    latencyMs = result.getOrNull(),
                    error = result.exceptionOrNull()?.message
                )
            }
            _isPinging.value = false
        }
    }

    // --- Server control ---

    private var autoStartAttempted = false

    fun ensureServerAutoStarted() {
        if (autoStartAttempted) return
        autoStartAttempted = true
        viewModelScope.launch {
            val currentSettings = settingsRepo.settingsFlow.first()
            if (currentSettings.autoStartServerOnLaunch &&
                serverState.value.phase == io.github.i7m7r8.snimesh.domain.model.ServerPhase.STOPPED
            ) {
                SniMeshServerService.start(app)
            }
        }
    }

    fun startServer() {
        SniMeshServerService.start(app)
    }

    fun stopServer() {
        SniMeshServerService.stop(app)
    }

    fun regenerateServerPassword() {
        viewModelScope.launch(Dispatchers.IO) {
            _serverPassword.value = secureStorage.regenerateServerPassword()
            AppLogStore.info("Server", "Trojan server password regenerated")
        }
    }

    fun regenerateCertificate() {
        viewModelScope.launch(Dispatchers.IO) {
            _isGeneratingCert.value = true
            _certInfo.value = certManager.regenerateCertificate()
            AppLogStore.info("TLS", "Self-signed ECDSA P-256 certificate regenerated")
            _isGeneratingCert.value = false
        }
    }

    fun refreshNetworkAndStun() {
        viewModelScope.launch(Dispatchers.IO) {
            _isRefreshingNetwork.value = true
            pfManager.refreshNetworkAndStun()
            _isRefreshingNetwork.value = false
        }
    }

    fun testServerReachability() {
        viewModelScope.launch(Dispatchers.IO) {
            pfManager.testReachability(settings.value.serverPort)
        }
    }

    fun buildServerShareLink(includeMeshMetadata: Boolean = false): String {
        val s = settings.value
        val pf = pfManager.state.value
        // Never share 0.0.0.0/private WAN placeholders: usable public IP
        // if we have one, otherwise the LAN IP so same-WiFi clients
        // (and same-phone Throne/v2rayNG tests) can still connect.
        val ip = pf.shareHost
        val pw = _serverPassword.value.ifBlank {
            runCatching { secureStorage.getOrCreateServerPassword() }.getOrDefault("").also {
                if (it.isNotBlank()) _serverPassword.value = it
            }
        }
        if (pw.isBlank() || ip.isBlank()) return ""
        val pin = _certInfo.value?.sha256Hex.orEmpty()
        return TrojanLinkCodec.encodeServerLink(
            password = pw,
            host = ip,
            port = pf.sharePort(s.serverPort),
            sni = s.serverShareSni.ifBlank { "www.cloudflare.com" },
            allowInsecure = pin.isBlank(),
            certSha256 = pin,
            label = when (pf.worldwidePath) {
                io.github.i7m7r8.snimesh.domain.model.WorldwidePath.IPV6_DIRECT -> "SniMesh-IPv6"
                io.github.i7m7r8.snimesh.domain.model.WorldwidePath.IPV4_FORWARDED -> "SniMesh-IPv4"
                io.github.i7m7r8.snimesh.domain.model.WorldwidePath.IPV4_PUBLIC_UNVERIFIED -> "SniMesh-IPv4"
                io.github.i7m7r8.snimesh.domain.model.WorldwidePath.LAN_ONLY -> "SniMesh-LAN-only"
            },
            meshVirtualIp = if (includeMeshMetadata) s.myVirtualIp else null,
            isExitNode = includeMeshMetadata && s.serverAllowExitTraffic,
            includeMeshMetadata = includeMeshMetadata
        )
    }

    // --- Profiles CRUD ---

    fun saveProfile(profile: ClientProfile, setActive: Boolean = false) {
        viewModelScope.launch(Dispatchers.IO) {
            val id = repository.saveProfile(profile)
            if (setActive || settings.value.activeProfileId == null) {
                settingsRepo.update { current ->
                    current.copy(
                        activeProfileId = id,
                        customSni = profile.sni.ifBlank { current.customSni },
                        // Exact sync: a stale pin from another profile must
                        // never be applied to this one.
                        pinnedCertSha256 = profile.pinnedCertSha256,
                        allowInsecure = if (profile.pinnedCertSha256.isNotBlank()) false else profile.allowInsecure,
                        fingerprint = profile.fingerprint
                    )
                }
            }
        }
    }

    fun selectActiveProfile(profile: ClientProfile) {
        viewModelScope.launch {
            settingsRepo.update { current ->
                current.copy(
                    activeProfileId = profile.id,
                    customSni = profile.sni,
                    pinnedCertSha256 = profile.pinnedCertSha256,
                    allowInsecure = if (profile.pinnedCertSha256.isNotBlank()) false else profile.allowInsecure,
                    fingerprint = profile.fingerprint
                )
            }
        }
    }

    fun duplicateProfile(profile: ClientProfile) {
        saveProfile(
            profile.copy(
                id = 0,
                name = "${profile.name} (Copy)",
                lastLatencyMs = null,
                lastPingError = null
            )
        )
    }

    fun deleteProfile(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.deleteProfile(id)
            if (settings.value.activeProfileId == id) {
                val fallback = repository.getAllProfiles().firstOrNull()?.id
                settingsRepo.update { it.copy(activeProfileId = fallback) }
            }
        }
    }

    fun importTrojanLink(raw: String, onError: (String) -> Unit = {}) {
        val parsed = TrojanLinkCodec.parseProfile(raw)
        parsed.onSuccess { profile ->
            saveProfile(profile, setActive = true)
            showMessage("Imported ${profile.name}")
        }.onFailure { err ->
            onError(err.message ?: "Invalid trojan:// link")
        }
    }

    fun testAllProfiles() {
        viewModelScope.launch {
            _isTestingAllProfiles.value = true
            val currentList = withContext(Dispatchers.IO) { repository.getAllProfiles() }
            currentList.forEach { profile ->
                val result = SniProbe.tcpPing(profile.host, profile.port)
                withContext(Dispatchers.IO) {
                    repository.updateProfileLatency(
                        id = profile.id,
                        latencyMs = result.getOrNull(),
                        error = result.exceptionOrNull()?.message
                    )
                }
            }
            _isTestingAllProfiles.value = false
        }
    }

    // --- Mesh ---

    fun importMeshNodeFromLink(raw: String, onResult: (Result<MeshNode>) -> Unit = {}) {
        viewModelScope.launch(Dispatchers.IO) {
            val currentSettings = settingsRepo.settingsFlow.first()
            val existing = repository.getAllMeshNodes()
            // Distinct virtual IPs: never collide with this device or a peer.
            val nextIp = repository.allocateNextMeshIp(setOf(currentSettings.myVirtualIp))
            val parsed = TrojanLinkCodec.parseMeshNode(raw, nextIp ?: "10.66.0.1")
            val result: Result<MeshNode> = parsed.fold(
                onSuccess = { node ->
                    val samePeer = existing.firstOrNull {
                        it.host.equals(node.host, ignoreCase = true) && it.port == node.port
                    }
                    val ipTaken = node.virtualIp == currentSettings.myVirtualIp ||
                        existing.any { it.virtualIp == node.virtualIp && it.id != samePeer?.id }
                    val needsReassign = ipTaken || (!raw.contains("meshIp=") && nextIp == null)
                    when {
                        samePeer != null -> {
                            val updated = node.copy(
                                id = samePeer.id,
                                nodeUuid = samePeer.nodeUuid,
                                virtualIp = samePeer.virtualIp,
                                isHub = samePeer.virtualIp == "10.66.0.1"
                            )
                            repository.saveMeshNode(updated)
                            AppLogStore.info("Mesh", "Updated peer ${updated.name} (${updated.virtualIp})")
                            Result.success(updated)
                        }
                        needsReassign && nextIp == null -> Result.failure(
                            IllegalStateException("Mesh subnet 10.66.0.0/24 is full; no free virtual IP")
                        )
                        needsReassign -> {
                            val reassigned = node.copy(virtualIp = nextIp!!, isHub = false)
                            repository.saveMeshNode(reassigned)
                            AppLogStore.info(
                                "Mesh",
                                "Added peer ${reassigned.name} (${reassigned.virtualIp}, reassigned to avoid IP collision)"
                            )
                            Result.success(reassigned)
                        }
                        else -> {
                            repository.saveMeshNode(node)
                            AppLogStore.info("Mesh", "Added peer ${node.name} (${node.virtualIp})")
                            Result.success(node)
                        }
                    }
                },
                onFailure = { Result.failure(it) }
            )
            withContext(Dispatchers.Main) { onResult(result) }
        }
    }

    fun deleteMeshNode(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            repository.deleteMeshNode(id)
            if (settings.value.useExitNodeId == id) {
                settingsRepo.update { it.copy(useExitNodeId = null) }
            }
        }
    }

    fun pingAllMeshNodes() {
        viewModelScope.launch {
            _isPingingMesh.value = true
            val nodes = withContext(Dispatchers.IO) { repository.getAllMeshNodes() }
            nodes.forEach { node ->
                val res = SniProbe.tcpPing(node.host, node.port, timeoutMs = 3000)
                withContext(Dispatchers.IO) {
                    repository.updateMeshNodePing(
                        id = node.id,
                        online = res.isSuccess,
                        latencyMs = res.getOrNull()
                    )
                }
            }
            _isPingingMesh.value = false
        }
    }

    fun buildMyMeshInviteLink(): String = buildServerShareLink(includeMeshMetadata = true)

    // --- Logs ---

    fun clearLogs() = AppLogStore.clear()

    fun exportLogsText(): String = logs.value.joinToString("\n") {
        val ts = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date(it.timestampMs))
        "[$ts] [${it.level.name}] [${it.tag}] ${it.message}"
    }

    fun exportClientConfigPreview(): String? {
        val s = settings.value
        val p = profiles.value.firstOrNull { it.id == s.activeProfileId } ?: return null
        val exitNode = s.useExitNodeId?.let { id -> meshNodes.value.firstOrNull { it.id == id } }
        return XrayConfigBuilder.buildClientConfig(p, s, exitNode = exitNode)
    }

    companion object {
        fun generateQuickUuid(): String = UUID.randomUUID().toString()
    }
}
