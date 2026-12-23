package io.github.i7m7r8.snimesh.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import io.github.i7m7r8.snimesh.MainActivity
import io.github.i7m7r8.snimesh.R
import io.github.i7m7r8.snimesh.SniMeshApp
import io.github.i7m7r8.snimesh.core.AppLogStore
import io.github.i7m7r8.snimesh.core.HevTunnelBridge
import io.github.i7m7r8.snimesh.core.SniProbe
import io.github.i7m7r8.snimesh.core.TrojanLinkCodec
import io.github.i7m7r8.snimesh.core.XrayConfigBuilder
import io.github.i7m7r8.snimesh.core.XrayCoreBridge
import io.github.i7m7r8.snimesh.domain.model.TrafficSample
import io.github.i7m7r8.snimesh.domain.model.TunnelPhase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Client VPN foreground service:
 * 1. Establishes Android TUN interface via VpnService.Builder
 * 2. Starts embedded Xray-core (AndroidLibXrayLite) with local SOCKS5 inbound
 * 3. Starts hev-socks5-tunnel (JNI) forwarding TUN packets into Xray SOCKS5
 * 4. Polls real outbound traffic statistics and displays live speeds in persistent notification
 * 5. Monitors network changes and reconnects automatically
 */
class SniMeshVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var xrayBridge: XrayCoreBridge
    private var tunInterface: ParcelFileDescriptor? = null
    private var statsJob: Job? = null
    private var lastNetwork: Network? = null
    private var networkCallbackRegistered = false
    @Volatile private var startingOrConnected = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (lastNetwork != null && lastNetwork != network &&
                ServiceStateBus.tunnelState.value.phase == TunnelPhase.CONNECTED
            ) {
                AppLogStore.info("VPN", "Network changed; restarting tunnel")
                scope.launch {
                    stopTunnelInternal(setDisconnected = false)
                    delay(350)
                    startTunnelInternal()
                }
            }
            lastNetwork = network
        }
    }

    override fun onCreate() {
        super.onCreate()
        xrayBridge = XrayCoreBridge(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                scope.launch {
                    stopTunnelInternal(setDisconnected = true)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            else -> {
                if (startingOrConnected) return START_STICKY
                startingOrConnected = true
                startForeground(NOTIFICATION_ID, buildNotification(0L, 0L))
                scope.launch { startTunnelInternal() }
                return START_STICKY
            }
        }
    }

    private suspend fun startTunnelInternal() {
        startingOrConnected = true
        val app = application as SniMeshApp
        val settings = app.settingsRepository.settingsFlow.first()
        val profileId = settings.activeProfileId
        val profile = profileId?.let { app.repository.getProfileById(it) }

        if (profile == null) {
            val msg = "No active profile selected"
            AppLogStore.error("VPN", msg)
            ServiceStateBus.updateTunnel {
                it.copy(phase = TunnelPhase.ERROR, lastError = msg)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        ServiceStateBus.updateTunnel {
            it.copy(
                phase = TunnelPhase.CONNECTING,
                activeProfileId = profile.id,
                lastError = null
            )
        }

        val avail = xrayBridge.checkAvailability()
        if (!avail.xrayAvailable || !avail.hevTunnelAvailable) {
            val msg = "Native core missing (xray=${avail.xrayAvailable}, hev=${avail.hevTunnelAvailable}). Cannot start tunnel."
            AppLogStore.error("VPN", msg)
            ServiceStateBus.updateTunnel {
                it.copy(phase = TunnelPhase.ERROR, lastError = msg)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        var exitNode = settings.useExitNodeId?.let { exitId ->
            app.repository.getAllMeshNodes().firstOrNull { it.id == exitId }
        }
        var effectiveProfile = profile

        // Current Xray-core removed allowInsecure (config is rejected), so an
        // allow-insecure profile with no pin cannot be passed through. Instead
        // capture the server certificate once, pin it (trust-on-first-use) and
        // persist the pin: later connects are strictly pinned, and a changed
        // cert fails instead of being silently accepted. A pin that is already
        // known always wins and this path never runs.
        val knownPin = if (exitNode != null) {
            TrojanLinkCodec.normalizePin(exitNode.pinnedCertSha256)
                .takeIf { TrojanLinkCodec.isValidPin(it) }.orEmpty()
        } else {
            TrojanLinkCodec.normalizePin(settings.pinnedCertSha256)
                .takeIf { TrojanLinkCodec.isValidPin(it) }
                ?: TrojanLinkCodec.normalizePin(profile.pinnedCertSha256)
                    .takeIf { TrojanLinkCodec.isValidPin(it) }
                ?: ""
        }
        val insecureRequested = if (exitNode != null) {
            exitNode.allowInsecure
        } else {
            settings.allowInsecure || profile.allowInsecure
        }
        var effectivePin = knownPin
        if (knownPin.isEmpty() && insecureRequested) {
            val targetHost = exitNode?.host?.ifBlank { profile.host } ?: profile.host
            val targetPort = exitNode?.port ?: profile.port
            val targetSni = (exitNode?.sni?.ifBlank { null }
                ?: settings.customSni.ifBlank { profile.sni }
                    .ifBlank { profile.host })
            val probe = SniProbe.probeTls(
                host = targetHost,
                port = targetPort,
                customSni = targetSni,
                allowInsecure = true
            )
            val captured = probe.certSha256
                ?.let { TrojanLinkCodec.normalizePin(it) }
                ?.takeIf { TrojanLinkCodec.isValidPin(it) }
            if (captured == null) {
                val msg = "Could not fetch server certificate to pin " +
                    "(${probe.error ?: "no certificate"}). " +
                    "Current Xray-core has no allowInsecure; import a link with pcs= pin."
                AppLogStore.error("VPN", msg)
                ServiceStateBus.updateTunnel {
                    it.copy(phase = TunnelPhase.ERROR, lastError = msg)
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }
            effectivePin = captured
            AppLogStore.warn(
                "VPN",
                "Pinned server certificate on first use (TOFU) for $targetHost:$targetPort; " +
                    "future cert changes will be rejected"
            )
            if (exitNode != null) {
                val updated = exitNode.copy(
                    pinnedCertSha256 = captured,
                    allowInsecure = false
                )
                runCatching { app.repository.saveMeshNode(updated) }
                exitNode = updated
            } else {
                val updated = profile.copy(
                    pinnedCertSha256 = captured,
                    allowInsecure = false
                )
                runCatching { app.repository.saveProfile(updated) }
                effectiveProfile = updated
                runCatching {
                    app.settingsRepository.update {
                        it.copy(pinnedCertSha256 = captured, allowInsecure = false)
                    }
                }
            }
        }

        val configJson = XrayConfigBuilder.buildClientConfig(
            profile = effectiveProfile,
            settings = settings,
            effectivePin = effectivePin,
            exitNode = exitNode
        )

        // Build TUN interface
        val pfd = try {
            val builder = Builder()
                .setSession("SniMesh VPN")
                .setMtu(1500)
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(settings.remoteDns.ifBlank { "1.1.1.1" })
                .addDisallowedApplication(packageName)

            if (settings.ipv6Enabled) {
                builder.addAddress("fc00::1", 126)
                builder.addRoute("::", 0)
            }
            settings.excludedPackages.forEach { pkg ->
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: Exception) {
                }
            }
            builder.establish()
        } catch (e: Exception) {
            AppLogStore.error("VPN", "TUN establish failed: ${e.message}")
            ServiceStateBus.updateTunnel {
                it.copy(phase = TunnelPhase.ERROR, lastError = e.message)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        if (pfd == null) {
            val msg = "VPN permission revoked or TUN unavailable"
            AppLogStore.error("VPN", msg)
            ServiceStateBus.updateTunnel {
                it.copy(phase = TunnelPhase.ERROR, lastError = msg)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        tunInterface = pfd
        val tunFd = pfd.fd

        // hev-socks5-tunnel owns the TUN fd and forwards to Xray's SOCKS inbound;
        // Xray itself must not also consume the fd. Core sockets bypass the VPN
        // because our own package is disallowed above (socket-protect equivalent;
        // AndroidLibXrayLite has no protect callback).
        val coreStart = xrayBridge.startCore(
            configJson = configJson,
            tunFd = -1,
            protectFd = { fd -> if (fd >= 0) protect(fd) else false }
        )
        if (coreStart.isFailure) {
            val msg = coreStart.exceptionOrNull()?.message ?: "Xray-core startup failed"
            stopTunnelInternal(setDisconnected = false)
            ServiceStateBus.updateTunnel {
                it.copy(phase = TunnelPhase.ERROR, lastError = msg)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        // Forward TUN -> local SOCKS5 via hev-socks5-tunnel (JNI)
        run {
            val yamlFile = HevTunnelBridge.writeConfig(
                context = applicationContext,
                socksPort = XrayConfigBuilder.LOCAL_SOCKS_PORT,
                ipv6Enabled = settings.ipv6Enabled
            )
            val hevRes = HevTunnelBridge.start(yamlFile.absolutePath, tunFd)
            if (hevRes.isFailure) {
                val msg = "hev-socks5-tunnel failed: ${hevRes.exceptionOrNull()?.message}"
                AppLogStore.error("VPN", msg)
                stopTunnelInternal(setDisconnected = false)
                ServiceStateBus.updateTunnel {
                    it.copy(phase = TunnelPhase.ERROR, lastError = msg)
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

        }

        registerNetworkCallback()
        val now = System.currentTimeMillis()
        ServiceStateBus.updateTunnel {
            it.copy(
                phase = TunnelPhase.CONNECTED,
                connectedSinceMs = now,
                uploadBytesPerSec = 0,
                downloadBytesPerSec = 0,
                totalUploadBytes = 0,
                totalDownloadBytes = 0,
                trafficHistory = emptyList(),
                lastError = null
            )
        }
        AppLogStore.info("VPN", "Connected to ${profile.host}:${profile.port} (SNI=${settings.customSni.ifBlank { profile.sni }})")
        startStatsPolling()
    }

    private fun startStatsPolling() {
        statsJob?.cancel()
        statsJob = scope.launch {
            var lastHevTx = 0L
            var lastHevRx = 0L
            val nm = getSystemService(NotificationManager::class.java)
            while (isActive) {
                delay(1000)
                val xrayDelta = xrayBridge.queryOutboundTrafficDelta()
                val hevTotals = HevTunnelBridge.getStats()

                val upSec: Long
                val downSec: Long
                if (xrayDelta != null) {
                    upSec = xrayDelta.first.coerceAtLeast(0L)
                    downSec = xrayDelta.second.coerceAtLeast(0L)
                } else if (hevTotals != null) {
                    upSec = if (lastHevTx == 0L) 0L else (hevTotals.first - lastHevTx).coerceAtLeast(0L)
                    downSec = if (lastHevRx == 0L) 0L else (hevTotals.second - lastHevRx).coerceAtLeast(0L)
                    lastHevTx = hevTotals.first
                    lastHevRx = hevTotals.second
                } else {
                    continue
                }

                ServiceStateBus.updateTunnel { current ->
                    val history = (current.trafficHistory + TrafficSample(
                        timestampMs = System.currentTimeMillis(),
                        uploadBytesPerSec = upSec,
                        downloadBytesPerSec = downSec
                    )).takeLast(60)
                    current.copy(
                        uploadBytesPerSec = upSec,
                        downloadBytesPerSec = downSec,
                        totalUploadBytes = current.totalUploadBytes + upSec,
                        totalDownloadBytes = current.totalDownloadBytes + downSec,
                        trafficHistory = history
                    )
                }
                nm.notify(NOTIFICATION_ID, buildNotification(upSec, downSec))
            }
        }
    }

    private fun stopTunnelInternal(setDisconnected: Boolean) {
        startingOrConnected = false
        statsJob?.cancel()
        statsJob = null
        unregisterNetworkCallback()
        HevTunnelBridge.stop()
        xrayBridge.stopCore()
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        if (setDisconnected) {
            ServiceStateBus.updateTunnel {
                it.copy(
                    phase = TunnelPhase.DISCONNECTED,
                    connectedSinceMs = null,
                    uploadBytesPerSec = 0,
                    downloadBytesPerSec = 0
                )
            }
            AppLogStore.info("VPN", "Disconnected")
        }
    }

    private fun registerNetworkCallback() {
        if (networkCallbackRegistered) return
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(request, networkCallback)
            networkCallbackRegistered = true
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkCallback() {
        if (!networkCallbackRegistered) return
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm.unregisterNetworkCallback(networkCallback)
        } catch (_: Exception) {
        }
        networkCallbackRegistered = false
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_vpn),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(upBytesPerSec: Long, downBytesPerSec: Long): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SniMeshVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val text = getString(
            R.string.notif_vpn_speed,
            formatBytes(upBytesPerSec),
            formatBytes(downBytesPerSec)
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.notif_vpn_title))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.client_disconnect), stopIntent)
            .build()
    }

    override fun onRevoke() {
        scope.launch {
            stopTunnelInternal(setDisconnected = true)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onDestroy() {
        stopTunnelInternal(setDisconnected = true)
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "io.github.i7m7r8.snimesh.action.VPN_START"
        const val ACTION_STOP = "io.github.i7m7r8.snimesh.action.VPN_STOP"
        private const val CHANNEL_ID = "snimesh_vpn_channel"
        private const val NOTIFICATION_ID = 2001

        fun start(context: Context) {
            val intent = Intent(context, SniMeshVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, SniMeshVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        fun formatBytes(bytes: Long): String {
            if (bytes < 1024L) return "${bytes}B"
            val kb = bytes / 1024.0
            if (kb < 1024.0) return String.format("%.1fKB", kb)
            val mb = kb / 1024.0
            if (mb < 1024.0) return String.format("%.2fMB", mb)
            return String.format("%.2fGB", mb / 1024.0)
        }
    }
}
