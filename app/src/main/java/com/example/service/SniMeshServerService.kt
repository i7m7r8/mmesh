package com.example.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.SniMeshApp
import com.example.core.AppLogStore
import com.example.core.FallbackHttpServer
import com.example.core.XrayConfigBuilder
import com.example.core.XrayCoreBridge
import com.example.domain.model.ServerPhase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Hub Server foreground service (NO TUN):
 * - Automatically stays alive when enabled (auto-start on app launch & boot)
 * - Starts local HTTP fallback server (127.0.0.1) for active-probe defense
 * - Ensures BouncyCastle self-signed TLS certificate exists
 * - Automatically runs UPnP-IGD / NAT-PMP / PCP port forwarding + STUN CGNAT check
 * - Watches ConnectivityManager for network switches and automatically re-maps port forwarding
 * - Launches Xray-core Trojan inbound on configured port (default 8443) when libv2ray.aar is present
 * - Removes router port mapping cleanly on stop
 */
class SniMeshServerService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var xrayBridge: XrayCoreBridge
    private val fallbackServer = FallbackHttpServer()
    private var wakeLock: PowerManager.WakeLock? = null
    private var portForwardObserveJob: Job? = null
    private var currentListenPort: Int = 8443
    private var networkCallbackRegistered = false
    private var lastNetwork: Network? = null
    @Volatile
    private var isStartingOrRunning = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (lastNetwork != null && lastNetwork != network && isStartingOrRunning) {
                val app = application as SniMeshApp
                AppLogStore.info("Server", "Network changed; re-running automatic port forward & STUN check")
                scope.launch {
                    delay(1000)
                    app.portForwardManager.setupMapping(currentListenPort)
                }
            }
            lastNetwork = network
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        xrayBridge = XrayCoreBridge(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                isStartingOrRunning = false
                scope.launch {
                    stopServerInternal()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            else -> {
                if (!isStartingOrRunning) {
                    isStartingOrRunning = true
                    startForeground(NOTIFICATION_ID, buildNotification(currentListenPort))
                    scope.launch { startServerInternal() }
                }
                return START_STICKY
            }
        }
    }

    private suspend fun startServerInternal() {
        val app = application as SniMeshApp
        val settings = app.settingsRepository.settingsFlow.first()
        val listenPort = settings.serverPort.takeIf { it in 1..65535 } ?: 8443
        val fallbackPort = settings.serverFallbackPort.takeIf { it in 1024..65535 } ?: 18080
        currentListenPort = listenPort

        ServiceStateBus.updateServer {
            it.copy(
                phase = ServerPhase.STARTING,
                listenPort = listenPort,
                fallbackPort = fallbackPort,
                lastError = null
            )
        }

        // Update notification with chosen port
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(listenPort))
        }

        // Acquire optional WakeLock
        if (settings.serverWakeLock) {
            acquireWakeLock()
        }

        // Mirror port forwarding state into ServiceStateBus
        portForwardObserveJob?.cancel()
        portForwardObserveJob = scope.launch {
            app.portForwardManager.state.collect { pf ->
                ServiceStateBus.updateServer { it.copy(portForward = pf) }
            }
        }

        // Start local HTTP fallback server (real TCP server on 127.0.0.1)
        val fbRes = fallbackServer.start(fallbackPort)
        ServiceStateBus.updateServer { it.copy(fallbackActive = fbRes.isSuccess) }

        // Ensure self-signed TLS cert & password exist
        val certInfo = runCatching { app.tlsCertificateManager.getOrCreateCertificate() }.getOrNull()
        val password = runCatching { app.secureStorage.getOrCreateServerPassword() }.getOrDefault("")
        val meshPeers = runCatching { app.repository.getAllMeshNodes() }.getOrDefault(emptyList())

        // Watch network switches for automatic re-forwarding
        registerNetworkCallback()

        // Run real UPnP-IGD / NAT-PMP / PCP + STUN check automatically
        scope.launch {
            runCatching { app.portForwardManager.setupMapping(listenPort) }
                .onFailure { AppLogStore.warn("PortForward", "Auto-mapping error: ${it.message}") }
        }

        // Start Xray-core server inbound (NO TUN) if core AAR is bundled
        val availability = xrayBridge.checkAvailability()
        if (!availability.xrayAvailable) {
            AppLogStore.info("Server", "Fallback HTTP & auto port forwarding active (libv2ray.aar standby)")
            ServiceStateBus.updateServer {
                it.copy(
                    phase = ServerPhase.RUNNING,
                    lastError = null
                )
            }
            return
        }

        if (certInfo == null || password.isBlank()) {
            val msg = "TLS certificate or password unavailable"
            AppLogStore.error("Server", msg)
            ServiceStateBus.updateServer {
                it.copy(phase = ServerPhase.ERROR, lastError = msg)
            }
            return
        }

        val configJson = XrayConfigBuilder.buildServerConfig(
            listenPort = listenPort,
            fallbackHttpPort = fallbackPort,
            password = password,
            certPath = certInfo.certPath,
            keyPath = certInfo.keyPath,
            meshPeers = meshPeers,
            allowExitTraffic = settings.serverAllowExitTraffic,
            logLevel = settings.logLevel.xrayValue
        )

        val xrayRes = xrayBridge.startCore(configJson = configJson, tunFd = -1)
        if (xrayRes.isFailure) {
            val msg = xrayRes.exceptionOrNull()?.message ?: "Xray server failed to start"
            AppLogStore.error("Server", "Xray server inbound error: $msg")
            ServiceStateBus.updateServer {
                it.copy(phase = ServerPhase.ERROR, lastError = msg)
            }
            return
        }

        ServiceStateBus.updateServer {
            it.copy(phase = ServerPhase.RUNNING, lastError = null)
        }
        AppLogStore.info("Server", "Trojan server running on port $listenPort (fallback 127.0.0.1:$fallbackPort)")
    }

    private suspend fun stopServerInternal() {
        val app = application as SniMeshApp
        isStartingOrRunning = false
        unregisterNetworkCallback()
        xrayBridge.stopCore()
        fallbackServer.stop()
        runCatching { app.portForwardManager.stopRenewalAndCleanup() }
        portForwardObserveJob?.cancel()
        portForwardObserveJob = null
        releaseWakeLock()
        ServiceStateBus.updateServer {
            it.copy(
                phase = ServerPhase.STOPPED,
                fallbackActive = false,
                connectedClients = emptyList()
            )
        }
        AppLogStore.info("Server", "Server stopped and port mappings removed")
    }

    private fun registerNetworkCallback() {
        if (networkCallbackRegistered) return
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(req, networkCallback)
            networkCallbackRegistered = true
        }
    }

    private fun unregisterNetworkCallback() {
        if (!networkCallbackRegistered) return
        runCatching {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback)
        }
        networkCallbackRegistered = false
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        runCatching {
            val pm = getSystemService(PowerManager::class.java)
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "SniMesh:ServerWakeLock").apply {
                setReferenceCounted(false)
                acquire(24L * 60L * 60L * 1000L)
            }
            AppLogStore.info("Server", "WakeLock acquired")
        }
    }

    private fun releaseWakeLock() {
        runCatching {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        }
        wakeLock = null
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_server),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(port: Int): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, SniMeshServerService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.notif_server_title))
            .setContentText(getString(R.string.notif_server_body, port))
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.server_stop), stopIntent)
            .build()
    }

    override fun onDestroy() {
        isStartingOrRunning = false
        unregisterNetworkCallback()
        fallbackServer.stop()
        xrayBridge.stopCore()
        releaseWakeLock()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.action.SERVER_START"
        const val ACTION_STOP = "com.example.action.SERVER_STOP"
        private const val CHANNEL_ID = "snimesh_server_channel"
        private const val NOTIFICATION_ID = 2002

        fun start(context: Context) {
            runCatching {
                val intent = Intent(context, SniMeshServerService::class.java).setAction(ACTION_START)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }

        fun stop(context: Context) {
            runCatching {
                val intent = Intent(context, SniMeshServerService::class.java).setAction(ACTION_STOP)
                context.startService(intent)
            }
        }
    }
}
