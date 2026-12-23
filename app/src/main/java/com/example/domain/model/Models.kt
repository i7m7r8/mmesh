package io.github.i7m7r8.snimesh.domain.model

enum class TlsFingerprint(val value: String, val label: String) {
    CHROME("chrome", "Chrome"),
    FIREFOX("firefox", "Firefox"),
    IOS("ios", "iOS"),
    RANDOM("random", "Random");

    companion object {
        fun fromValue(raw: String?): TlsFingerprint =
            entries.firstOrNull { it.value.equals(raw, ignoreCase = true) } ?: CHROME
    }
}

enum class LogLevel(val xrayValue: String, val label: String) {
    DEBUG("debug", "Debug"),
    INFO("info", "Info"),
    WARNING("warning", "Warning"),
    ERROR("error", "Error"),
    NONE("none", "None");

    companion object {
        fun fromValue(raw: String?): LogLevel =
            entries.firstOrNull { it.xrayValue.equals(raw, ignoreCase = true) } ?: WARNING
    }
}

enum class AppLanguage(val code: String) {
    ENGLISH("en"),
    BENGALI("bn");

    companion object {
        fun fromCode(code: String?): AppLanguage =
            if (code == "bn") BENGALI else ENGLISH
    }
}

enum class TunnelPhase {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    STOPPING,
    ERROR
}

enum class ServerPhase {
    STOPPED,
    STARTING,
    RUNNING,
    ERROR
}

enum class PortMappingPhase {
    IDLE,
    PROBING,
    MAPPED,
    CGNAT_DETECTED,
    FAILED
}

data class ClientProfile(
    val id: Long = 0,
    val name: String,
    val host: String,
    val port: Int = 8443,
    val password: String,
    val sni: String = "",
    val allowInsecure: Boolean = false,
    val fingerprint: TlsFingerprint = TlsFingerprint.CHROME,
    val pinnedCertSha256: String = "",
    val lastLatencyMs: Long? = null,
    val lastPingError: String? = null,
    val updatedAt: Long = System.currentTimeMillis()
)

data class MeshNode(
    val id: Long = 0,
    val nodeUuid: String,
    val name: String,
    val virtualIp: String,
    val host: String,
    val port: Int = 8443,
    val password: String,
    val sni: String = "",
    val pinnedCertSha256: String = "",
    val allowInsecure: Boolean = false,
    val isHub: Boolean = false,
    val isExitNode: Boolean = false,
    val isOnline: Boolean? = null,
    val latencyMs: Long? = null,
    val uploadBytes: Long = 0,
    val downloadBytes: Long = 0,
    val lastSeenAt: Long? = null
)

data class SniPreset(
    val id: Long = 0,
    val domain: String,
    val label: String = ""
)

data class TrafficSample(
    val timestampMs: Long,
    val uploadBytesPerSec: Long,
    val downloadBytesPerSec: Long
)

data class LogEntry(
    val id: Long,
    val timestampMs: Long,
    val level: LogLevel,
    val tag: String,
    val message: String
)

data class CoreAvailability(
    val xrayAvailable: Boolean,
    val xrayVersion: String? = null,
    val xrayNote: String? = null,
    val hevTunnelAvailable: Boolean = false,
    val hevNote: String? = null
)

data class TunnelRuntimeState(
    val phase: TunnelPhase = TunnelPhase.DISCONNECTED,
    val connectedSinceMs: Long? = null,
    val activeProfileId: Long? = null,
    val uploadBytesPerSec: Long = 0,
    val downloadBytesPerSec: Long = 0,
    val totalUploadBytes: Long = 0,
    val totalDownloadBytes: Long = 0,
    val trafficHistory: List<TrafficSample> = emptyList(),
    val lastError: String? = null
)

enum class WorldwidePath { IPV6_DIRECT, IPV4_FORWARDED, IPV4_PUBLIC_UNVERIFIED, LAN_ONLY }

data class PortForwardState(
    val phase: PortMappingPhase = PortMappingPhase.IDLE,
    val lanIp: String = "",
    val externalIpUpnp: String? = null,
    val externalIpStun: String? = null,
    val mappedExternalPort: Int? = null,
    val protocolUsed: String? = null,
    val isCgnat: Boolean = false,
    val statusDetail: String? = null,
    val lastReachabilityOk: Boolean? = null,
    val lastReachabilityMs: Long? = null,
    val lastReachabilityError: String? = null,
    val leaseExpiresAtMs: Long? = null,
    val globalIpv6: String = "",
    /** Distinct STUN egress IPs in the last round; >1 = CGNAT pool. */
    val stunObservedIps: List<String> = emptyList(),
    /** Router reported no WAN IP (0.0.0.0/private/unknown). */
    val wanIpUnknown: Boolean = false
) {
    val shareHostIsLanOnly: Boolean
        get() = worldwidePath == WorldwidePath.LAN_ONLY

    /**
     * Which worldwide path is actually available right now. Never claim
     * worldwide on a LAN-only/CGNAT link.
     */
    val worldwidePath: WorldwidePath
        get() = when {
            globalIpv6.isNotBlank() -> WorldwidePath.IPV6_DIRECT
            !isCgnat && mappedExternalPort != null && bestExternalIp != null ->
                WorldwidePath.IPV4_FORWARDED
            !isCgnat && bestExternalIp != null -> WorldwidePath.IPV4_PUBLIC_UNVERIFIED
            else -> WorldwidePath.LAN_ONLY
        }

    /**
     * Host that may go in the share link. Under CGNAT the STUN address
     * (e.g. a rotating 103.234.202.x pool egress) looks public but is
     * NOT reachable inbound — sharing it is exactly the Throne/v2rayNG
     * "connection refused/timeout" bug. Prefer global IPv6 (true direct
     * worldwide), then verified forwarded IPv4, then LAN for same-WiFi.
     */
    val shareHost: String
        get() = when (worldwidePath) {
            WorldwidePath.IPV6_DIRECT -> globalIpv6
            WorldwidePath.IPV4_FORWARDED, WorldwidePath.IPV4_PUBLIC_UNVERIFIED ->
                bestExternalIp ?: lanIp
            WorldwidePath.LAN_ONLY -> lanIp
        }

    /** Mapped port only applies to the forwarded-IPv4 path. */
    fun sharePort(serverPort: Int): Int =
        if (worldwidePath == WorldwidePath.IPV4_FORWARDED) {
            mappedExternalPort ?: serverPort
        } else {
            serverPort
        }

    /**
     * Only a publicly routable IPv4 counts. A router with no WAN address
     * reports 0.0.0.0 via UPnP; sharing that as the server host makes
     * every client (Throne/v2rayNG) time out, so it is filtered here
     * along with private/CGNAT/reserved ranges.
     */
    val bestExternalIp: String?
        get() = externalIpStun?.takeIf { isUsableExternalIpv4(it) }
            ?: externalIpUpnp?.takeIf { isUsableExternalIpv4(it) }

    companion object {
        fun isUsableExternalIpv4(ip: String?): Boolean {
            if (ip.isNullOrBlank()) return false
            val parts = ip.trim().split(".")
            if (parts.size != 4) return false
            val b = parts.map { part ->
                if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return false
                part.toIntOrNull()?.takeIf { it in 0..255 } ?: return false
            }
            return when {
                b[0] == 0 -> false
                b[0] == 10 -> false
                b[0] == 127 -> false
                b[0] == 169 && b[1] == 254 -> false
                b[0] == 172 && b[1] in 16..31 -> false
                b[0] == 192 && b[1] == 168 -> false
                b[0] == 100 && b[1] in 64..127 -> false
                b[0] == 198 && b[1] in 18..19 -> false
                b[0] >= 224 -> false
                else -> true
            }
        }
    }
}

data class ConnectedClient(
    val id: String,
    val remoteAddress: String,
    val uploadBytes: Long,
    val downloadBytes: Long,
    val lastSeenAtMs: Long
)

data class ServerRuntimeState(
    val phase: ServerPhase = ServerPhase.STOPPED,
    val listenPort: Int = 8443,
    val fallbackPort: Int = 18080,
    val fallbackActive: Boolean = false,
    val connectedClients: List<ConnectedClient> = emptyList(),
    val lastError: String? = null,
    val portForward: PortForwardState = PortForwardState()
)

data class TlsCertInfo(
    val sha256Hex: String,
    val sha256Colon: String,
    val subject: String,
    val validUntilMs: Long,
    val certPath: String,
    val keyPath: String
)

data class SniProbeResult(
    val ok: Boolean,
    val latencyMs: Long? = null,
    val tlsProtocol: String? = null,
    val cipherSuite: String? = null,
    val certSha256: String? = null,
    val error: String? = null
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String
)

data class AppSettings(
    val activeProfileId: Long? = null,
    val customSni: String = "",
    val allowInsecure: Boolean = false,
    val fingerprint: TlsFingerprint = TlsFingerprint.CHROME,
    val pinnedCertSha256: String = "",
    val splitTunnelEnabled: Boolean = true,
    val remoteDns: String = "1.1.1.1",
    val fakeDnsEnabled: Boolean = false,
    val ipv6Enabled: Boolean = false,
    val sniffingEnabled: Boolean = true,
    val useExitNodeId: Long? = null,
    val excludedPackages: Set<String> = emptySet(),
    val serverPort: Int = 8443,
    val serverFallbackPort: Int = 18080,
    val serverShareSni: String = "www.cloudflare.com",
    val serverWakeLock: Boolean = false,
    val serverAllowExitTraffic: Boolean = true,
    // Explicit opt-in only: Trojan clients may reach the hub's LAN/private
    // ranges. Default false = LAN-pivot/SSRF block in server routing.
    val serverAllowLanAccess: Boolean = false,
    val myNodeName: String = "Android-Node",
    val myVirtualIp: String = "10.66.0.1",
    val logLevel: LogLevel = LogLevel.WARNING,
    val autostartOnBoot: Boolean = true,
    val autoStartServerOnLaunch: Boolean = true,
    val darkTheme: Boolean = true,
    val language: AppLanguage = AppLanguage.ENGLISH
)
