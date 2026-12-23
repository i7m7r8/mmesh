package io.github.i7m7r8.snimesh.core.portforward

import android.content.Context
import io.github.i7m7r8.snimesh.core.AppLogStore
import io.github.i7m7r8.snimesh.core.SniProbe
import io.github.i7m7r8.snimesh.domain.model.PortForwardState
import io.github.i7m7r8.snimesh.domain.model.PortMappingPhase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Coordinates automatic port forwarding (UPnP-IGD -> NAT-PMP -> PCP),
 * external IP verification via STUN, honest CGNAT detection, lease renewal,
 * and automatic mapping cleanup when the server stops.
 */
class PortForwardManager(private val context: Context) {

    private val upnp = UpnpIgdClient(context)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var renewalJob: Job? = null
    private var externalIpJob: Job? = null
    private var activeExternalPort: Int? = null
    private var activeInternalPort: Int? = null
    private var activeLanIp: String? = null
    private var activeGateway: UpnpGateway? = null
    private var activeProtocol: String? = null
    private val reachabilityInFlight = AtomicBoolean(false)
    private val setupInFlight = AtomicBoolean(false)
    @Volatile private var lastReachabilityAtMs = 0L
    @Volatile private var lastRefreshAtMs = 0L
    @Volatile private var lastSetupAtMs = 0L
    @Volatile private var lastSetupPort = -1

    private val _state = MutableStateFlow(
        PortForwardState(lanIp = NetworkInfoProvider.getLocalIpv4Address(), globalIpv6 = NetworkInfoProvider.getGlobalIpv6Address())
    )
    val state: StateFlow<PortForwardState> = _state.asStateFlow()

    suspend fun refreshNetworkAndStun() {
        val now = System.currentTimeMillis()
        if (now - lastRefreshAtMs < 10_000L) return
        lastRefreshAtMs = now
        val lanIp = NetworkInfoProvider.getLocalIpv4Address()
        val globalIpv6 = NetworkInfoProvider.getGlobalIpv6Address()
        _state.update { it.copy(lanIp = lanIp, globalIpv6 = globalIpv6) }
        val stunIps = StunClient.discoverExternalIps()
        val stunIp = stunIps.firstOrNull()
        val gw = upnp.discoverGateway()
        val upnpIp = gw?.let { upnp.getExternalIp(it) }
        val bestExt = stunIp ?: upnpIp
        val cgnat = isCgnatSituation(upnpIp, stunIp) || stunIps.size > 1
        _state.update { current ->
            current.copy(
                lanIp = lanIp,
                externalIpStun = stunIp ?: current.externalIpStun,
                externalIpUpnp = upnpIp ?: current.externalIpUpnp,
                stunObservedIps = stunIps.ifEmpty { current.stunObservedIps },
                wanIpUnknown = wanUnknown(upnpIp),
                isCgnat = cgnat,
                phase = if (cgnat) {
                    PortMappingPhase.CGNAT_DETECTED
                } else {
                    current.phase
                },
                statusDetail = when {
                    cgnat -> "Router WAN IP ($upnpIp) differs from STUN ($stunIp) or is private/CGNAT"
                    bestExt != null -> "External IP verified via ${if (stunIp != null) "STUN" else "UPnP"}"
                    else -> "Could not determine external IP"
                }
            )
        }
    }

    suspend fun setupMapping(port: Int) {
        // Connectivity callbacks (incl. our own VPN) fire repeatedly;
        // each used to re-run STUN+UPnP+mapping and spam the log.
        val now = System.currentTimeMillis()
        if (port == lastSetupPort && now - lastSetupAtMs < 30_000L) return
        if (!setupInFlight.compareAndSet(false, true)) return
        lastSetupAtMs = now
        lastSetupPort = port
        try { setupMappingInner(port) } finally { setupInFlight.set(false) }
    }

    private suspend fun setupMappingInner(port: Int) {
        stopRenewalAndCleanup(resetSetupThrottle = false)
        val lanIp = NetworkInfoProvider.getLocalIpv4Address()
        _state.update {
            it.copy(
                phase = PortMappingPhase.PROBING,
                lanIp = lanIp,
                mappedExternalPort = null,
                protocolUsed = null,
                statusDetail = "Discovering router gateway..."
            )
        }

        val stunIps = StunClient.discoverExternalIps()
        val stunIp = stunIps.firstOrNull()
        var mapped = false
        var upnpIp: String? = null
        var lastReason = "No UPnP/NAT-PMP/PCP gateway responded"

        // 1. Try UPnP-IGD
        val gw = upnp.discoverGateway()
        if (gw != null) {
            upnpIp = upnp.getExternalIp(gw)
            if (lanIp.isNotBlank()) {
                val res = upnp.addPortMapping(gw, lanIp, port, port, LEASE_SECONDS)
                if (res.isSuccess) {
                    // SOAP success alone is not proof. Only claim MAPPED after
                    // the gateway confirms the exact entry exists; otherwise
                    // clean up and fall through to NAT-PMP/PCP honestly.
                    val verified = upnp.verifyPortMapping(gw, port, lanIp, port)
                    if (verified) {
                        activeGateway = gw
                        activeExternalPort = port
                        activeInternalPort = port
                        activeLanIp = lanIp
                        activeProtocol = "UPnP-IGD"
                        mapped = true
                    } else {
                        lastReason = "UPnP accepted AddPortMapping but " +
                            "GetSpecificPortMappingEntry did not confirm TCP $port -> $lanIp:$port"
                        AppLogStore.warn("PortForward", lastReason)
                        upnp.deletePortMapping(gw, port)
                    }
                } else {
                    lastReason = res.exceptionOrNull()?.message ?: "UPnP AddPortMapping failed"
                }
            }
        }

        // 2. Fallback: NAT-PMP
        val gatewayIp = NetworkInfoProvider.getGatewayIpv4Address(context)
        if (!mapped && !gatewayIp.isNullOrBlank()) {
            val natPmp = NatPmpPcpClient.mapNatPmp(gatewayIp, port, port, LEASE_SECONDS)
            if (natPmp.isSuccess) {
                val r = natPmp.getOrThrow()
                if (upnpIp == null) upnpIp = r.externalIp
                activeExternalPort = r.externalPort
                activeInternalPort = port
                activeLanIp = lanIp
                activeProtocol = r.protocol
                mapped = true
            } else {
                // 3. Fallback: PCP
                if (lanIp.isNotBlank()) {
                    val pcp = NatPmpPcpClient.mapPcp(gatewayIp, lanIp, port, port, LEASE_SECONDS)
                    if (pcp.isSuccess) {
                        val r = pcp.getOrThrow()
                        if (upnpIp == null) upnpIp = r.externalIp
                        activeExternalPort = r.externalPort
                activeInternalPort = port
                activeLanIp = lanIp
                        activeProtocol = r.protocol
                        mapped = true
                    } else {
                        lastReason = pcp.exceptionOrNull()?.message ?: lastReason
                    }
                }
            }
        }

        val cgnat = isCgnatSituation(upnpIp, stunIp) || stunIps.size > 1
        val leaseExpiry = if (mapped) System.currentTimeMillis() + LEASE_SECONDS * 1000L else null
        val phase = when {
            cgnat -> PortMappingPhase.CGNAT_DETECTED
            mapped -> PortMappingPhase.MAPPED
            else -> PortMappingPhase.FAILED
        }
        _state.update {
            it.copy(
                phase = phase,
                lanIp = lanIp,
                globalIpv6 = NetworkInfoProvider.getGlobalIpv6Address(),
                externalIpUpnp = upnpIp ?: it.externalIpUpnp,
                externalIpStun = stunIp ?: it.externalIpStun,
                stunObservedIps = stunIps.ifEmpty { it.stunObservedIps },
                wanIpUnknown = wanUnknown(upnpIp),
                mappedExternalPort = if (mapped) activeExternalPort else null,
                protocolUsed = if (mapped) activeProtocol else null,
                isCgnat = cgnat,
                leaseExpiresAtMs = leaseExpiry,
                statusDetail = when {
                    cgnat -> "CGNAT detected (WAN=${upnpIp ?: "private"}, STUN=${stunIp ?: "unknown"})"
                    mapped && activeProtocol == "UPnP-IGD" ->
                        "Port $port mapped via UPnP-IGD (verified on gateway)"
                    mapped -> "Port $port mapped via $activeProtocol (confirmed by gateway response)"
                    else -> lastReason
                }
            )
        }

        if (mapped) {
            startLeaseRenewal(port, lanIp)
        }
        // External IP must not stay unknown/0.0.0.0 because the one STUN
        // round at setup hit a DNS outage (device log: repeated
        // "Unable to resolve host", success minutes later). Keep retrying
        // in background until a usable public IP is known, then keep it
        // fresh at a slow cadence while the server/mapping lives. The
        // share link reads bestExternalIp from this state, so it heals
        // itself without the user tapping refresh.
        startExternalIpRefresh()
        scope.launch { testReachability(port) }
    }

    private fun startExternalIpRefresh() {
        externalIpJob?.cancel()
        externalIpJob = scope.launch {
            var failures = 0
            while (isActive) {
                val known = _state.value.bestExternalIp != null || _state.value.globalIpv6.isNotBlank()
                delay(when {
                    known || _state.value.isCgnat -> 600_000L
                    failures < 3 -> 20_000L
                    failures < 6 -> 60_000L
                    else -> 300_000L
                })
                val stunIps = StunClient.discoverExternalIps()
                val stunIp = stunIps.firstOrNull()
                val gw = activeGateway ?: upnp.discoverGateway()
                val upnpIp = gw?.let { upnp.getExternalIp(it) }
                if (stunIp == null && upnpIp == null) { failures++; continue }
                failures = 0
                val cgnat = isCgnatSituation(upnpIp, stunIp) || stunIps.size > 1
                _state.update { current ->
                    current.copy(
                        globalIpv6 = NetworkInfoProvider.getGlobalIpv6Address(),
                        externalIpStun = stunIp ?: current.externalIpStun,
                        externalIpUpnp = upnpIp ?: current.externalIpUpnp,
                        stunObservedIps = stunIps.ifEmpty { current.stunObservedIps },
                        wanIpUnknown = wanUnknown(upnpIp),
                        isCgnat = cgnat,
                        phase = when {
                            cgnat -> PortMappingPhase.CGNAT_DETECTED
                            current.phase == PortMappingPhase.CGNAT_DETECTED &&
                                current.mappedExternalPort != null -> PortMappingPhase.MAPPED
                            else -> current.phase
                        }
                    )
                }
            }
        }
    }

    private fun startLeaseRenewal(port: Int, lanIp: String) {
        renewalJob?.cancel()
        renewalJob = scope.launch {
            while (isActive) {
                delay((LEASE_SECONDS * 1000L) / 2)
                when (activeProtocol) {
                    "UPnP-IGD" -> {
                        val gw = activeGateway ?: break
                        val res = upnp.addPortMapping(gw, lanIp, port, port, LEASE_SECONDS)
                        val verified = res.isSuccess && upnp.verifyPortMapping(gw, port, lanIp, port)
                        if (verified) {
                            _state.update { it.copy(leaseExpiresAtMs = System.currentTimeMillis() + LEASE_SECONDS * 1000L) }
                        } else {
                            _state.update {
                                it.copy(
                                    phase = PortMappingPhase.FAILED,
                                    mappedExternalPort = null,
                                    protocolUsed = null,
                                    leaseExpiresAtMs = null,
                                    statusDetail = "UPnP lease renewal could not be verified on gateway"
                                )
                            }
                            break
                        }
                    }
                    "NAT-PMP" -> {
                        val gwIp = NetworkInfoProvider.getGatewayIpv4Address(context) ?: break
                        val res = NatPmpPcpClient.mapNatPmp(gwIp, port, port, LEASE_SECONDS)
                        if (res.isSuccess) {
                            _state.update { it.copy(leaseExpiresAtMs = System.currentTimeMillis() + LEASE_SECONDS * 1000L) }
                        }
                    }
                    "PCP" -> {
                        val gwIp = NetworkInfoProvider.getGatewayIpv4Address(context) ?: break
                        val res = NatPmpPcpClient.mapPcp(gwIp, lanIp, port, port, LEASE_SECONDS)
                        if (res.isSuccess) {
                            _state.update { it.copy(leaseExpiresAtMs = System.currentTimeMillis() + LEASE_SECONDS * 1000L) }
                        }
                    }
                }
            }
        }
    }

    suspend fun stopRenewalAndCleanup(resetSetupThrottle: Boolean = true) {
        if (resetSetupThrottle) lastSetupAtMs = 0L
        renewalJob?.cancel()
        renewalJob = null
        externalIpJob?.cancel()
        externalIpJob = null
        val gw = activeGateway
        val port = activeExternalPort
        val internalPort = activeInternalPort
        val lanIp = activeLanIp
        val proto = activeProtocol
        activeGateway = null
        activeExternalPort = null
        activeInternalPort = null
        activeLanIp = null
        activeProtocol = null

        if (port != null && proto == "UPnP-IGD" && gw != null) {
            upnp.deletePortMapping(gw, port)
        } else if (internalPort != null && proto == "NAT-PMP") {
            NetworkInfoProvider.getGatewayIpv4Address(context)?.let { gwIp ->
                NatPmpPcpClient.mapNatPmp(gwIp, internalPort, 0, lifetimeSec = 0)
            }
        } else if (internalPort != null && proto == "PCP" && !lanIp.isNullOrBlank()) {
            NetworkInfoProvider.getGatewayIpv4Address(context)?.let { gwIp ->
                NatPmpPcpClient.mapPcp(gwIp, lanIp, internalPort, 0, lifetimeSec = 0)
            }
        }
        _state.update {
            it.copy(
                phase = PortMappingPhase.IDLE,
                mappedExternalPort = null,
                protocolUsed = null,
                leaseExpiresAtMs = null,
                statusDetail = null
            )
        }
    }

    suspend fun testReachability(port: Int) {
        val now = System.currentTimeMillis()
        if (now - lastReachabilityAtMs < 15_000L) return
        if (!reachabilityInFlight.compareAndSet(false, true)) return
        lastReachabilityAtMs = now
        try { testReachabilityInner(port) } finally { reachabilityInFlight.set(false) }
    }

    private suspend fun testReachabilityInner(port: Int) {
        val targetIp = _state.value.bestExternalIp ?: _state.value.lanIp
        if (targetIp.isBlank()) {
            _state.update {
                it.copy(lastReachabilityOk = false, lastReachabilityError = "No IP address available")
            }
            return
        }
        AppLogStore.info("Reachability", "Testing TCP $targetIp:$port")
        val res = SniProbe.tcpPing(targetIp, port, timeoutMs = 4000)
        res.onSuccess { ms ->
            AppLogStore.info("Reachability", "OK $targetIp:$port in ${ms}ms")
            _state.update {
                it.copy(lastReachabilityOk = true, lastReachabilityMs = ms, lastReachabilityError = null)
            }
        }.onFailure { err ->
            AppLogStore.warn("Reachability", "FAIL $targetIp:$port: ${err.message}")
            _state.update { current ->
                val cgnat = current.isCgnat ||
                    (targetIp == current.bestExternalIp &&
                        (current.wanIpUnknown || current.stunObservedIps.size > 1))
                current.copy(
                    lastReachabilityOk = false,
                    lastReachabilityMs = null,
                    lastReachabilityError = err.message ?: "Connection refused/timeout",
                    isCgnat = cgnat,
                    phase = if (cgnat) PortMappingPhase.CGNAT_DETECTED else current.phase,
                    statusDetail = if (cgnat) {
                        "CGNAT/double-NAT: $targetIp:$port unreachable from outside; " +
                            "custom SNI cannot bypass this"
                    } else current.statusDetail
                )
            }
        }
    }

    private fun wanUnknown(upnpIp: String?): Boolean =
        upnpIp.isNullOrBlank() || upnpIp == "0.0.0.0" || upnpIp.startsWith("0.") ||
            NetworkInfoProvider.isPrivateOrCgnatIpv4(upnpIp)

    private fun isCgnatSituation(upnpIp: String?, stunIp: String?): Boolean {
        // 0.0.0.0/0.x is router "WAN unknown" placeholder, not CGNAT proof.
        val wan = upnpIp?.takeUnless { it == "0.0.0.0" || it.startsWith("0.") }
        if (!wan.isNullOrBlank() && NetworkInfoProvider.isPrivateOrCgnatIpv4(wan)) return true
        if (!stunIp.isNullOrBlank() && NetworkInfoProvider.isCgnatRange(stunIp)) return true
        if (!wan.isNullOrBlank() && !stunIp.isNullOrBlank() && wan != stunIp) return true
        return false
    }

    companion object {
        private const val LEASE_SECONDS = 3600
    }
}
