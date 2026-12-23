package io.github.i7m7r8.snimesh.service

import io.github.i7m7r8.snimesh.domain.model.ServerRuntimeState
import io.github.i7m7r8.snimesh.domain.model.TunnelRuntimeState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Shared in-process state bus between foreground services (VpnService, ServerService)
 * and Compose UI ViewModels.
 */
object ServiceStateBus {
    private val _tunnelState = MutableStateFlow(TunnelRuntimeState())
    val tunnelState: StateFlow<TunnelRuntimeState> = _tunnelState.asStateFlow()

    private val _serverState = MutableStateFlow(ServerRuntimeState())
    val serverState: StateFlow<ServerRuntimeState> = _serverState.asStateFlow()

    fun updateTunnel(transform: (TunnelRuntimeState) -> TunnelRuntimeState) {
        _tunnelState.update(transform)
    }

    fun updateServer(transform: (ServerRuntimeState) -> ServerRuntimeState) {
        _serverState.update(transform)
    }
}
