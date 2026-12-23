package io.github.i7m7r8.snimesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.People
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.i7m7r8.snimesh.R
import io.github.i7m7r8.snimesh.domain.model.PortForwardState
import io.github.i7m7r8.snimesh.domain.model.PortMappingPhase
import io.github.i7m7r8.snimesh.domain.model.WorldwidePath
import io.github.i7m7r8.snimesh.domain.model.ServerPhase
import io.github.i7m7r8.snimesh.service.SniMeshVpnService
import io.github.i7m7r8.snimesh.ui.SniMeshViewModel
import io.github.i7m7r8.snimesh.ui.components.CoreAvailabilityBanner
import io.github.i7m7r8.snimesh.ui.components.EmptyStateBox
import io.github.i7m7r8.snimesh.ui.components.QrDisplayDialog
import io.github.i7m7r8.snimesh.ui.components.SectionCard
import io.github.i7m7r8.snimesh.ui.components.StatusPill
import io.github.i7m7r8.snimesh.ui.theme.JetBrainsMono
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ServerScreen(
    viewModel: SniMeshViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val serverState by viewModel.serverState.collectAsStateWithLifecycle()
    val pfState by viewModel.portForwardState.collectAsStateWithLifecycle()
    val certInfo by viewModel.certInfo.collectAsStateWithLifecycle()
    val serverPassword by viewModel.serverPassword.collectAsStateWithLifecycle()
    val availability by viewModel.coreAvailability.collectAsStateWithLifecycle()
    val isRefreshing by viewModel.isRefreshingNetwork.collectAsStateWithLifecycle()
    val isGeneratingCert by viewModel.isGeneratingCert.collectAsStateWithLifecycle()

    var showQrDialog by remember { mutableStateOf(false) }
    var showRegenCertConfirm by remember { mutableStateOf(false) }
    var useMeshInviteFormat by remember { mutableStateOf(false) }
    var portText by remember(settings.serverPort) { mutableStateOf(settings.serverPort.toString()) }
    var fallbackPortText by remember(settings.serverFallbackPort) { mutableStateOf(settings.serverFallbackPort.toString()) }

    val isRunning = serverState.phase == ServerPhase.RUNNING || serverState.phase == ServerPhase.STARTING
    val shareLink = remember(
        serverPassword,
        settings.serverPort,
        settings.serverShareSni,
        pfState.externalIpStun,
        pfState.externalIpUpnp,
        pfState.lanIp,
        pfState.mappedExternalPort,
        pfState.globalIpv6,
        pfState.isCgnat,
        certInfo?.sha256Hex,
        settings.serverAllowExitTraffic,
        useMeshInviteFormat
    ) {
        viewModel.buildServerShareLink(includeMeshMetadata = useMeshInviteFormat)
    }

    val copiedMsg = stringResource(R.string.action_copied)

    fun copyToClipboard(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        viewModel.showMessage(copiedMsg)
    }

    Box(modifier = modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item { CoreAvailabilityBanner(availability = availability) }

            // Hub Server Controls
            item {
                SectionCard(
                    title = stringResource(R.string.server_title),
                    icon = Icons.Rounded.Dns,
                    trailing = {
                        StatusPill(
                            label = when (serverState.phase) {
                                ServerPhase.RUNNING -> stringResource(R.string.server_status_running)
                                ServerPhase.STARTING -> stringResource(R.string.server_status_starting)
                                ServerPhase.ERROR -> stringResource(R.string.status_error)
                                ServerPhase.STOPPED -> stringResource(R.string.server_status_stopped)
                            },
                            active = serverState.phase == ServerPhase.RUNNING,
                            color = when (serverState.phase) {
                                ServerPhase.RUNNING -> MaterialTheme.colorScheme.primary
                                ServerPhase.STARTING -> MaterialTheme.colorScheme.tertiary
                                ServerPhase.ERROR -> MaterialTheme.colorScheme.error
                                ServerPhase.STOPPED -> MaterialTheme.colorScheme.onSurfaceVariant
                            }
                        )
                    }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedTextField(
                            value = portText,
                            onValueChange = { raw ->
                                portText = raw.filter { it.isDigit() }
                                portText.toIntOrNull()?.takeIf { it in 1..65535 }?.let { p ->
                                    viewModel.updateSettings { it.copy(serverPort = p) }
                                }
                            },
                            label = { Text(stringResource(R.string.server_port_label)) },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp)
                        )
                        OutlinedTextField(
                            value = fallbackPortText,
                            onValueChange = { raw ->
                                fallbackPortText = raw.filter { it.isDigit() }
                                fallbackPortText.toIntOrNull()?.takeIf { it in 1024..65535 }?.let { p ->
                                    viewModel.updateSettings { it.copy(serverFallbackPort = p) }
                                }
                            },
                            label = { Text(stringResource(R.string.server_fallback_port_label)) },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp)
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = serverPassword,
                        onValueChange = {},
                        readOnly = true,
                        label = { Text(stringResource(R.string.server_password_label)) },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                        trailingIcon = {
                            Row {
                                IconButton(onClick = { copyToClipboard("Trojan Password", serverPassword) }) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = stringResource(R.string.action_copy))
                                }
                                IconButton(onClick = { viewModel.regenerateServerPassword() }) {
                                    Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.action_regenerate))
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )

                    Spacer(Modifier.height(8.dp))
                    SettingSwitchRow(
                        title = stringResource(R.string.server_auto_start_label),
                        checked = settings.autoStartServerOnLaunch,
                        onCheckedChange = { checked ->
                            viewModel.setAutoStartServerOnLaunch(checked)
                        }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.server_wakelock_label),
                        checked = settings.serverWakeLock,
                        onCheckedChange = { checked ->
                            viewModel.updateSettings { it.copy(serverWakeLock = checked) }
                        }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.server_allow_exit_label),
                        checked = settings.serverAllowExitTraffic,
                        onCheckedChange = { checked ->
                            viewModel.updateSettings { it.copy(serverAllowExitTraffic = checked) }
                        }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.server_allow_lan_label),
                        checked = settings.serverAllowLanAccess,
                        onCheckedChange = { checked ->
                            viewModel.updateSettings { it.copy(serverAllowLanAccess = checked) }
                        }
                    )
                    if (settings.serverAllowLanAccess) {
                        Text(
                            text = stringResource(R.string.server_allow_lan_warn),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }

                    if (!serverState.lastError.isNullOrBlank()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = serverState.lastError!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }

                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = {
                            if (isRunning) viewModel.stopServer() else viewModel.startServer()
                        },
                        colors = if (isRunning) {
                            ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            )
                        } else {
                            ButtonDefaults.buttonColors()
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .testTag("server_toggle_button"),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Text(
                            text = if (isRunning) {
                                stringResource(R.string.server_stop)
                            } else {
                                stringResource(R.string.server_start)
                            },
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                }
            }

            // Port Forwarding & Reachability
            item {
                val displayPf = if (isRunning) serverState.portForward else pfState
                SectionCard(
                    title = stringResource(R.string.server_pf_section),
                    icon = Icons.Rounded.Router,
                    trailing = {
                        IconButton(
                            onClick = { viewModel.refreshNetworkAndStun() },
                            enabled = !isRefreshing
                        ) {
                            if (isRefreshing) {
                                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.server_refresh_network))
                            }
                        }
                    }
                ) {
                    InfoKvRow(stringResource(R.string.server_lan_ip), displayPf.lanIp.ifBlank { stringResource(R.string.status_unknown) })
                    InfoKvRow(
                        stringResource(R.string.server_external_ip),
                        buildString {
                            append(displayPf.bestExternalIp ?: stringResource(R.string.status_unknown))
                            if (PortForwardState.isUsableExternalIpv4(displayPf.externalIpStun)) append(" (STUN)")
                            else if (PortForwardState.isUsableExternalIpv4(displayPf.externalIpUpnp)) append(" (UPnP)")
                        }
                    )
                    InfoKvRow(
                        stringResource(R.string.server_ipv6),
                        displayPf.globalIpv6.ifBlank { stringResource(R.string.status_none) }
                    )
                    InfoKvRow(
                        stringResource(R.string.server_worldwide_path),
                        stringResource(
                            when (displayPf.worldwidePath) {
                                WorldwidePath.IPV6_DIRECT -> R.string.server_path_ipv6
                                WorldwidePath.IPV4_FORWARDED -> R.string.server_path_ipv4_forwarded
                                WorldwidePath.IPV4_PUBLIC_UNVERIFIED -> R.string.server_path_ipv4_unverified
                                WorldwidePath.LAN_ONLY -> R.string.server_path_lan_only
                            }
                        )
                    )
                    InfoKvRow(
                        stringResource(R.string.server_forwarded_port),
                        displayPf.mappedExternalPort?.toString() ?: stringResource(R.string.status_none)
                    )
                    InfoKvRow(
                        stringResource(R.string.server_mapping_status),
                        when (displayPf.phase) {
                            PortMappingPhase.IDLE -> stringResource(R.string.server_mapping_idle)
                            PortMappingPhase.PROBING -> stringResource(R.string.server_mapping_probing)
                            PortMappingPhase.MAPPED -> stringResource(
                                R.string.server_mapping_success,
                                displayPf.protocolUsed ?: "UPnP"
                            )
                            PortMappingPhase.CGNAT_DETECTED -> stringResource(R.string.server_mapping_cgnat)
                            PortMappingPhase.FAILED -> stringResource(
                                R.string.server_mapping_failed,
                                displayPf.statusDetail ?: "Unavailable"
                            )
                        }
                    )

                    if ((displayPf.isCgnat || displayPf.phase == PortMappingPhase.CGNAT_DETECTED) && displayPf.worldwidePath == WorldwidePath.LAN_ONLY) {
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.75f),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.65f))
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.Top
                            ) {
                                Icon(
                                    Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.tertiary,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Column {
                                    Text(
                                        text = stringResource(
                                            R.string.server_cgnat_warning,
                                            settings.serverPort,
                                            displayPf.lanIp.ifBlank { "192.168.1.x" }
                                        ),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Spacer(Modifier.height(6.dp))
                                    Text(
                                        text = stringResource(
                                            R.string.server_manual_forward_guide,
                                            settings.serverPort,
                                            displayPf.lanIp.ifBlank { "192.168.1.x" }
                                        ),
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { viewModel.refreshNetworkAndStun() },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.Lan, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.server_refresh_network), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Button(
                            onClick = { viewModel.testServerReachability() },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("test_reachability_button")
                        ) {
                            Icon(Icons.Rounded.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.server_test_reachability), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }

                    displayPf.lastReachabilityOk?.let { ok ->
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = if (ok) {
                                stringResource(
                                    R.string.server_reachability_ok,
                                    settings.serverPort,
                                    displayPf.lastReachabilityMs ?: 0L
                                )
                            } else {
                                stringResource(
                                    R.string.server_reachability_fail,
                                    settings.serverPort,
                                    displayPf.lastReachabilityError ?: "Timeout"
                                )
                            },
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                            color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                        )
                    }
                }
            }

            // Self-Signed TLS Certificate Card
            item {
                SectionCard(
                    title = stringResource(R.string.server_cert_section),
                    icon = Icons.Rounded.VerifiedUser,
                    trailing = {
                        IconButton(
                            onClick = { showRegenCertConfirm = true },
                            enabled = !isGeneratingCert
                        ) {
                            if (isGeneratingCert) {
                                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.action_regenerate))
                            }
                        }
                    }
                ) {
                    val cert = certInfo
                    if (cert == null) {
                        Text(
                            text = stringResource(R.string.server_cert_generating),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        val validUntil = remember(cert.validUntilMs) {
                            SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(cert.validUntilMs))
                        }
                        Text(
                            text = stringResource(R.string.server_cert_sha256),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(4.dp))
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = cert.sha256Colon,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(onClick = { copyToClipboard("Cert SHA-256", cert.sha256Hex) }) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = stringResource(R.string.action_copy))
                                }
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.server_cert_valid_until, validUntil),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            // Share & QR Invite
            item {
                val linkReady = shareLink.isNotBlank()
                SectionCard(
                    title = stringResource(R.string.server_share_section),
                    icon = Icons.Rounded.Key
                ) {
                    @OptIn(ExperimentalLayoutApi::class)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !useMeshInviteFormat,
                            onClick = { useMeshInviteFormat = false },
                            label = { Text(stringResource(R.string.server_link_standard)) }
                        )
                        FilterChip(
                            selected = useMeshInviteFormat,
                            onClick = { useMeshInviteFormat = true },
                            label = { Text(stringResource(R.string.server_link_mesh)) }
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = settings.serverShareSni,
                        onValueChange = { sni -> viewModel.updateSettings { it.copy(serverShareSni = sni) } },
                        label = { Text(stringResource(R.string.server_share_sni)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )
                    val scopeText = when {
                        pfState.shareHostIsLanOnly -> stringResource(R.string.server_link_lan_only)
                        pfState.bestExternalIp == null && pfState.globalIpv6.isBlank() ->
                            stringResource(R.string.server_link_scope_unknown)
                        pfState.mappedExternalPort == null && pfState.globalIpv6.isBlank() -> stringResource(
                            R.string.server_link_scope_unmapped, settings.serverPort
                        )
                        else -> null
                    }
                    if (scopeText != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = scopeText,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                    ) {
                        Text(
                            text = if (linkReady) shareLink else stringResource(R.string.server_link_waiting),
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                            color = if (linkReady) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp)
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { copyToClipboard("SniMesh Invite", shareLink) },
                            enabled = linkReady,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_copy))
                        }
                        Button(
                            onClick = { showQrDialog = true },
                            enabled = linkReady,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("QR")
                        }
                        OutlinedButton(
                            onClick = {
                                val send = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_TEXT, shareLink)
                                }
                                context.startActivity(Intent.createChooser(send, "Share SniMesh Link"))
                            },
                            enabled = linkReady,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.action_share))
                        }
                    }
                }
            }

            // Connected Clients
            item {
                SectionCard(
                    title = stringResource(R.string.server_clients_section),
                    icon = Icons.Rounded.People
                ) {
                    if (serverState.connectedClients.isEmpty()) {
                        EmptyStateBox(
                            icon = Icons.Rounded.People,
                            message = stringResource(R.string.server_clients_empty)
                        )
                    } else {
                        serverState.connectedClients.forEach { client ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column {
                                    Text(client.id, style = MaterialTheme.typography.titleSmall)
                                    Text(
                                        client.remoteAddress,
                                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Text(
                                    text = "${SniMeshVpnService.formatBytes(client.uploadBytes)} / ${SniMeshVpnService.formatBytes(client.downloadBytes)}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono)
                                )
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    if (showQrDialog) {
        QrDisplayDialog(
            title = stringResource(R.string.server_share_section),
            content = shareLink,
            onCopy = {
                copyToClipboard("SniMesh Invite", shareLink)
                showQrDialog = false
            },
            onDismiss = { showQrDialog = false }
        )
    }

    if (showRegenCertConfirm) {
        AlertDialog(
            onDismissRequest = { showRegenCertConfirm = false },
            title = { Text(stringResource(R.string.action_regenerate)) },
            text = { Text(stringResource(R.string.server_cert_regen_confirm)) },
            confirmButton = {
                Button(onClick = {
                    viewModel.regenerateCertificate()
                    showRegenCertConfirm = false
                }) {
                    Text(stringResource(R.string.action_regenerate))
                }
            },
            dismissButton = {
                TextButton(onClick = { showRegenCertConfirm = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

@Composable
private fun InfoKvRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            modifier = Modifier.weight(1f),
            textAlign = androidx.compose.ui.text.style.TextAlign.End,
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}
