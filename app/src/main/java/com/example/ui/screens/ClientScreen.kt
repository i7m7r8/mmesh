package io.github.i7m7r8.snimesh.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shuffle
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.i7m7r8.snimesh.R
import io.github.i7m7r8.snimesh.domain.model.TlsFingerprint
import io.github.i7m7r8.snimesh.domain.model.TunnelPhase
import io.github.i7m7r8.snimesh.service.SniMeshVpnService
import io.github.i7m7r8.snimesh.ui.SniMeshViewModel
import io.github.i7m7r8.snimesh.ui.components.CoreAvailabilityBanner
import io.github.i7m7r8.snimesh.ui.components.SectionCard
import io.github.i7m7r8.snimesh.ui.components.StatusPill
import io.github.i7m7r8.snimesh.ui.components.TrafficChart
import io.github.i7m7r8.snimesh.ui.components.formatDuration
import io.github.i7m7r8.snimesh.ui.theme.JetBrainsMono
import kotlinx.coroutines.delay

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun ClientScreen(
    viewModel: SniMeshViewModel,
    onRequestConnect: () -> Unit,
    onOpenProfiles: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val profiles by viewModel.profiles.collectAsStateWithLifecycle()
    val meshNodes by viewModel.meshNodes.collectAsStateWithLifecycle()
    val presets by viewModel.sniPresets.collectAsStateWithLifecycle()
    val tunnel by viewModel.tunnelState.collectAsStateWithLifecycle()
    val availability by viewModel.coreAvailability.collectAsStateWithLifecycle()
    val probeResult by viewModel.sniProbeResult.collectAsStateWithLifecycle()
    val isProbingSni by viewModel.isProbingSni.collectAsStateWithLifecycle()
    val pingResult by viewModel.pingResult.collectAsStateWithLifecycle()
    val isPinging by viewModel.isPinging.collectAsStateWithLifecycle()
    val installedApps by viewModel.installedApps.collectAsStateWithLifecycle()

    val activeProfile = profiles.firstOrNull { it.id == settings.activeProfileId }
    val exitNodes = meshNodes.filter { it.isExitNode }

    var showAddPresetDialog by remember { mutableStateOf(false) }
    var showAppSelectorDialog by remember { mutableStateOf(false) }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(tunnel.phase) {
        while (tunnel.phase == TunnelPhase.CONNECTED) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                CoreAvailabilityBanner(availability = availability)
            }

            // Hero Status + Animated Connect Button
            item {
                ConnectHeroCard(
                    phase = tunnel.phase,
                    connectedSinceMs = tunnel.connectedSinceMs,
                    nowMs = nowMs,
                    lastError = tunnel.lastError,
                    activeProfileName = activeProfile?.name,
                    activeProfileHost = activeProfile?.let { "${it.host}:${it.port}" },
                    onToggleConnect = {
                        if (tunnel.phase == TunnelPhase.CONNECTED || tunnel.phase == TunnelPhase.CONNECTING) {
                            viewModel.stopVpn()
                        } else {
                            onRequestConnect()
                        }
                    },
                    onOpenProfiles = onOpenProfiles
                )
            }

            // Live Speed + Graph + Ping
            item {
                SectionCard(
                    title = stringResource(R.string.client_traffic_graph),
                    icon = Icons.Rounded.Speed,
                    trailing = {
                        OutlinedButton(
                            onClick = { viewModel.runPingTest() },
                            enabled = !isPinging,
                            modifier = Modifier.testTag("client_ping_button"),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            if (isPinging) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Rounded.NetworkCheck,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.client_ping_test))
                        }
                    }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        SpeedStatTile(
                            label = stringResource(R.string.client_upload),
                            speed = "${SniMeshVpnService.formatBytes(tunnel.uploadBytesPerSec)}/s",
                            total = SniMeshVpnService.formatBytes(tunnel.totalUploadBytes),
                            icon = Icons.Rounded.ArrowUpward,
                            modifier = Modifier.weight(1f)
                        )
                        SpeedStatTile(
                            label = stringResource(R.string.client_download),
                            speed = "${SniMeshVpnService.formatBytes(tunnel.downloadBytesPerSec)}/s",
                            total = SniMeshVpnService.formatBytes(tunnel.totalDownloadBytes),
                            icon = Icons.Rounded.ArrowDownward,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    TrafficChart(samples = tunnel.trafficHistory)
                    pingResult?.let { result ->
                        Spacer(Modifier.height(10.dp))
                        val text = result.fold(
                            onSuccess = { stringResource(R.string.client_ping_result, it) },
                            onFailure = { stringResource(R.string.client_ping_fail, it.message ?: "Error") }
                        )
                        Text(
                            text = text,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                            color = if (result.isSuccess) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                        )
                    }
                }
            }

            // Custom SNI & TLS Settings
            item {
                SectionCard(
                    title = stringResource(R.string.client_sni_section),
                    icon = Icons.Rounded.Security
                ) {
                    OutlinedTextField(
                        value = settings.customSni,
                        onValueChange = { viewModel.setCustomSni(it) },
                        label = { Text(stringResource(R.string.client_sni_hint)) },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("custom_sni_input"),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { viewModel.pickRandomSni() },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("random_sni_button")
                        ) {
                            Icon(Icons.Rounded.Shuffle, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.client_sni_random), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Button(
                            onClick = { viewModel.probeCustomSni() },
                            enabled = !isProbingSni,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("test_sni_button")
                        ) {
                            if (isProbingSni) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary
                                )
                            } else {
                                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(16.dp))
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.client_sni_test), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }

                    probeResult?.let { probe ->
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (probe.ok) {
                                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                            } else {
                                MaterialTheme.colorScheme.errorContainer
                            }
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp)
                            ) {
                                Text(
                                    text = if (probe.ok) {
                                        stringResource(
                                            R.string.client_sni_probe_ok,
                                            probe.latencyMs ?: 0L,
                                            probe.tlsProtocol ?: "TLS"
                                        )
                                    } else {
                                        stringResource(
                                            R.string.client_sni_probe_fail,
                                            probe.error ?: "Unknown"
                                        )
                                    },
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                                    color = if (probe.ok) {
                                        MaterialTheme.colorScheme.onPrimaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.onErrorContainer
                                    }
                                )
                                probe.certSha256?.let { sha ->
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = "SHA-256: ${sha.take(32)}...",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = stringResource(R.string.client_sni_presets),
                            style = MaterialTheme.typography.labelLarge
                        )
                        TextButton(onClick = { showAddPresetDialog = true }) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.client_sni_add_preset))
                        }
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        presets.forEach { preset ->
                            InputChip(
                                selected = settings.customSni.equals(preset.domain, ignoreCase = true),
                                onClick = { viewModel.setCustomSni(preset.domain) },
                                label = { Text(preset.domain, maxLines = 1) },
                                trailingIcon = {
                                    IconButton(
                                        onClick = { viewModel.deleteSniPreset(preset.id) }
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Close,
                                            contentDescription = stringResource(R.string.action_delete),
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = stringResource(R.string.client_fingerprint),
                        style = MaterialTheme.typography.labelLarge
                    )
                    Spacer(Modifier.height(6.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TlsFingerprint.entries.forEach { fp ->
                            FilterChip(
                                selected = settings.fingerprint == fp,
                                onClick = { viewModel.setFingerprint(fp) },
                                label = { Text(fp.label) }
                            )
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = settings.pinnedCertSha256,
                        onValueChange = { viewModel.setPinnedCertSha256(it) },
                        label = { Text(stringResource(R.string.client_cert_pin)) },
                        placeholder = { Text(stringResource(R.string.client_cert_pin_hint)) },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )

                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (settings.allowInsecure) Icons.Rounded.WarningAmber else Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = if (settings.allowInsecure) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.client_allow_insecure),
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                        Switch(
                            checked = settings.allowInsecure,
                            onCheckedChange = { viewModel.setAllowInsecure(it) }
                        )
                    }
                    if (settings.allowInsecure) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.client_allow_insecure_warn),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                }
            }

            // Routing & Tunnel Options
            item {
                SectionCard(
                    title = stringResource(R.string.client_routing_section),
                    icon = Icons.Rounded.Tune
                ) {
                    SettingSwitchRow(
                        title = stringResource(R.string.client_split_tunnel),
                        checked = settings.splitTunnelEnabled,
                        onCheckedChange = { viewModel.setSplitTunnel(it) }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.client_fake_dns),
                        checked = settings.fakeDnsEnabled,
                        onCheckedChange = { viewModel.setFakeDns(it) }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.client_ipv6),
                        checked = settings.ipv6Enabled,
                        onCheckedChange = { viewModel.setIpv6(it) }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.client_sniffing),
                        checked = settings.sniffingEnabled,
                        onCheckedChange = { viewModel.setSniffing(it) }
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = settings.remoteDns,
                        onValueChange = { viewModel.setRemoteDns(it) },
                        label = { Text(stringResource(R.string.client_remote_dns)) },
                        leadingIcon = { Icon(Icons.Rounded.Dns, contentDescription = null) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                viewModel.loadInstalledApps()
                                showAppSelectorDialog = true
                            }
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.Apps, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text(
                                        text = stringResource(R.string.client_per_app_proxy),
                                        style = MaterialTheme.typography.titleSmall
                                    )
                                    Text(
                                        text = stringResource(R.string.client_per_app_summary, settings.excludedPackages.size),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            TextButton(onClick = {
                                viewModel.loadInstalledApps()
                                showAppSelectorDialog = true
                            }) {
                                Text(stringResource(R.string.action_edit))
                            }
                        }
                    }

                    if (exitNodes.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.Hub, contentDescription = null, modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.client_use_exit_node),
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = settings.useExitNodeId == null,
                                onClick = { viewModel.setUseExitNode(null) },
                                label = { Text(stringResource(R.string.status_none)) }
                            )
                            exitNodes.forEach { node ->
                                FilterChip(
                                    selected = settings.useExitNodeId == node.id,
                                    onClick = { viewModel.setUseExitNode(node.id) },
                                    label = { Text("${node.name} (${node.virtualIp})") }
                                )
                            }
                        }
                    }
                }
            }

            // Always-on VPN / Kill Switch guidance
            item {
                SectionCard(
                    title = stringResource(R.string.client_kill_switch_title),
                    icon = Icons.Rounded.Lock
                ) {
                    Text(
                        text = stringResource(R.string.client_kill_switch_desc),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                            }
                        }
                    ) {
                        Text(stringResource(R.string.client_open_vpn_settings))
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    if (showAddPresetDialog) {
        var domain by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showAddPresetDialog = false },
            title = { Text(stringResource(R.string.client_sni_add_preset)) },
            text = {
                OutlinedTextField(
                    value = domain,
                    onValueChange = { domain = it },
                    label = { Text("Domain (e.g. cdn.example.com)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(onClick = {
                    if (domain.isNotBlank()) {
                        viewModel.addSniPreset(domain)
                        showAddPresetDialog = false
                    }
                }) {
                    Text(stringResource(R.string.action_add))
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddPresetDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    if (showAppSelectorDialog) {
        AlertDialog(
            onDismissRequest = { showAppSelectorDialog = false },
            title = { Text(stringResource(R.string.client_per_app_proxy)) },
            text = {
                LazyColumn(modifier = Modifier.height(340.dp)) {
                    items(installedApps, key = { it.packageName }) { appInfo ->
                        val excluded = appInfo.packageName in settings.excludedPackages
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { viewModel.toggleExcludedPackage(appInfo.packageName) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = excluded,
                                onCheckedChange = { viewModel.toggleExcludedPackage(appInfo.packageName) }
                            )
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(appInfo.label, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(
                                    appInfo.packageName,
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { showAppSelectorDialog = false }) {
                    Text(stringResource(R.string.action_close))
                }
            }
        )
    }
}

@Composable
private fun ConnectHeroCard(
    phase: TunnelPhase,
    connectedSinceMs: Long?,
    nowMs: Long,
    lastError: String?,
    activeProfileName: String?,
    activeProfileHost: String?,
    onToggleConnect: () -> Unit,
    onOpenProfiles: () -> Unit
) {
    val isConnected = phase == TunnelPhase.CONNECTED
    val isConnecting = phase == TunnelPhase.CONNECTING || phase == TunnelPhase.STOPPING
    val ringColor by animateColorAsState(
        targetValue = when (phase) {
            TunnelPhase.CONNECTED -> MaterialTheme.colorScheme.primary
            TunnelPhase.CONNECTING, TunnelPhase.STOPPING -> MaterialTheme.colorScheme.tertiary
            TunnelPhase.ERROR -> MaterialTheme.colorScheme.error
            TunnelPhase.DISCONNECTED -> MaterialTheme.colorScheme.outline
        },
        label = "ringColor"
    )
    val statusColor by animateColorAsState(
        targetValue = when (phase) {
            TunnelPhase.CONNECTED -> MaterialTheme.colorScheme.primary
            TunnelPhase.CONNECTING, TunnelPhase.STOPPING -> MaterialTheme.colorScheme.tertiary
            TunnelPhase.ERROR -> MaterialTheme.colorScheme.error
            TunnelPhase.DISCONNECTED -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "statusColor"
    )
    val pulseTransition = rememberInfiniteTransition(label = "pulse")
    val pulseFraction by pulseTransition.animateFloat(
        initialValue = 0.85f,
        targetValue = 1.18f,
        animationSpec = infiniteRepeatable(
            animation = tween(1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulseFraction"
    )
    val pulseAlpha by pulseTransition.animateFloat(
        initialValue = 0.45f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulseAlpha"
    )

    val statusText = when (phase) {
        TunnelPhase.CONNECTED -> stringResource(R.string.client_status_connected)
        TunnelPhase.CONNECTING -> stringResource(R.string.client_status_connecting)
        TunnelPhase.STOPPING -> stringResource(R.string.client_status_stopping)
        TunnelPhase.ERROR -> stringResource(R.string.status_error)
        TunnelPhase.DISCONNECTED -> stringResource(R.string.client_status_disconnected)
    }

    SectionCard {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusPill(
                    label = statusText,
                    active = isConnected,
                    color = statusColor
                )
                if (isConnected && connectedSinceMs != null) {
                    Text(
                        text = "${stringResource(R.string.client_session_time)} ${formatDuration(nowMs - connectedSinceMs)}",
                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMono),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(Modifier.height(18.dp))

            Box(
                modifier = Modifier.size(164.dp),
                contentAlignment = Alignment.Center
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val baseRadius = size.minDimension / 2.55f
                    if (isConnected || isConnecting) {
                        drawCircle(
                            color = ringColor.copy(alpha = pulseAlpha),
                            radius = baseRadius * pulseFraction,
                            style = Stroke(width = 4.dp.toPx())
                        )
                    }
                    drawCircle(
                        color = ringColor.copy(alpha = 0.25f),
                        radius = baseRadius * 1.06f,
                        style = Stroke(width = 2.dp.toPx())
                    )
                }

                Box(
                    modifier = Modifier
                        .size(116.dp)
                        .shadow(elevation = if (isConnected) 14.dp else 4.dp, shape = CircleShape)
                        .clip(CircleShape)
                        .background(
                            Brush.radialGradient(
                                colors = if (isConnected) {
                                    listOf(
                                        MaterialTheme.colorScheme.primary,
                                        MaterialTheme.colorScheme.primaryContainer
                                    )
                                } else {
                                    listOf(
                                        MaterialTheme.colorScheme.surfaceContainerHigh,
                                        MaterialTheme.colorScheme.surfaceVariant
                                    )
                                }
                            )
                        )
                        .clickable(onClick = onToggleConnect)
                        .testTag("client_connect_button"),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = Icons.Rounded.PowerSettingsNew,
                            contentDescription = if (isConnected) {
                                stringResource(R.string.client_disconnect)
                            } else {
                                stringResource(R.string.client_connect)
                            },
                            tint = if (isConnected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(38.dp)
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (isConnected) {
                                stringResource(R.string.client_disconnect)
                            } else {
                                stringResource(R.string.client_connect)
                            },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = if (isConnected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            if (!lastError.isNullOrBlank()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }

            Spacer(Modifier.height(14.dp))

            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenProfiles)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.client_current_profile),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = activeProfileName ?: stringResource(R.string.client_no_profile),
                            style = MaterialTheme.typography.titleSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (activeProfileHost != null) {
                            Text(
                                text = activeProfileHost,
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    TextButton(onClick = onOpenProfiles) {
                        Text(stringResource(R.string.nav_profiles))
                    }
                }
            }
        }
    }
}

@Composable
private fun SpeedStatTile(
    label: String,
    speed: String,
    total: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(4.dp))
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(Modifier.height(4.dp))
            AnimatedContent(targetState = speed, label = "speedAnim") { s ->
                Text(
                    text = s,
                    style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMono),
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            Text(
                text = total,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun SettingSwitchRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f)
        )
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange
        )
    }
}
