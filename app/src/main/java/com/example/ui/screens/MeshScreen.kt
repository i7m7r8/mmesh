package io.github.i7m7r8.snimesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import io.github.i7m7r8.snimesh.R
import io.github.i7m7r8.snimesh.core.TrojanLinkCodec
import io.github.i7m7r8.snimesh.ui.SniMeshViewModel
import io.github.i7m7r8.snimesh.ui.components.EmptyStateBox
import io.github.i7m7r8.snimesh.ui.components.QrDisplayDialog
import io.github.i7m7r8.snimesh.ui.components.QrScannerDialog
import io.github.i7m7r8.snimesh.ui.components.SectionCard
import io.github.i7m7r8.snimesh.ui.components.StatusPill
import io.github.i7m7r8.snimesh.ui.theme.JetBrainsMono

@Composable
fun MeshScreen(
    viewModel: SniMeshViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val meshNodes by viewModel.meshNodes.collectAsStateWithLifecycle()
    val myUuid by viewModel.myMeshUuid.collectAsStateWithLifecycle()
    val isPinging by viewModel.isPingingMesh.collectAsStateWithLifecycle()
    val serverPassword by viewModel.serverPassword.collectAsStateWithLifecycle()
    val pfState by viewModel.portForwardState.collectAsStateWithLifecycle()
    val certInfo by viewModel.certInfo.collectAsStateWithLifecycle()

    var showInviteQr by remember { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    var showAddDialog by remember { mutableStateOf(false) }
    var pasteError by remember { mutableStateOf<String?>(null) }

    val inviteLink = remember(
        serverPassword,
        settings.serverPort,
        settings.serverShareSni,
        settings.myVirtualIp,
        settings.serverAllowExitTraffic,
        pfState.externalIpStun,
        pfState.externalIpUpnp,
        pfState.lanIp,
        pfState.mappedExternalPort,
        pfState.globalIpv6,
        pfState.isCgnat,
        certInfo?.sha256Hex
    ) {
        viewModel.buildMyMeshInviteLink()
    }
    val inviteReady = inviteLink.isNotBlank()
    val copiedMsg = stringResource(R.string.action_copied)

    fun copyInvite() {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Mesh Invite", inviteLink))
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
            // Identity card
            item {
                SectionCard(
                    title = stringResource(R.string.mesh_my_node),
                    icon = Icons.Rounded.Hub,
                    trailing = {
                        StatusPill(
                            label = settings.myVirtualIp,
                            active = true
                        )
                    }
                ) {
                    Text(
                        text = stringResource(R.string.mesh_subnet_label),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = settings.myNodeName,
                        onValueChange = { n -> viewModel.updateSettings { it.copy(myNodeName = n) } },
                        label = { Text(stringResource(R.string.mesh_node_name)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(10.dp))
                    var virtualIpText by remember(settings.myVirtualIp) {
                        mutableStateOf(settings.myVirtualIp)
                    }
                    var virtualIpError by remember { mutableStateOf(false) }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = virtualIpText,
                            onValueChange = {
                                virtualIpText = it
                                virtualIpError = false
                            },
                            label = { Text(stringResource(R.string.mesh_virtual_ip_edit)) },
                            singleLine = true,
                            isError = virtualIpError,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp)
                        )
                        Button(
                            onClick = {
                                val candidate = virtualIpText.trim()
                                val takenByPeer = meshNodes.any { it.virtualIp == candidate }
                                if (TrojanLinkCodec.isValidMeshIp(candidate) && !takenByPeer) {
                                    viewModel.updateSettings { it.copy(myVirtualIp = candidate) }
                                } else {
                                    virtualIpError = true
                                }
                            },
                            enabled = virtualIpText.trim() != settings.myVirtualIp
                        ) {
                            Text(stringResource(R.string.mesh_virtual_ip_apply))
                        }
                    }
                    if (virtualIpError) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.mesh_virtual_ip_invalid),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "UUID: $myUuid",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { copyInvite() },
                            enabled = inviteReady,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.mesh_copy_invite), maxLines = 1)
                        }
                        Button(
                            onClick = { showInviteQr = true },
                            enabled = inviteReady,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.mesh_show_invite_qr), maxLines = 1)
                        }
                    }
                }
            }

            // Action row
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { showAddDialog = true },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("mesh_add_node_button")
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.mesh_add_node))
                    }
                    OutlinedButton(
                        onClick = { showScanner = true },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.action_scan_qr))
                    }
                    OutlinedButton(
                        onClick = { viewModel.pingAllMeshNodes() },
                        enabled = !isPinging && meshNodes.isNotEmpty()
                    ) {
                        if (isPinging) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.NetworkPing, contentDescription = stringResource(R.string.mesh_ping_all), modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }

            // Peers List
            if (meshNodes.isEmpty()) {
                item {
                    SectionCard {
                        EmptyStateBox(
                            icon = Icons.Rounded.Hub,
                            message = stringResource(R.string.mesh_empty)
                        )
                    }
                }
            } else {
                items(meshNodes, key = { it.id }) { node ->
                    SectionCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(node.name, style = MaterialTheme.typography.titleMedium)
                                    if (node.isHub) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = MaterialTheme.colorScheme.primaryContainer
                                        ) {
                                            Text(
                                                text = stringResource(R.string.mesh_hub_badge),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                            )
                                        }
                                    }
                                    if (node.isExitNode) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = MaterialTheme.colorScheme.secondaryContainer
                                        ) {
                                            Text(
                                                text = stringResource(R.string.mesh_exit_badge),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                            )
                                        }
                                    }
                                }
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "${node.virtualIp}  •  ${node.host}:${node.port}",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(Modifier.height(4.dp))
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    StatusPill(
                                        label = when (node.isOnline) {
                                            // Only show a latency that was actually measured.
                                            true -> node.latencyMs?.let {
                                                "${stringResource(R.string.status_online)} ($it ms)"
                                            } ?: stringResource(R.string.status_online)
                                            false -> stringResource(R.string.status_offline)
                                            null -> stringResource(R.string.status_unknown)
                                        },
                                        active = node.isOnline == true,
                                        color = when (node.isOnline) {
                                            true -> MaterialTheme.colorScheme.primary
                                            false -> MaterialTheme.colorScheme.error
                                            null -> MaterialTheme.colorScheme.onSurfaceVariant
                                        }
                                    )
                                    // Per-node byte counters are not measured by the
                                    // core, so they are not displayed as stats.
                                    // Last-seen comes from real ping results only.
                                    Text(
                                        text = node.lastSeenAt?.let { seenAt ->
                                            stringResource(
                                                R.string.mesh_last_seen,
                                                java.text.SimpleDateFormat(
                                                    "yyyy-MM-dd HH:mm",
                                                    java.util.Locale.US
                                                ).format(java.util.Date(seenAt))
                                            )
                                        } ?: stringResource(R.string.mesh_never_seen),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            IconButton(onClick = { viewModel.deleteMeshNode(node.id) }) {
                                Icon(
                                    imageVector = Icons.Rounded.Delete,
                                    contentDescription = stringResource(R.string.action_delete),
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    if (showInviteQr) {
        QrDisplayDialog(
            title = stringResource(R.string.mesh_show_invite_qr),
            content = inviteLink,
            onCopy = {
                copyInvite()
                showInviteQr = false
            },
            onDismiss = { showInviteQr = false }
        )
    }

    if (showScanner) {
        QrScannerDialog(
            onScanned = { raw ->
                showScanner = false
                viewModel.importMeshNodeFromLink(raw) { res ->
                    res.onSuccess { viewModel.showMessage("Added ${it.name} (${it.virtualIp})") }
                        .onFailure { viewModel.showMessage(it.message ?: "Invalid QR") }
                }
            },
            onDismiss = { showScanner = false }
        )
    }

    if (showAddDialog) {
        var linkText by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = {
                showAddDialog = false
                pasteError = null
            },
            title = { Text(stringResource(R.string.mesh_add_node)) },
            text = {
                Column {
                    OutlinedTextField(
                        value = linkText,
                        onValueChange = {
                            linkText = it
                            pasteError = null
                        },
                        label = { Text(stringResource(R.string.mesh_paste_link)) },
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    pasteError?.let {
                        Spacer(Modifier.height(6.dp))
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    viewModel.importMeshNodeFromLink(linkText) { res ->
                        res.onSuccess {
                            showAddDialog = false
                            pasteError = null
                        }.onFailure {
                            pasteError = it.message ?: "Invalid link"
                        }
                    }
                }) {
                    Text(stringResource(R.string.action_import))
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    showAddDialog = false
                    pasteError = null
                }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}
