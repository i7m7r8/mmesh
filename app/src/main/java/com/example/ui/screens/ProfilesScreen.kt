package io.github.i7m7r8.snimesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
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
import io.github.i7m7r8.snimesh.core.TrojanLinkCodec
import io.github.i7m7r8.snimesh.domain.model.ClientProfile
import io.github.i7m7r8.snimesh.domain.model.TlsFingerprint
import io.github.i7m7r8.snimesh.ui.SniMeshViewModel
import io.github.i7m7r8.snimesh.ui.components.EmptyStateBox
import io.github.i7m7r8.snimesh.ui.components.QrDisplayDialog
import io.github.i7m7r8.snimesh.ui.components.QrScannerDialog
import io.github.i7m7r8.snimesh.ui.components.SectionCard
import io.github.i7m7r8.snimesh.ui.components.StatusPill
import io.github.i7m7r8.snimesh.ui.theme.JetBrainsMono

@Composable
fun ProfilesScreen(
    viewModel: SniMeshViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val profiles by viewModel.profiles.collectAsStateWithLifecycle()
    val isTestingAll by viewModel.isTestingAllProfiles.collectAsStateWithLifecycle()

    var editingProfile by remember { mutableStateOf<ClientProfile?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    var qrProfile by remember { mutableStateOf<ClientProfile?>(null) }

    val copiedMsg = stringResource(R.string.action_copied)
    val invalidImportMsg = stringResource(R.string.profiles_import_invalid)

    fun copyText(label: String, text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        viewModel.showMessage(copiedMsg)
    }

    Box(modifier = modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 92.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Toolbar actions
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val text = cm.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                            viewModel.importTrojanLink(text) {
                                viewModel.showMessage(invalidImportMsg)
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.profiles_import_clipboard), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = { showScanner = true },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.action_scan_qr), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = { viewModel.testAllProfiles() },
                        enabled = !isTestingAll && profiles.isNotEmpty()
                    ) {
                        if (isTestingAll) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.NetworkPing, contentDescription = stringResource(R.string.profiles_test_all), modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }

            if (profiles.isEmpty()) {
                item {
                    SectionCard {
                        EmptyStateBox(
                            icon = Icons.AutoMirrored.Rounded.ListAlt,
                            message = stringResource(R.string.profiles_empty)
                        )
                    }
                }
            } else {
                items(profiles, key = { it.id }) { profile ->
                    val isActive = profile.id == settings.activeProfileId
                    SectionCard(
                        modifier = Modifier.clickable { viewModel.selectActiveProfile(profile) }
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = profile.name,
                                        style = MaterialTheme.typography.titleMedium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (isActive) {
                                        StatusPill(label = stringResource(R.string.profiles_active_badge), active = true)
                                    }
                                }
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "${profile.host}:${profile.port}",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (profile.sni.isNotBlank()) {
                                    Text(
                                        text = "SNI: ${profile.sni}",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }

                            profile.lastLatencyMs?.let { ms ->
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f)
                                ) {
                                    Text(
                                        text = "$ms ms",
                                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMono),
                                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                    )
                                }
                            } ?: if (!profile.lastPingError.isNullOrBlank()) {
                                Text(
                                    text = "Timeout",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                            } else Unit
                        }

                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            IconButton(onClick = { qrProfile = profile }) {
                                Icon(Icons.Rounded.QrCode2, contentDescription = "QR")
                            }
                            IconButton(onClick = {
                                val link = TrojanLinkCodec.encodeProfile(profile)
                                val send = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_TEXT, link)
                                }
                                context.startActivity(Intent.createChooser(send, "Share Profile"))
                            }) {
                                Icon(Icons.Rounded.Share, contentDescription = stringResource(R.string.action_share))
                            }
                            IconButton(onClick = { viewModel.duplicateProfile(profile) }) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = stringResource(R.string.action_duplicate))
                            }
                            IconButton(onClick = {
                                editingProfile = profile
                                showEditor = true
                            }) {
                                Icon(Icons.Rounded.Edit, contentDescription = stringResource(R.string.action_edit))
                            }
                            IconButton(onClick = { viewModel.deleteProfile(profile.id) }) {
                                Icon(
                                    Icons.Rounded.Delete,
                                    contentDescription = stringResource(R.string.action_delete),
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = {
                editingProfile = null
                showEditor = true
            },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(16.dp)
                .testTag("add_profile_fab"),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary
        ) {
            Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.profiles_new))
        }
    }

    if (showEditor) {
        ProfileEditorDialog(
            initial = editingProfile,
            onSave = { saved ->
                viewModel.saveProfile(saved, setActive = editingProfile == null)
                showEditor = false
            },
            onDismiss = { showEditor = false }
        )
    }

    if (showScanner) {
        QrScannerDialog(
            onScanned = { raw ->
                showScanner = false
                viewModel.importTrojanLink(raw) { viewModel.showMessage(it) }
            },
            onDismiss = { showScanner = false }
        )
    }

    qrProfile?.let { p ->
        val link = remember(p) { TrojanLinkCodec.encodeProfile(p) }
        QrDisplayDialog(
            title = p.name,
            content = link,
            onCopy = {
                copyText(p.name, link)
                qrProfile = null
            },
            onDismiss = { qrProfile = null }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProfileEditorDialog(
    initial: ClientProfile?,
    onSave: (ClientProfile) -> Unit,
    onDismiss: () -> Unit
) {
    var name by remember { mutableStateOf(initial?.name.orEmpty()) }
    var host by remember { mutableStateOf(initial?.host.orEmpty()) }
    var port by remember { mutableStateOf((initial?.port ?: 8443).toString()) }
    var password by remember { mutableStateOf(initial?.password.orEmpty()) }
    var sni by remember { mutableStateOf(initial?.sni.orEmpty()) }
    var pin by remember { mutableStateOf(initial?.pinnedCertSha256.orEmpty()) }
    var fp by remember { mutableStateOf(initial?.fingerprint ?: TlsFingerprint.CHROME) }
    var allowInsecure by remember { mutableStateOf(initial?.allowInsecure ?: false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    val invalidText = stringResource(R.string.profiles_invalid)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (initial == null) stringResource(R.string.profiles_new)
                else stringResource(R.string.action_edit)
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.profiles_name)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        label = { Text(stringResource(R.string.profiles_host)) },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it.filter { c -> c.isDigit() } },
                        label = { Text(stringResource(R.string.profiles_port)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.profiles_password)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = sni,
                    onValueChange = { sni = it },
                    label = { Text(stringResource(R.string.profiles_sni)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = { Text(stringResource(R.string.profiles_pin)) },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                    modifier = Modifier.fillMaxWidth()
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    TlsFingerprint.entries.forEach { item ->
                        FilterChip(
                            selected = fp == item,
                            onClick = { fp = item },
                            label = { Text(item.label) }
                        )
                    }
                }
                SettingSwitchRow(
                    title = stringResource(R.string.client_allow_insecure),
                    // A pin always wins: insecure shows off while a pin is set.
                    checked = allowInsecure && TrojanLinkCodec.normalizePin(pin).isEmpty(),
                    onCheckedChange = { allowInsecure = it }
                )
                errorMsg?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                val parsedPort = port.toIntOrNull()
                val cleanPin = TrojanLinkCodec.normalizePin(pin)
                val valid = TrojanLinkCodec.isValidHost(host.trim()) &&
                    parsedPort != null && parsedPort in 1..65535 &&
                    password.isNotBlank() && !TrojanLinkCodec.hasControlChars(password) &&
                    (sni.isBlank() || TrojanLinkCodec.isValidSni(sni.trim())) &&
                    (cleanPin.isEmpty() || TrojanLinkCodec.isValidPin(cleanPin))
                if (!valid) {
                    errorMsg = invalidText
                } else {
                    onSave(
                        ClientProfile(
                            id = initial?.id ?: 0,
                            name = name.ifBlank { "${host.trim()}:$parsedPort" },
                            host = host.trim(),
                            port = parsedPort,
                            password = password,
                            sni = sni.trim().lowercase(),
                            allowInsecure = allowInsecure && cleanPin.isEmpty(),
                            fingerprint = fp,
                            pinnedCertSha256 = cleanPin
                        )
                    )
                }
            }) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}
