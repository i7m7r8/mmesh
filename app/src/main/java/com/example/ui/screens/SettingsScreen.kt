package io.github.i7m7r8.snimesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.i7m7r8.snimesh.R
import io.github.i7m7r8.snimesh.domain.model.AppLanguage
import io.github.i7m7r8.snimesh.domain.model.LogLevel
import io.github.i7m7r8.snimesh.ui.SniMeshViewModel
import io.github.i7m7r8.snimesh.ui.components.EmptyStateBox
import io.github.i7m7r8.snimesh.ui.components.SectionCard
import io.github.i7m7r8.snimesh.ui.components.StatusPill
import io.github.i7m7r8.snimesh.ui.theme.JetBrainsMono
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    viewModel: SniMeshViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val logs by viewModel.logs.collectAsStateWithLifecycle()
    val batteryExempt by viewModel.batteryExempt.collectAsStateWithLifecycle()
    val availability by viewModel.coreAvailability.collectAsStateWithLifecycle()

    var logFilter by remember { mutableStateOf("") }
    val filteredLogs = remember(logs, logFilter) {
        if (logFilter.isBlank()) logs.reversed()
        else logs.filter {
            it.message.contains(logFilter, ignoreCase = true) ||
                it.tag.contains(logFilter, ignoreCase = true) ||
                it.level.name.contains(logFilter, ignoreCase = true)
        }.reversed()
    }
    val copiedMsg = stringResource(R.string.action_copied)

    LaunchedEffect(Unit) {
        viewModel.refreshBatteryStatus()
    }

    Box(modifier = modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // App Preferences
            item {
                SectionCard(
                    title = stringResource(R.string.settings_app_section),
                    icon = Icons.Rounded.Palette
                ) {
                    Text(
                        text = stringResource(R.string.settings_theme),
                        style = MaterialTheme.typography.labelLarge
                    )
                    Spacer(Modifier.height(6.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = settings.darkTheme,
                            onClick = { viewModel.setDarkTheme(true) },
                            label = { Text(stringResource(R.string.settings_theme_dark)) },
                            modifier = Modifier.testTag("theme_dark_chip")
                        )
                        FilterChip(
                            selected = !settings.darkTheme,
                            onClick = { viewModel.setDarkTheme(false) },
                            label = { Text(stringResource(R.string.settings_theme_light)) },
                            modifier = Modifier.testTag("theme_light_chip")
                        )
                    }

                    Spacer(Modifier.height(12.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Language, contentDescription = null, modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.settings_language),
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = settings.language == AppLanguage.ENGLISH,
                            onClick = { viewModel.setLanguage(AppLanguage.ENGLISH) },
                            label = { Text(stringResource(R.string.settings_lang_en)) },
                            modifier = Modifier.testTag("lang_en_chip")
                        )
                        FilterChip(
                            selected = settings.language == AppLanguage.BENGALI,
                            onClick = { viewModel.setLanguage(AppLanguage.BENGALI) },
                            label = { Text(stringResource(R.string.settings_lang_bn)) },
                            modifier = Modifier.testTag("lang_bn_chip")
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    SettingSwitchRow(
                        title = stringResource(R.string.server_auto_start_label),
                        checked = settings.autoStartServerOnLaunch,
                        onCheckedChange = { viewModel.setAutoStartServerOnLaunch(it) }
                    )
                    SettingSwitchRow(
                        title = stringResource(R.string.settings_autostart),
                        checked = settings.autostartOnBoot,
                        onCheckedChange = { viewModel.setAutostart(it) }
                    )
                }
            }

            // Battery optimization
            item {
                SectionCard(
                    title = stringResource(R.string.settings_battery_title),
                    icon = Icons.Rounded.BatteryChargingFull,
                    trailing = {
                        StatusPill(
                            label = if (batteryExempt) "OK" else "Limited",
                            active = batteryExempt
                        )
                    }
                ) {
                    Text(
                        text = if (batteryExempt) {
                            stringResource(R.string.settings_battery_exempt)
                        } else {
                            stringResource(R.string.settings_battery_desc)
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (!batteryExempt) {
                        Spacer(Modifier.height(10.dp))
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                                        data = Uri.parse("package:${context.packageName}")
                                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    }
                                    context.startActivity(intent)
                                }.onFailure {
                                    runCatching {
                                        context.startActivity(
                                            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        )
                                    }
                                }
                            }
                        ) {
                            Text(stringResource(R.string.settings_battery_request))
                        }
                    }
                }
            }

            // Security & Core status
            item {
                SectionCard(
                    title = stringResource(R.string.settings_security_section),
                    icon = Icons.Rounded.Security
                ) {
                    Text(
                        text = stringResource(R.string.settings_security_info),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = if (availability.xrayAvailable) {
                            stringResource(R.string.core_ready_label, availability.xrayVersion ?: "loaded")
                        } else {
                            availability.xrayNote ?: stringResource(R.string.core_missing_title)
                        },
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                        color = if (availability.xrayAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary
                    )
                    Text(
                        text = if (availability.hevTunnelAvailable) {
                            stringResource(R.string.tunnel_ready_label)
                        } else {
                            stringResource(R.string.tunnel_missing_label)
                        },
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMono),
                        color = if (availability.hevTunnelAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary
                    )
                }
            }

            // Log viewer
            item {
                SectionCard(
                    title = stringResource(R.string.settings_logs_section),
                    icon = Icons.Rounded.Terminal,
                    trailing = {
                        Row {
                            IconButton(onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("SniMesh Logs", viewModel.exportLogsText()))
                                viewModel.showMessage(copiedMsg)
                            }) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = stringResource(R.string.action_copy))
                            }
                            IconButton(onClick = { viewModel.clearLogs() }) {
                                Icon(Icons.Rounded.DeleteSweep, contentDescription = stringResource(R.string.action_clear))
                            }
                        }
                    }
                ) {
                    Text(
                        text = stringResource(R.string.settings_log_level),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(6.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        LogLevel.entries.forEach { level ->
                            FilterChip(
                                selected = settings.logLevel == level,
                                onClick = { viewModel.setLogLevel(level) },
                                label = { Text(level.label) }
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = logFilter,
                        onValueChange = { logFilter = it },
                        label = { Text(stringResource(R.string.settings_logs_filter)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(10.dp))

                    if (filteredLogs.isEmpty()) {
                        EmptyStateBox(
                            icon = Icons.Rounded.Terminal,
                            message = stringResource(R.string.settings_logs_empty)
                        )
                    } else {
                        val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                                .padding(10.dp)
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                filteredLogs.take(120).forEach { entry ->
                                    val color = when (entry.level) {
                                        LogLevel.ERROR -> MaterialTheme.colorScheme.error
                                        LogLevel.WARNING -> MaterialTheme.colorScheme.tertiary
                                        LogLevel.INFO -> MaterialTheme.colorScheme.primary
                                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                    Text(
                                        text = "[${fmt.format(Date(entry.timestampMs))}] [${entry.tag}] ${entry.message}",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMono),
                                        color = color
                                    )
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}
