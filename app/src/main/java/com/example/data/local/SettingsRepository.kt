package io.github.i7m7r8.snimesh.data.local

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import io.github.i7m7r8.snimesh.domain.model.AppLanguage
import io.github.i7m7r8.snimesh.domain.model.AppSettings
import io.github.i7m7r8.snimesh.domain.model.LogLevel
import io.github.i7m7r8.snimesh.domain.model.TlsFingerprint
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.settingsDataStore by preferencesDataStore(name = "snimesh_settings")

class SettingsRepository(private val context: Context) {

    private object Keys {
        val ACTIVE_PROFILE_ID = longPreferencesKey("active_profile_id")
        val CUSTOM_SNI = stringPreferencesKey("custom_sni")
        val ALLOW_INSECURE = booleanPreferencesKey("allow_insecure")
        val FINGERPRINT = stringPreferencesKey("fingerprint")
        val PINNED_CERT_SHA256 = stringPreferencesKey("pinned_cert_sha256")
        val SPLIT_TUNNEL = booleanPreferencesKey("split_tunnel")
        val REMOTE_DNS = stringPreferencesKey("remote_dns")
        val FAKE_DNS = booleanPreferencesKey("fake_dns")
        val IPV6 = booleanPreferencesKey("ipv6")
        val SNIFFING = booleanPreferencesKey("sniffing")
        val USE_EXIT_NODE_ID = longPreferencesKey("use_exit_node_id")
        val EXCLUDED_PACKAGES = stringSetPreferencesKey("excluded_packages")
        val SERVER_PORT = intPreferencesKey("server_port")
        val SERVER_FALLBACK_PORT = intPreferencesKey("server_fallback_port")
        val SERVER_SHARE_SNI = stringPreferencesKey("server_share_sni")
        val SERVER_WAKELOCK = booleanPreferencesKey("server_wakelock")
        val SERVER_ALLOW_EXIT = booleanPreferencesKey("server_allow_exit")
        val SERVER_ALLOW_LAN = booleanPreferencesKey("server_allow_lan")
        val MY_NODE_NAME = stringPreferencesKey("my_node_name")
        val MY_VIRTUAL_IP = stringPreferencesKey("my_virtual_ip")
        val LOG_LEVEL = stringPreferencesKey("log_level")
        val AUTOSTART_BOOT = booleanPreferencesKey("autostart_boot")
        val AUTOSTART_SERVER_LAUNCH = booleanPreferencesKey("autostart_server_launch")
        val DARK_THEME = booleanPreferencesKey("dark_theme")
        val LANGUAGE = stringPreferencesKey("language")
    }

    val settingsFlow: Flow<AppSettings> = context.settingsDataStore.data.map { prefs ->
        AppSettings(
            activeProfileId = prefs[Keys.ACTIVE_PROFILE_ID]?.takeIf { it > 0 },
            customSni = prefs[Keys.CUSTOM_SNI].orEmpty(),
            allowInsecure = prefs[Keys.ALLOW_INSECURE] ?: false,
            fingerprint = TlsFingerprint.fromValue(prefs[Keys.FINGERPRINT]),
            pinnedCertSha256 = prefs[Keys.PINNED_CERT_SHA256].orEmpty(),
            splitTunnelEnabled = prefs[Keys.SPLIT_TUNNEL] ?: true,
            remoteDns = prefs[Keys.REMOTE_DNS] ?: "1.1.1.1",
            fakeDnsEnabled = prefs[Keys.FAKE_DNS] ?: false,
            ipv6Enabled = prefs[Keys.IPV6] ?: false,
            sniffingEnabled = prefs[Keys.SNIFFING] ?: true,
            useExitNodeId = prefs[Keys.USE_EXIT_NODE_ID]?.takeIf { it > 0 },
            excludedPackages = prefs[Keys.EXCLUDED_PACKAGES] ?: emptySet(),
            serverPort = prefs[Keys.SERVER_PORT] ?: 8443,
            serverFallbackPort = prefs[Keys.SERVER_FALLBACK_PORT] ?: 18080,
            serverShareSni = prefs[Keys.SERVER_SHARE_SNI] ?: "www.cloudflare.com",
            serverWakeLock = prefs[Keys.SERVER_WAKELOCK] ?: false,
            serverAllowExitTraffic = prefs[Keys.SERVER_ALLOW_EXIT] ?: true,
            serverAllowLanAccess = prefs[Keys.SERVER_ALLOW_LAN] ?: false,
            myNodeName = prefs[Keys.MY_NODE_NAME] ?: "Android-Node",
            myVirtualIp = prefs[Keys.MY_VIRTUAL_IP] ?: "10.66.0.1",
            logLevel = LogLevel.fromValue(prefs[Keys.LOG_LEVEL]),
            autostartOnBoot = prefs[Keys.AUTOSTART_BOOT] ?: true,
            autoStartServerOnLaunch = prefs[Keys.AUTOSTART_SERVER_LAUNCH] ?: true,
            darkTheme = prefs[Keys.DARK_THEME] ?: true,
            language = AppLanguage.fromCode(prefs[Keys.LANGUAGE])
        )
    }

    suspend fun update(transform: (AppSettings) -> AppSettings) {
        context.settingsDataStore.edit { prefs ->
            val current = AppSettings(
                activeProfileId = prefs[Keys.ACTIVE_PROFILE_ID]?.takeIf { it > 0 },
                customSni = prefs[Keys.CUSTOM_SNI].orEmpty(),
                allowInsecure = prefs[Keys.ALLOW_INSECURE] ?: false,
                fingerprint = TlsFingerprint.fromValue(prefs[Keys.FINGERPRINT]),
                pinnedCertSha256 = prefs[Keys.PINNED_CERT_SHA256].orEmpty(),
                splitTunnelEnabled = prefs[Keys.SPLIT_TUNNEL] ?: true,
                remoteDns = prefs[Keys.REMOTE_DNS] ?: "1.1.1.1",
                fakeDnsEnabled = prefs[Keys.FAKE_DNS] ?: false,
                ipv6Enabled = prefs[Keys.IPV6] ?: false,
                sniffingEnabled = prefs[Keys.SNIFFING] ?: true,
                useExitNodeId = prefs[Keys.USE_EXIT_NODE_ID]?.takeIf { it > 0 },
                excludedPackages = prefs[Keys.EXCLUDED_PACKAGES] ?: emptySet(),
                serverPort = prefs[Keys.SERVER_PORT] ?: 8443,
                serverFallbackPort = prefs[Keys.SERVER_FALLBACK_PORT] ?: 18080,
                serverShareSni = prefs[Keys.SERVER_SHARE_SNI] ?: "www.cloudflare.com",
                serverWakeLock = prefs[Keys.SERVER_WAKELOCK] ?: false,
                serverAllowExitTraffic = prefs[Keys.SERVER_ALLOW_EXIT] ?: true,
            serverAllowLanAccess = prefs[Keys.SERVER_ALLOW_LAN] ?: false,
                myNodeName = prefs[Keys.MY_NODE_NAME] ?: "Android-Node",
                myVirtualIp = prefs[Keys.MY_VIRTUAL_IP] ?: "10.66.0.1",
                logLevel = LogLevel.fromValue(prefs[Keys.LOG_LEVEL]),
                autostartOnBoot = prefs[Keys.AUTOSTART_BOOT] ?: true,
                autoStartServerOnLaunch = prefs[Keys.AUTOSTART_SERVER_LAUNCH] ?: true,
                darkTheme = prefs[Keys.DARK_THEME] ?: true,
                language = AppLanguage.fromCode(prefs[Keys.LANGUAGE])
            )
            val next = transform(current)
            prefs[Keys.ACTIVE_PROFILE_ID] = next.activeProfileId ?: -1L
            prefs[Keys.CUSTOM_SNI] = next.customSni
            prefs[Keys.ALLOW_INSECURE] = next.allowInsecure
            prefs[Keys.FINGERPRINT] = next.fingerprint.value
            prefs[Keys.PINNED_CERT_SHA256] = next.pinnedCertSha256
            prefs[Keys.SPLIT_TUNNEL] = next.splitTunnelEnabled
            prefs[Keys.REMOTE_DNS] = next.remoteDns
            prefs[Keys.FAKE_DNS] = next.fakeDnsEnabled
            prefs[Keys.IPV6] = next.ipv6Enabled
            prefs[Keys.SNIFFING] = next.sniffingEnabled
            prefs[Keys.USE_EXIT_NODE_ID] = next.useExitNodeId ?: -1L
            prefs[Keys.EXCLUDED_PACKAGES] = next.excludedPackages
            prefs[Keys.SERVER_PORT] = next.serverPort
            prefs[Keys.SERVER_FALLBACK_PORT] = next.serverFallbackPort
            prefs[Keys.SERVER_SHARE_SNI] = next.serverShareSni
            prefs[Keys.SERVER_WAKELOCK] = next.serverWakeLock
            prefs[Keys.SERVER_ALLOW_EXIT] = next.serverAllowExitTraffic
            prefs[Keys.SERVER_ALLOW_LAN] = next.serverAllowLanAccess
            prefs[Keys.MY_NODE_NAME] = next.myNodeName
            prefs[Keys.MY_VIRTUAL_IP] = next.myVirtualIp
            prefs[Keys.LOG_LEVEL] = next.logLevel.xrayValue
            prefs[Keys.AUTOSTART_BOOT] = next.autostartOnBoot
            prefs[Keys.AUTOSTART_SERVER_LAUNCH] = next.autoStartServerOnLaunch
            prefs[Keys.DARK_THEME] = next.darkTheme
            prefs[Keys.LANGUAGE] = next.language.code
        }
    }
}
