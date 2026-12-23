package io.github.i7m7r8.snimesh.core

import android.content.Context
import java.io.File

/**
 * Bridge to heiher/hev-socks5-tunnel (hev-socks5-tunnel.aar / libhev-socks5-tunnel.so).
 * Generates the real YAML configuration consumed by TProxyService.TProxyStartService(configPath, fd).
 */
object HevTunnelBridge {

    private const val TPROXY_CLASS = "hev.htproxy.TProxyService"

    fun isAvailable(): Boolean {
        return try {
            Class.forName(TPROXY_CLASS)
            true
        } catch (_: ClassNotFoundException) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    fun writeConfig(
        context: Context,
        socksPort: Int = XrayConfigBuilder.LOCAL_SOCKS_PORT,
        ipv6Enabled: Boolean = false,
        mtu: Int = 1500
    ): File {
        val yaml = buildString {
            appendLine("tunnel:")
            appendLine("  name: tun0")
            appendLine("  mtu: $mtu")
            appendLine("  ipv4: 198.18.0.1")
            if (ipv6Enabled) {
                appendLine("  ipv6: fc00::1")
            }
            appendLine("socks5:")
            appendLine("  port: $socksPort")
            appendLine("  address: 127.0.0.1")
            appendLine("  udp: 'udp'")
            appendLine("misc:")
            appendLine("  task-stack-size: 81920")
            appendLine("  tcp-buffer-size: 65536")
            appendLine("  log-level: warn")
        }
        val file = File(context.cacheDir, "hev-socks5-tunnel.yaml")
        file.writeText(yaml, Charsets.UTF_8)
        return file
    }

    fun start(configPath: String, tunFd: Int): Result<Unit> {
        return try {
            val clazz = Class.forName(TPROXY_CLASS)
            val method = clazz.getMethod("TProxyStartService", String::class.java, Int::class.javaPrimitiveType)
            val ok = (method.invoke(null, configPath, tunFd) as? Boolean) ?: true
            if (ok) Result.success(Unit)
            else Result.failure(IllegalStateException("TProxyStartService returned false"))
        } catch (e: Exception) {
            Result.failure(e.cause ?: e)
        }
    }

    fun stop() {
        try {
            val clazz = Class.forName(TPROXY_CLASS)
            val method = clazz.getMethod("TProxyStopService")
            method.invoke(null)
        } catch (_: Exception) {
            // Safe when not loaded
        }
    }

    fun getStats(): Pair<Long, Long>? {
        return try {
            val clazz = Class.forName(TPROXY_CLASS)
            val method = clazz.getMethod("TProxyGetStats")
            val arr = method.invoke(null) as? LongArray ?: return null
            if (arr.size >= 4) {
                // hev-socks5-tunnel returns [tx_packets, tx_bytes, rx_packets, rx_bytes]
                arr[1] to arr[3]
            } else null
        } catch (_: Exception) {
            null
        }
    }
}
