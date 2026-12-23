package io.github.i7m7r8.snimesh.core.portforward

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import io.github.i7m7r8.snimesh.domain.model.InstalledAppInfo
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.Collections

object NetworkInfoProvider {

    fun getLocalIpv4Address(): String {
        return try {
            val interfaces = Collections.list(NetworkInterface.getNetworkInterfaces())
            val candidates = mutableListOf<Pair<Int, String>>()
            for (iface in interfaces) {
                if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                val name = iface.name.lowercase()
                if (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("dummy")) continue
                val priority = when {
                    name.startsWith("wlan") -> 1
                    name.startsWith("eth") -> 2
                    name.startsWith("en") -> 3
                    name.startsWith("rmnet") || name.startsWith("ccmni") -> 4
                    else -> 5
                }
                for (addr in Collections.list(iface.inetAddresses)) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        candidates.add(priority to (addr.hostAddress ?: continue))
                    }
                }
            }
            candidates.minByOrNull { it.first }?.second.orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    fun getGatewayIpv4Address(context: Context): String? {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = cm.activeNetwork ?: return null
            val lp: LinkProperties = cm.getLinkProperties(active) ?: return null
            lp.routes
                .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                ?.gateway
                ?.hostAddress
        } catch (_: Exception) {
            null
        }
    }

    fun isPrivateOrCgnatIpv4(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return true
        return try {
            val addr = InetAddress.getByName(ip)
            if (addr !is Inet4Address) return false
            val b = addr.address.map { it.toInt() and 0xFF }
            when {
                b[0] == 0 -> true                                 // 0.0.0.0/8 unspecified/reserved: router WAN unknown, never a real external IP
                b[0] == 10 -> true                                // 10.0.0.0/8 (RFC 1918)
                b[0] == 127 -> true                               // Loopback
                b[0] == 169 && b[1] == 254 -> true                // Link-local
                b[0] == 172 && b[1] in 16..31 -> true             // 172.16.0.0/12 (RFC 1918)
                b[0] == 192 && b[1] == 168 -> true                // 192.168.0.0/16 (RFC 1918)
                b[0] == 100 && b[1] in 64..127 -> true            // 100.64.0.0/10 (RFC 6598 CGNAT)
                b[0] == 198 && b[1] in 18..19 -> true             // Benchmarking / FakeDNS
                b[0] >= 224 -> true                               // 240.0.0.0/4 reserved + 255.255.255.255 broadcast
                else -> false
            }
        } catch (_: Exception) {
            true
        }
    }

    /**
     * True only for a real, publicly routable IPv4 that may be put in a
     * share link. Routers with no WAN address report 0.0.0.0 via UPnP;
     * that (and any private/CGNAT/reserved address) must never be shared
     * as the server host — clients just time out.
     */
    fun isUsableExternalIpv4(ip: String?): Boolean =
        !ip.isNullOrBlank() && !isPrivateOrCgnatIpv4(ip)

    fun isCgnatRange(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return false
        return try {
            val addr = InetAddress.getByName(ip) as? Inet4Address ?: return false
            val b = addr.address.map { it.toInt() and 0xFF }
            b[0] == 100 && b[1] in 64..127
        } catch (_: Exception) {
            false
        }
    }

    fun listLaunchableApps(context: Context): List<InstalledAppInfo> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val selfPkg = context.packageName
        return pm.queryIntentActivities(intent, 0)
            .mapNotNull { info ->
                val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == selfPkg) return@mapNotNull null
                val label = info.loadLabel(pm).toString().ifBlank { pkg }
                InstalledAppInfo(packageName = pkg, label = label)
            }
            .distinctBy { it.packageName }
            .sortedBy { it.label.lowercase() }
    }
}
