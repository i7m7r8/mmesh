package io.github.i7m7r8.snimesh.core

import android.net.Uri
import io.github.i7m7r8.snimesh.domain.model.ClientProfile
import io.github.i7m7r8.snimesh.domain.model.MeshNode
import io.github.i7m7r8.snimesh.domain.model.TlsFingerprint
import java.net.URLEncoder
import java.util.UUID

/**
 * Encodes and strictly validates trojan:// share and mesh invite links.
 *
 * Standard universal format (100% compatible with Throne, v2rayNG, NekoBox, Shadowrocket, Clash):
 * trojan://PASSWORD@HOST:PORT?security=tls&type=tcp&sni=CUSTOM_SNI&fp=chrome&allowInsecure=1#SniMesh
 *
 * SniMesh mesh invite format (includes standard Xray `pcs` pin plus mesh metadata):
 * trojan://PASSWORD@HOST:PORT?security=tls&type=tcp&sni=CUSTOM_SNI&fp=chrome&allowInsecure=0&pcs=SHA256&meshIp=10.66.0.1&exitNode=1#SniMesh
 */
object TrojanLinkCodec {

    /**
     * Generates a universally compatible trojan:// URI for v2rayNG, Throne, NekoBox, etc.
     * Returns empty string if password, host, or port is missing/invalid so broken links are never shared.
     */
    fun encodeStandardShareLink(
        password: String,
        host: String,
        port: Int,
        sni: String,
        allowInsecure: Boolean = true,
        fingerprint: String = "chrome",
        label: String = "SniMesh",
        certSha256: String = ""
    ): String {
        val cleanPw = password.trim()
        val cleanHost = host.trim()
        if (cleanPw.isEmpty() || cleanHost.isEmpty() || port !in 1..65535) {
            return ""
        }
        val encPw = encodeComponent(cleanPw)
        val encLabel = encodeComponent(label.trim().ifBlank { "SniMesh" })
        val formattedHost = if (cleanHost.contains(":") && !cleanHost.startsWith("[")) {
            "[$cleanHost]"
        } else {
            cleanHost
        }
        val cleanSni = sni.trim().ifBlank { cleanHost }

        val params = mutableListOf(
            "security=tls",
            "type=tcp",
            "sni=${encodeComponent(cleanSni)}",
            "fp=${encodeComponent(fingerprint.ifBlank { "chrome" })}",
            "allowInsecure=${if (allowInsecure) "1" else "0"}"
        )
        val cleanPin = certSha256.replace(":", "").trim().lowercase()
        if (cleanPin.isNotBlank()) params.add("pcs=$cleanPin")
        return "trojan://$encPw@$formattedHost:$port?${params.joinToString("&")}#$encLabel"
    }

    /**
     * Generates a trojan:// link with optional Xray certificate pinning (`pcs`) and mesh metadata.
     * Pass `includeMeshMetadata = false` for strict third-party client compatibility (Throne, v2rayNG).
     */
    fun encodeServerLink(
        password: String,
        host: String,
        port: Int,
        sni: String,
        allowInsecure: Boolean,
        certSha256: String,
        label: String = "SniMesh",
        meshVirtualIp: String? = null,
        isExitNode: Boolean = false,
        includeMeshMetadata: Boolean = false
    ): String {
        if (!includeMeshMetadata) {
            return encodeStandardShareLink(
                password = password,
                host = host,
                port = port,
                sni = sni,
                // Self-signed hub cert: pin it (pcs) with allowInsecure=0 when the
                // fingerprint is known; only fall back to allowInsecure=1 without a pin.
                allowInsecure = certSha256.isBlank(),
                fingerprint = "chrome",
                label = label,
                certSha256 = certSha256
            )
        }
        val cleanPw = password.trim()
        val cleanHost = host.trim()
        if (cleanPw.isEmpty() || cleanHost.isEmpty() || port !in 1..65535) {
            return ""
        }
        val encPw = encodeComponent(cleanPw)
        val encLabel = encodeComponent(label.trim().ifBlank { "SniMesh" })
        val formattedHost = if (cleanHost.contains(":") && !cleanHost.startsWith("[")) {
            "[$cleanHost]"
        } else {
            cleanHost
        }
        val cleanSni = sni.trim().ifBlank { cleanHost }
        val cleanPin = certSha256.replace(":", "").trim().lowercase()

        val params = mutableListOf(
            "security=tls",
            "type=tcp",
            "sni=${encodeComponent(cleanSni)}",
            "fp=chrome",
            "allowInsecure=${if (allowInsecure || cleanPin.isBlank()) "1" else "0"}"
        )
        if (cleanPin.isNotBlank()) {
            params.add("pcs=$cleanPin")
        }
        if (!meshVirtualIp.isNullOrBlank()) {
            params.add("meshIp=${encodeComponent(meshVirtualIp)}")
        }
        if (isExitNode) {
            params.add("exitNode=1")
        }
        return "trojan://$encPw@$formattedHost:$port?${params.joinToString("&")}#$encLabel"
    }

    fun encodeProfile(profile: ClientProfile): String {
        val cleanPin = profile.pinnedCertSha256.replace(":", "").trim().lowercase()
        val base = encodeStandardShareLink(
            password = profile.password,
            host = profile.host,
            port = profile.port,
            sni = profile.sni.ifBlank { profile.host },
            allowInsecure = profile.allowInsecure && cleanPin.isBlank(),
            fingerprint = profile.fingerprint.value,
            label = profile.name,
            certSha256 = cleanPin
        )
        return base
    }

    fun parseProfile(rawLink: String): Result<ClientProfile> {
        val trimmed = rawLink.trim()
        if (!trimmed.startsWith("trojan://", ignoreCase = true)) {
            return Result.failure(IllegalArgumentException("Link must start with trojan://"))
        }
        return try {
            val uri = Uri.parse(trimmed)
            val host = uri.host?.trim().orEmpty()
            val security = uri.getQueryParameter("security")
            if (security != null && !security.equals("tls", true)) {
                return Result.failure(IllegalArgumentException("Only security=tls Trojan links are supported"))
            }
            val type = uri.getQueryParameter("type")
            if (type != null && !type.equals("tcp", true)) {
                return Result.failure(IllegalArgumentException("Only type=tcp Trojan links are supported"))
            }
            if (uri.port != -1 && uri.port !in 1..65535) {
                return Result.failure(IllegalArgumentException("Invalid port in trojan:// URI"))
            }
            val port = uri.port.takeIf { it in 1..65535 } ?: 443
            val password = Uri.decode(uri.userInfo.orEmpty())
            if (host.isEmpty() || password.isEmpty()) {
                return Result.failure(IllegalArgumentException("Missing host or password in trojan:// URI"))
            }
            val sni = uri.getQueryParameter("sni")
                ?: uri.getQueryParameter("peer")
                ?: host
            val allowInsecureRaw = uri.getQueryParameter("allowInsecure")
                ?: uri.getQueryParameter("insecure")
            val allowInsecure = allowInsecureRaw == "1" || allowInsecureRaw.equals("true", true)
            val fp = TlsFingerprint.fromValue(uri.getQueryParameter("fp"))
            val pin = (uri.getQueryParameter("pcs")
                ?: uri.getQueryParameter("pinnedPeerCertSha256")
                ?: uri.getQueryParameter("pin")
                ?: uri.getQueryParameter("sha256"))
                .orEmpty()
                .replace(":", "")
                .trim()
                .lowercase()
            val name = Uri.decode(uri.fragment.orEmpty()).ifBlank { "$host:$port" }

            Result.success(
                ClientProfile(
                    name = name,
                    host = host,
                    port = port,
                    password = password,
                    sni = sni.ifBlank { host },
                    allowInsecure = allowInsecure,
                    fingerprint = fp,
                    pinnedCertSha256 = pin
                )
            )
        } catch (e: Exception) {
            Result.failure(IllegalArgumentException("Invalid trojan:// URI: ${e.message}"))
        }
    }

    fun parseMeshNode(rawLink: String, fallbackVirtualIp: String): Result<MeshNode> {
        val profile = parseProfile(rawLink).getOrElse { return Result.failure(it) }
        val uri = Uri.parse(rawLink.trim())
        val meshIp = uri.getQueryParameter("meshIp")?.takeIf { it.isNotBlank() } ?: fallbackVirtualIp
        val isExit = uri.getQueryParameter("exitNode") == "1"
        val isHub = meshIp == "10.66.0.1"
        return Result.success(
            MeshNode(
                nodeUuid = UUID.randomUUID().toString(),
                name = profile.name,
                virtualIp = meshIp,
                host = profile.host,
                port = profile.port,
                password = profile.password,
                sni = profile.sni,
                pinnedCertSha256 = profile.pinnedCertSha256,
                allowInsecure = profile.allowInsecure,
                isHub = isHub,
                isExitNode = isExit
            )
        )
    }

    private fun encodeComponent(value: String): String =
        URLEncoder.encode(value, "UTF-8")
            .replace("+", "%20")
            .replace("%2E", ".")
            .replace("%2D", "-")
            .replace("%5F", "_")
}
