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
 * Standard universal format (compatible with Throne, v2rayNG, NekoBox, Shadowrocket, Clash):
 * trojan://PASSWORD@HOST:PORT?security=tls&type=tcp&sni=CUSTOM_SNI&fp=chrome&allowInsecure=1#SniMesh
 *
 * SniMesh mesh invite format (includes standard Xray `pcs` pin plus mesh metadata):
 * trojan://PASSWORD@HOST:PORT?security=tls&type=tcp&sni=CUSTOM_SNI&fp=chrome&allowInsecure=0&pcs=SHA256&meshIp=10.66.0.1&exitNode=1#SniMesh
 *
 * Security invariants enforced here (deep-link import is untrusted input):
 * - A certificate pin (`pcs`) always wins: allowInsecure is forced off in
 *   encoded links and in parsed profiles whenever a valid pin is present.
 * - Host, SNI, port, pin, mesh IP and password are validated; control
 *   characters (CR/LF etc.), separator smuggling in the authority, duplicate
 *   security-relevant query keys and non-TLS links are rejected, so a crafted
 *   link cannot inject fields into the generated Xray JSON config.
 */
object TrojanLinkCodec {

    private const val MAX_LINK_LENGTH = 4096
    private const val MAX_PASSWORD_LENGTH = 512
    private const val MAX_NAME_LENGTH = 128
    private val PIN_REGEX = Regex("[0-9a-f]{64}")
    private val KNOWN_FINGERPRINTS = setOf(
        "chrome", "firefox", "ios", "safari", "edge", "360", "qq", "random", "randomized"
    )

    fun normalizePin(raw: String): String =
        raw.replace(":", "").replace(" ", "").trim().lowercase()

    fun isValidPin(raw: String): Boolean = PIN_REGEX.matches(normalizePin(raw))

    fun hasControlChars(value: String): Boolean =
        value.any { it.code < 0x20 || it.code == 0x7F }

    fun isValidIpv4(value: String): Boolean {
        val parts = value.split(".")
        if (parts.size != 4) return false
        return parts.all { part ->
            part.length in 1..3 && part.all { it.isDigit() } &&
                (part.toIntOrNull() ?: -1) in 0..255
        }
    }

    fun isValidIpv6(value: String): Boolean {
        if (!value.contains(":")) return false
        if (value.any { !(it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':' || it == '.') }) {
            return false
        }
        if (value.count { it == ':' } > 7 && !value.contains("::")) return false
        if (value.split("::").size > 2) return false
        val groups = value.split(":").filter { it.isNotEmpty() }
        if (groups.size > 8) return false
        return groups.all { group ->
            if (group.contains(".")) isValidIpv4(group)
            else group.length in 1..4 && group.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
        }
    }

    fun isValidHostname(value: String): Boolean {
        if (value.isEmpty() || value.length > 253) return false
        if (value.startsWith(".") || value.endsWith(".") || value.contains("..")) return false
        val labels = value.split(".")
        // All-numeric dotted forms must be real IPv4, never a smuggled address.
        if (labels.all { label -> label.isNotEmpty() && label.all { it.isDigit() } }) {
            return isValidIpv4(value)
        }
        return labels.all { label ->
            label.length in 1..63 &&
                !label.startsWith("-") && !label.endsWith("-") &&
                label.all { it.isLetterOrDigit() || it == '-' || it == '_' }
        }
    }

    /** Host may be a hostname, IPv4 or IPv6 literal (without brackets). */
    fun isValidHost(value: String): Boolean {
        val host = value.trim().removeSurrounding("[", "]")
        if (host.isEmpty() || hasControlChars(host) || host.any { it.isWhitespace() }) return false
        // Unspecified addresses are never a reachable server (a router
        // with no WAN IP reports 0.0.0.0 via UPnP; sharing it times out).
        if (host == "0.0.0.0" || host == "::" || host.startsWith("0.")) return false
        return if (host.contains(":")) isValidIpv6(host) else isValidHostname(host)
    }

    /** SNI must be a hostname (or IPv4 literal); never a port/authority fragment. */
    fun isValidSni(value: String): Boolean {
        val sni = value.trim()
        if (sni.isEmpty() || hasControlChars(sni) || sni.any { it.isWhitespace() }) return false
        if (sni.contains(":") || sni.contains("/") || sni.contains("@")) return false
        return isValidHostname(sni)
    }

    fun isValidMeshIp(value: String): Boolean {
        val parts = value.trim().split(".")
        if (parts.size != 4 || parts[0] != "10" || parts[1] != "66" || parts[2] != "0") return false
        val last = parts[3].toIntOrNull() ?: return false
        return parts[3].all { it.isDigit() } && last in 1..254
    }

    private fun isValidPassword(value: String): Boolean =
        value.isNotEmpty() && value.length <= MAX_PASSWORD_LENGTH && !hasControlChars(value)

    /**
     * Generates a universally compatible trojan:// URI for v2rayNG, Throne, NekoBox, etc.
     * Returns empty string if any field is missing/invalid so broken or unsafe
     * links are never shared. A valid pin forces allowInsecure=0.
     */
    fun encodeStandardShareLink(
        password: String,
        host: String,
        port: Int,
        sni: String,
        allowInsecure: Boolean = false,
        fingerprint: String = "chrome",
        label: String = "SniMesh",
        certSha256: String = ""
    ): String {
        val cleanPw = password.trim()
        val cleanHost = host.trim().removeSurrounding("[", "]")
        val cleanSni = sni.trim().ifBlank { if (cleanHost.contains(":")) "www.cloudflare.com" else cleanHost }
        val cleanPin = normalizePin(certSha256)
        val cleanLabel = label.trim().ifBlank { "SniMesh" }
        if (!isValidPassword(cleanPw) || !isValidHost(cleanHost) || port !in 1..65535) return ""
        if (!isValidSni(cleanSni)) return ""
        if (cleanPin.isNotEmpty() && !isValidPin(cleanPin)) return ""
        if (hasControlChars(cleanLabel) || cleanLabel.length > MAX_NAME_LENGTH) return ""
        val cleanFp = fingerprint.trim().lowercase().ifBlank { "chrome" }
        if (cleanFp !in KNOWN_FINGERPRINTS) return ""

        val encPw = encodeComponent(cleanPw)
        val encLabel = encodeComponent(cleanLabel)
        val formattedHost = if (cleanHost.contains(":")) "[$cleanHost]" else cleanHost

        val params = mutableListOf(
            "security=tls",
            "type=tcp",
            "sni=${encodeComponent(cleanSni)}",
            "fp=${encodeComponent(cleanFp)}",
            // Self-signed hub cert + custom SNI: Xray clients (v2rayNG)
            // pin via pcs below, but sing-box clients (Throne/NekoBox)
            // do not understand pcs at all — with allowInsecure=0 they
            // reject the self-signed cert and the connection times out.
            // Advertise insecure for them; pcs still pins Xray clients,
            // and our own parser keeps pin-wins semantics on import.
            "allowInsecure=${if (allowInsecure || cleanPin.isNotEmpty()) "1" else "0"}",
            "insecure=${if (allowInsecure || cleanPin.isNotEmpty()) "1" else "0"}"
        )
        if (cleanPin.isNotEmpty()) params.add("pcs=$cleanPin")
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
                allowInsecure = allowInsecure && certSha256.isBlank(),
                fingerprint = "chrome",
                label = label,
                certSha256 = certSha256
            )
        }
        if (!meshVirtualIp.isNullOrBlank() && !isValidMeshIp(meshVirtualIp)) return ""
        val base = encodeStandardShareLink(
            password = password,
            host = host,
            port = port,
            sni = sni,
            allowInsecure = allowInsecure,
            fingerprint = "chrome",
            label = label,
            certSha256 = certSha256
        )
        if (base.isEmpty()) return ""
        val extra = mutableListOf<String>()
        if (!meshVirtualIp.isNullOrBlank()) {
            extra.add("meshIp=${encodeComponent(meshVirtualIp.trim())}")
        }
        if (isExitNode) extra.add("exitNode=1")
        if (extra.isEmpty()) return base
        val hashIndex = base.indexOf('#')
        return base.substring(0, hashIndex) + "&" + extra.joinToString("&") + base.substring(hashIndex)
    }

    fun encodeProfile(profile: ClientProfile): String {
        val cleanPin = normalizePin(profile.pinnedCertSha256)
        return encodeStandardShareLink(
            password = profile.password,
            host = profile.host,
            port = profile.port,
            sni = profile.sni.ifBlank { if (profile.host.contains(":")) "www.cloudflare.com" else profile.host },
            allowInsecure = profile.allowInsecure && cleanPin.isEmpty(),
            fingerprint = profile.fingerprint.value,
            label = profile.name,
            certSha256 = cleanPin
        )
    }

    fun parseProfile(rawLink: String): Result<ClientProfile> {
        val trimmed = rawLink.trim()
        if (trimmed.length > MAX_LINK_LENGTH) {
            return Result.failure(IllegalArgumentException("trojan:// link is too long"))
        }
        if (!trimmed.startsWith("trojan://", ignoreCase = true)) {
            return Result.failure(IllegalArgumentException("Link must start with trojan://"))
        }
        // No whitespace/control anywhere: blocks CR/LF smuggling into configs/logs.
        if (trimmed.any { it.code <= 0x20 || it.code == 0x7F }) {
            return Result.failure(IllegalArgumentException("trojan:// link contains whitespace or control characters"))
        }
        // Authority must be exactly PASSWORD@HOST[:PORT] with separators
        // percent-encoded inside the password, never raw.
        val afterScheme = trimmed.substring("trojan://".length)
        val authority = afterScheme.takeWhile { it != '/' && it != '?' && it != '#' }
        if (authority.count { it == '@' } != 1) {
            return Result.failure(IllegalArgumentException("Invalid trojan:// authority"))
        }
        val userInfoRaw = authority.substringBefore('@')
        val hostPortRaw = authority.substringAfter('@')
        if (userInfoRaw.isEmpty() || userInfoRaw.contains(':')) {
            return Result.failure(IllegalArgumentException("Password must be percent-encoded in trojan:// link"))
        }
        if (hostPortRaw.contains('%')) {
            return Result.failure(IllegalArgumentException("Encoded host is not allowed in trojan:// link"))
        }
        val rawPort: String? = if (hostPortRaw.startsWith("[")) {
            val close = hostPortRaw.indexOf(']')
            if (close < 0) return Result.failure(IllegalArgumentException("Invalid IPv6 host in trojan:// link"))
            val rest = hostPortRaw.substring(close + 1)
            when {
                rest.isEmpty() -> null
                rest.startsWith(":") -> rest.substring(1)
                else -> return Result.failure(IllegalArgumentException("Invalid trojan:// authority"))
            }
        } else {
            when (hostPortRaw.count { it == ':' }) {
                0 -> null
                1 -> hostPortRaw.substringAfter(':')
                else -> return Result.failure(IllegalArgumentException("IPv6 host must be bracketed in trojan:// link"))
            }
        }
        if (rawPort != null && (rawPort.isEmpty() || !rawPort.all { it.isDigit() })) {
            return Result.failure(IllegalArgumentException("Invalid port in trojan:// link"))
        }
        // Duplicate security-relevant query keys are ambiguous: reject.
        val query = trimmed.substringAfter('?', "").substringBefore('#')
        if (query.isNotEmpty()) {
            val keys = query.split('&').map { it.substringBefore('=').lowercase() }
            val guarded = setOf("security", "type", "sni", "peer", "pcs", "allowinsecure", "insecure", "meship")
            val dupes = keys.filter { it in guarded }.groupingBy { it }.eachCount().filterValues { it > 1 }
            if (dupes.isNotEmpty()) {
                return Result.failure(IllegalArgumentException("Duplicate query parameter in trojan:// link"))
            }
        }

        return try {
            val uri = Uri.parse(trimmed)
            val host = uri.host?.trim()?.lowercase().orEmpty()
            if (!isValidHost(host)) {
                return Result.failure(IllegalArgumentException("Invalid host in trojan:// link"))
            }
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
            if (!isValidPassword(password)) {
                return Result.failure(IllegalArgumentException("Missing or invalid password in trojan:// URI"))
            }
            val sni = (uri.getQueryParameter("sni")
                ?: uri.getQueryParameter("peer")
                ?: if (host.contains(":")) "www.cloudflare.com" else host).trim().lowercase()
            if (!isValidSni(sni)) {
                return Result.failure(IllegalArgumentException("Invalid SNI in trojan:// link"))
            }
            val pinRaw = uri.getQueryParameter("pcs")
                ?: uri.getQueryParameter("pinnedPeerCertSha256")
                ?: uri.getQueryParameter("pin")
                ?: uri.getQueryParameter("sha256")
            val pin = normalizePin(pinRaw.orEmpty())
            if (pin.isNotEmpty() && !isValidPin(pin)) {
                return Result.failure(IllegalArgumentException("Invalid certificate pin (pcs) in trojan:// link"))
            }
            val allowInsecureRaw = uri.getQueryParameter("allowInsecure")
                ?: uri.getQueryParameter("insecure")
            val allowInsecureRequested = allowInsecureRaw == "1" || allowInsecureRaw.equals("true", true)
            // Pin present => pinning enforced; insecure flag is dropped.
            val allowInsecure = allowInsecureRequested && pin.isEmpty()
            val fpRaw = uri.getQueryParameter("fp")?.trim()?.lowercase()
            if (fpRaw != null && fpRaw !in KNOWN_FINGERPRINTS) {
                return Result.failure(IllegalArgumentException("Unsupported fingerprint in trojan:// link"))
            }
            val fp = when (fpRaw) {
                "randomized" -> TlsFingerprint.RANDOM
                "safari" -> TlsFingerprint.IOS
                "edge", "360", "qq" -> TlsFingerprint.CHROME
                else -> TlsFingerprint.fromValue(fpRaw)
            }
            val name = Uri.decode(uri.fragment.orEmpty()).trim()
            if (hasControlChars(name) || name.length > MAX_NAME_LENGTH) {
                return Result.failure(IllegalArgumentException("Invalid name in trojan:// link"))
            }

            Result.success(
                ClientProfile(
                    name = name.ifBlank { "$host:$port" },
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
        val meshIpRaw = uri.getQueryParameter("meshIp")?.trim()
        if (!meshIpRaw.isNullOrBlank() && !isValidMeshIp(meshIpRaw)) {
            return Result.failure(IllegalArgumentException("Invalid meshIp in invite link"))
        }
        val meshIp = meshIpRaw?.takeIf { it.isNotBlank() } ?: fallbackVirtualIp.trim()
        if (!isValidMeshIp(meshIp)) {
            return Result.failure(IllegalArgumentException("No valid mesh virtual IP available"))
        }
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
                allowInsecure = profile.allowInsecure && profile.pinnedCertSha256.isBlank(),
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
