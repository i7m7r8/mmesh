package io.github.i7m7r8.snimesh.core.portforward

import android.content.Context
import android.net.wifi.WifiManager
import io.github.i7m7r8.snimesh.core.AppLogStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserFactory
import java.io.StringReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

data class UpnpGateway(
    val controlUrl: String,
    val serviceType: String,
    val locationUrl: String
)

/**
 * Pure Kotlin UPnP-IGD client:
 * - SSDP multicast discovery (239.255.255.250:1900)
 * - XML device description parsing for WANIPConnection / WANPPPConnection
 * - SOAP GetExternalIPAddress, AddPortMapping, DeletePortMapping
 */
class UpnpIgdClient(private val context: Context) {

    @Volatile
    var activeGateway: UpnpGateway? = null
        private set

    suspend fun discoverGateway(timeoutMs: Int = 2500): UpnpGateway? = withContext(Dispatchers.IO) {
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lock = wifi?.createMulticastLock("snimesh_ssdp")?.apply {
            setReferenceCounted(false)
            try {
                acquire()
            } catch (_: Exception) {
            }
        }
        try {
            val targets = listOf(
                "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
                "urn:schemas-upnp-org:service:WANIPConnection:1",
                "urn:schemas-upnp-org:service:WANPPPConnection:1"
            )
            val ssdpAddr = InetAddress.getByName("239.255.255.250")
            val locations = linkedSetOf<String>()

            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                for (st in targets) {
                    val query = buildString {
                        append("M-SEARCH * HTTP/1.1\r\n")
                        append("HOST: 239.255.255.250:1900\r\n")
                        append("MAN: \"ssdp:discover\"\r\n")
                        append("MX: 2\r\n")
                        append("ST: $st\r\n")
                        append("\r\n")
                    }.toByteArray(Charsets.US_ASCII)
                    socket.send(DatagramPacket(query, query.size, ssdpAddr, 1900))
                }

                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val packet = DatagramPacket(buf, buf.size)
                        socket.receive(packet)
                        val text = String(packet.data, 0, packet.length, Charsets.UTF_8)
                        val loc = text.lines()
                            .firstOrNull { it.startsWith("LOCATION:", ignoreCase = true) }
                            ?.substringAfter(":")
                            ?.trim()
                        if (!loc.isNullOrBlank()) {
                            locations.add(loc)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }

            for (loc in locations) {
                val gw = parseGatewayDescription(loc)
                if (gw != null) {
                    activeGateway = gw
                    AppLogStore.debug("UPnP", "Found gateway: ${gw.serviceType} @ ${gw.controlUrl}")
                    return@withContext gw
                }
            }
            AppLogStore.debug("UPnP", "No IGD gateway discovered (${locations.size} SSDP responses)")
            null
        } catch (e: Exception) {
            AppLogStore.warn("UPnP", "Discovery error: ${e.message}")
            null
        } finally {
            try {
                if (lock?.isHeld == true) lock.release()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * SSDP responses are untrusted LAN input: only fetch device descriptions
     * and SOAP control URLs on private/link-local IPv4 literals over HTTP,
     * never an attacker-chosen public URL (SSRF guard).
     */
    private fun isPrivateHttpUrl(raw: String): Boolean {
        return try {
            val url = URL(raw)
            if (!url.protocol.equals("http", ignoreCase = true)) return false
            val parts = url.host.split(".")
            if (parts.size != 4) return false
            val octets = parts.map { it.toIntOrNull() ?: return false }
            if (octets.any { it !in 0..255 }) return false
            octets[0] == 10 || octets[0] == 127 ||
                (octets[0] == 172 && octets[1] in 16..31) ||
                (octets[0] == 192 && octets[1] == 168) ||
                (octets[0] == 169 && octets[1] == 254)
        } catch (_: Exception) {
            false
        }
    }

    private fun parseGatewayDescription(locationUrl: String): UpnpGateway? {
        if (!isPrivateHttpUrl(locationUrl)) {
            AppLogStore.debug("UPnP", "Ignoring non-private gateway description URL")
            return null
        }
        return try {
            val base = URL(locationUrl)
            val conn = (base.openConnection() as HttpURLConnection).apply {
                connectTimeout = 2500
                readTimeout = 2500
                requestMethod = "GET"
            }
            if (conn.responseCode !in 200..299) return null
            val xml = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()

            val factory = XmlPullParserFactory.newInstance().apply { isNamespaceAware = true }
            val parser = factory.newPullParser().apply { setInput(StringReader(xml)) }

            var inService = false
            var currentTag = ""
            var serviceType = ""
            var controlUrl = ""
            var urlBase = ""

            var event = parser.eventType
            while (event != XmlPullParser.END_DOCUMENT) {
                when (event) {
                    XmlPullParser.START_TAG -> {
                        currentTag = parser.name
                        if (currentTag.equals("service", ignoreCase = true)) {
                            inService = true
                            serviceType = ""
                            controlUrl = ""
                        }
                    }
                    XmlPullParser.TEXT -> {
                        val txt = parser.text.trim()
                        if (txt.isNotEmpty()) {
                            if (currentTag.equals("URLBase", ignoreCase = true)) {
                                urlBase = txt
                            } else if (inService) {
                                when {
                                    currentTag.equals("serviceType", ignoreCase = true) -> serviceType = txt
                                    currentTag.equals("controlURL", ignoreCase = true) -> controlUrl = txt
                                }
                            }
                        }
                    }
                    XmlPullParser.END_TAG -> {
                        if (parser.name.equals("service", ignoreCase = true)) {
                            inService = false
                            val isWan = serviceType.contains("WANIPConnection", true) ||
                                serviceType.contains("WANPPPConnection", true)
                            val serviceTypeSafe = serviceType.matches(Regex("[A-Za-z0-9:._-]+"))
                            if (isWan && serviceTypeSafe && controlUrl.isNotBlank()) {
                                val resolvedBase = if (urlBase.isNotBlank()) URL(urlBase) else base
                                val resolvedControl = URL(resolvedBase, controlUrl).toString()
                                if (!isPrivateHttpUrl(resolvedControl)) return null
                                return UpnpGateway(
                                    controlUrl = resolvedControl,
                                    serviceType = serviceType,
                                    locationUrl = locationUrl
                                )
                            }
                        }
                        currentTag = ""
                    }
                }
                event = parser.next()
            }
            null
        } catch (e: Exception) {
            AppLogStore.debug("UPnP", "XML parse failed for $locationUrl: ${e.message}")
            null
        }
    }

    suspend fun getExternalIp(gateway: UpnpGateway): String? = withContext(Dispatchers.IO) {
        val body = soapEnvelope(
            serviceType = gateway.serviceType,
            action = "GetExternalIPAddress",
            params = emptyMap()
        )
        val xml = sendSoap(gateway, "GetExternalIPAddress", body) ?: return@withContext null
        val ip = extractXmlValue(xml, "NewExternalIPAddress")?.trim()
        // Routers with no/unknown WAN report 0.0.0.0 (device log/screenshot).
        // That is "unknown", not a CGNAT WAN and never a shareable host:
        // return null so STUN/bestExternalIp wins and CGNAT logic does not
        // fire on a placeholder while the mapping is verified Active.
        if (ip.isNullOrBlank() || ip == "0.0.0.0" || ip.startsWith("0.")) {
            AppLogStore.debug("UPnP", "GetExternalIPAddress returned ${ip ?: "empty"}; treating as unknown, STUN decides")
            null
        } else {
            ip
        }
    }

    suspend fun addPortMapping(
        gateway: UpnpGateway,
        internalClientIp: String,
        internalPort: Int,
        externalPort: Int,
        leaseDurationSec: Int = 3600,
        description: String = "SniMesh VPN"
    ): Result<Unit> = withContext(Dispatchers.IO) {
        val params = linkedMapOf(
            "NewRemoteHost" to "",
            "NewExternalPort" to externalPort.toString(),
            "NewProtocol" to "TCP",
            "NewInternalPort" to internalPort.toString(),
            "NewInternalClient" to internalClientIp,
            "NewEnabled" to "1",
            "NewPortMappingDescription" to description,
            "NewLeaseDuration" to leaseDurationSec.toString()
        )
        val body = soapEnvelope(gateway.serviceType, "AddPortMapping", params)
        val resp = sendSoap(gateway, "AddPortMapping", body)
        if (resp != null && !resp.contains("UPnPError")) {
            AppLogStore.info("UPnP", "Mapped TCP $externalPort -> $internalClientIp:$internalPort (lease ${leaseDurationSec}s)")
            Result.success(Unit)
        } else {
            val code = resp?.let { extractXmlValue(it, "errorCode") }
            val desc = resp?.let { extractXmlValue(it, "errorDescription") }
            val msg = if (code != null) "UPnP error $code: ${desc.orEmpty()}" else "SOAP AddPortMapping failed"
            AppLogStore.warn("UPnP", msg)
            Result.failure(IllegalStateException(msg))
        }
    }

    /**
     * Verifies a mapping actually exists on the gateway and points at the
     * expected internal client/port via GetSpecificPortMappingEntry.
     * AddPortMapping returning SOAP success alone is NOT proof: some routers
     * accept and silently drop, conflict, or map elsewhere.
     */
    suspend fun verifyPortMapping(
        gateway: UpnpGateway,
        externalPort: Int,
        expectedInternalIp: String,
        expectedInternalPort: Int
    ): Boolean = withContext(Dispatchers.IO) {
        val params = linkedMapOf(
            "NewRemoteHost" to "",
            "NewExternalPort" to externalPort.toString(),
            "NewProtocol" to "TCP"
        )
        val body = soapEnvelope(gateway.serviceType, "GetSpecificPortMappingEntry", params)
        val resp = sendSoap(gateway, "GetSpecificPortMappingEntry", body)
        if (resp == null || resp.contains("UPnPError")) {
            AppLogStore.warn("UPnP", "Mapping verification failed: no entry for TCP $externalPort")
            return@withContext false
        }
        val internalClient = extractXmlValue(resp, "NewInternalClient")?.trim()
        val internalPort = extractXmlValue(resp, "NewInternalPort")?.trim()?.toIntOrNull()
        val enabled = extractXmlValue(resp, "NewEnabled")?.trim()
        val ok = internalClient == expectedInternalIp &&
            internalPort == expectedInternalPort &&
            (enabled == "1" || enabled.equals("true", ignoreCase = true))
        if (ok) {
            AppLogStore.info(
                "UPnP",
                "Verified mapping TCP $externalPort -> $internalClient:$internalPort (GetSpecificPortMappingEntry)"
            )
        } else {
            AppLogStore.warn(
                "UPnP",
                "Mapping verification mismatch: gateway has $internalClient:$internalPort enabled=$enabled, " +
                    "expected $expectedInternalIp:$expectedInternalPort"
            )
        }
        ok
    }

    suspend fun deletePortMapping(gateway: UpnpGateway, externalPort: Int): Boolean =
        withContext(Dispatchers.IO) {
            val params = linkedMapOf(
                "NewRemoteHost" to "",
                "NewExternalPort" to externalPort.toString(),
                "NewProtocol" to "TCP"
            )
            val body = soapEnvelope(gateway.serviceType, "DeletePortMapping", params)
            val resp = sendSoap(gateway, "DeletePortMapping", body)
            val ok = resp != null && !resp.contains("UPnPError")
            if (ok) AppLogStore.info("UPnP", "Removed mapping TCP $externalPort")
            ok
        }

    private fun xmlEscape(value: String): String = value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&apos;")

    private fun soapEnvelope(serviceType: String, action: String, params: Map<String, String>): String {
        val inner = params.entries.joinToString("") { (k, v) -> "<$k>${xmlEscape(v)}</$k>" }
        return """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:$action xmlns:u="$serviceType">$inner</u:$action>
  </s:Body>
</s:Envelope>"""
    }

    private fun sendSoap(gateway: UpnpGateway, action: String, body: String): String? {
        return try {
            val conn = (URL(gateway.controlUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 3000
                readTimeout = 3000
                setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"")
                setRequestProperty("SOAPAction", "\"${gateway.serviceType}#$action\"")
            }
            val bytes = body.toByteArray(Charsets.UTF_8)
            conn.setFixedLengthStreamingMode(bytes.size)
            conn.outputStream.use { it.write(bytes) }

            val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() }
            conn.disconnect()
            text
        } catch (e: Exception) {
            AppLogStore.debug("UPnP", "SOAP $action failed: ${e.message}")
            null
        }
    }

    private fun extractXmlValue(xml: String, tagName: String): String? {
        val regex = Regex("""<(?:\w+:)?$tagName[^>]*>(.*?)</(?:\w+:)?$tagName>""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
        return regex.find(xml)?.groupValues?.getOrNull(1)?.trim()
    }
}
