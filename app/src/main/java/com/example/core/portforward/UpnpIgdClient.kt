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
                    AppLogStore.info("UPnP", "Found gateway: ${gw.serviceType} @ ${gw.controlUrl}")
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

    private fun parseGatewayDescription(locationUrl: String): UpnpGateway? {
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
                            if (isWan && controlUrl.isNotBlank()) {
                                val resolvedBase = if (urlBase.isNotBlank()) URL(urlBase) else base
                                val resolvedControl = URL(resolvedBase, controlUrl).toString()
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
        extractXmlValue(xml, "NewExternalIPAddress")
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

    private fun soapEnvelope(serviceType: String, action: String, params: Map<String, String>): String {
        val inner = params.entries.joinToString("") { (k, v) -> "<$k>$v</$k>" }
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
