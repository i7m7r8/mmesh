package io.github.i7m7r8.snimesh.core.portforward

import io.github.i7m7r8.snimesh.core.AppLogStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * Pure Kotlin RFC 5389 STUN Binding Request client to discover the real public IPv4 address.
 */
object StunClient {

    private const val MAGIC_COOKIE = 0x2112A442
    private const val BINDING_REQUEST = 0x0001
    private const val BINDING_RESPONSE = 0x0101
    private const val ATTR_MAPPED_ADDRESS = 0x0001
    private const val ATTR_XOR_MAPPED_ADDRESS = 0x0020

    private val servers = listOf(
        // IP literals first: when another VPN/fake-DNS breaks hostname
        // resolution ("Unable to resolve host stun.l.google.com" in device
        // logs), DNS-based STUN all fails and external IP stays unknown,
        // so the share link falls back to LAN/0.0.0.0 and times out.
        // Literals need no DNS. Hostnames remain as additional paths.
        "74.125.250.129" to 19302,   // stun.l.google.com
        "162.159.200.1" to 3478,     // stun.cloudflare.com
        "stun.l.google.com" to 19302,
        "stun.cloudflare.com" to 3478,
        "stun1.l.google.com" to 19302,
        "stun.sipgate.net" to 3478,
        "stun.nextcloud.com" to 3478
    )

    suspend fun discoverExternalIp(timeoutMs: Int = 2500): String? = withContext(Dispatchers.IO) {
        // Race all servers in parallel: sequential probing took up to
        // 7.5s and a single blocked UDP path left external IP unknown.
        coroutineScope {
            servers.map { (host, port) ->
                async { queryServer(host, port, timeoutMs) }
            }.awaitAll().firstOrNull { NetworkInfoProvider.isUsableExternalIpv4(it) }
        }
    }

    /**
     * All distinct usable external IPv4s seen across servers. More than
     * one distinct address (device log: 103.234.202.12/.13/.15) proves a
     * CGNAT egress pool — inbound to any of them is impossible, however
     * public they look.
     */
    suspend fun discoverExternalIps(timeoutMs: Int = 2500): List<String> =
        withContext(Dispatchers.IO) {
            coroutineScope {
                servers.map { (host, port) ->
                    async { queryServer(host, port, timeoutMs) }
                }.awaitAll()
                    .filter { NetworkInfoProvider.isUsableExternalIpv4(it) }
                    .filterNotNull()
                    .distinct()
            }
        }

    private fun queryServer(host: String, port: Int, timeoutMs: Int): String? {
        return try {
            val txId = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val req = ByteBuffer.allocate(20).apply {
                putShort(BINDING_REQUEST.toShort())
                putShort(0) // message length
                putInt(MAGIC_COOKIE)
                put(txId)
            }.array()
            val serverAddr = InetAddress.getByName(host)
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(req, req.size, serverAddr, port))
                val buf = ByteArray(512)
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                val ip = parseResponse(packet.data, packet.length, txId)
                if (NetworkInfoProvider.isUsableExternalIpv4(ip)) {
                    AppLogStore.info("STUN", "External IP via $host: $ip")
                    ip
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            AppLogStore.debug("STUN", "$host:$port failed: ${e.message}")
            null
        }
    }

    private fun parseResponse(data: ByteArray, length: Int, expectedTxId: ByteArray): String? {
        if (length < 20) return null
        val bb = ByteBuffer.wrap(data, 0, length)
        val msgType = bb.short.toInt() and 0xFFFF
        val msgLen = bb.short.toInt() and 0xFFFF
        val cookie = bb.int
        if (msgType != BINDING_RESPONSE || cookie != MAGIC_COOKIE) return null

        val rxTxId = ByteArray(12)
        bb.get(rxTxId)
        if (!rxTxId.contentEquals(expectedTxId)) return null

        val end = minOf(length, 20 + msgLen)
        var fallbackIp: String? = null
        while (bb.position() + 4 <= end) {
            val attrType = bb.short.toInt() and 0xFFFF
            val attrLen = bb.short.toInt() and 0xFFFF
            val valueStart = bb.position()
            if (valueStart + attrLen > end) break

            if (attrType == ATTR_XOR_MAPPED_ADDRESS && attrLen >= 8) {
                bb.get() // reserved
                val family = bb.get().toInt() and 0xFF
                bb.short // x-port
                if (family == 0x01) {
                    val xIp = bb.int xor MAGIC_COOKIE
                    return intToIpv4(xIp)
                }
            } else if (attrType == ATTR_MAPPED_ADDRESS && attrLen >= 8) {
                bb.get() // reserved
                val family = bb.get().toInt() and 0xFF
                bb.short // port
                if (family == 0x01) {
                    fallbackIp = intToIpv4(bb.int)
                }
            }
            val padded = (attrLen + 3) and 3.inv()
            bb.position(minOf(end, valueStart + padded))
        }
        return fallbackIp
    }

    private fun intToIpv4(value: Int): String =
        "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"
}
