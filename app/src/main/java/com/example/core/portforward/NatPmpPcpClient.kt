package io.github.i7m7r8.snimesh.core.portforward

import io.github.i7m7r8.snimesh.core.AppLogStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.security.SecureRandom

data class NatMappingResult(
    val protocol: String,
    val externalPort: Int,
    val externalIp: String?,
    val lifetimeSeconds: Int
)

/**
 * Pure Kotlin NAT-PMP (RFC 6886) and PCP (RFC 6887) fallback port-mapping clients
 * targeting the default IPv4 gateway on UDP port 5351.
 */
object NatPmpPcpClient {

    private const val PORT = 5351

    suspend fun mapNatPmp(
        gatewayIp: String,
        internalPort: Int,
        externalPort: Int,
        lifetimeSec: Int = 3600,
        timeoutMs: Int = 2000
    ): Result<NatMappingResult> = withContext(Dispatchers.IO) {
        try {
            val gw = InetAddress.getByName(gatewayIp)
            val extIp = queryNatPmpExternalIp(gw, timeoutMs)

            // TCP mapping opcode = 2
            val req = ByteBuffer.allocate(12).apply {
                put(0.toByte())                  // version 0
                put(2.toByte())                  // opcode: map TCP
                putShort(0)                      // reserved
                putShort(internalPort.toShort())
                putShort(externalPort.toShort())
                putInt(lifetimeSec)
            }.array()

            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(req, req.size, gw, PORT))
                val resp = ByteArray(16)
                val pkt = DatagramPacket(resp, resp.size)
                socket.receive(pkt)
                if (pkt.length < 16) return@withContext Result.failure(IllegalStateException("Short NAT-PMP reply"))
                val bb = ByteBuffer.wrap(pkt.data, 0, pkt.length)
                val version = bb.get().toInt() and 0xFF
                val opcode = bb.get().toInt() and 0xFF
                val resultCode = bb.short.toInt() and 0xFFFF
                bb.int // epoch
                val echoedInternal = bb.short.toInt() and 0xFFFF
                val mappedExt = bb.short.toInt() and 0xFFFF
                val lifetime = bb.int
                if (version != 0 || opcode != 130 || resultCode != 0) {
                    return@withContext Result.failure(IllegalStateException("NAT-PMP code=$resultCode"))
                }
                // Gateway confirmation must echo our internal port and grant
                // a real external port + lease (deletion uses lifetime 0).
                if (echoedInternal != internalPort ||
                    (lifetimeSec > 0 && (mappedExt == 0 || lifetime <= 0))
                ) {
                    return@withContext Result.failure(
                        IllegalStateException(
                            "NAT-PMP reply did not confirm mapping (internal=$echoedInternal ext=$mappedExt lease=$lifetime)"
                        )
                    )
                }
                AppLogStore.info("NAT-PMP", "Mapped TCP $mappedExt -> :$internalPort (lease ${lifetime}s)")
                Result.success(
                    NatMappingResult(
                        protocol = "NAT-PMP",
                        externalPort = mappedExt,
                        externalIp = extIp,
                        lifetimeSeconds = lifetime
                    )
                )
            }
        } catch (e: Exception) {
            AppLogStore.debug("NAT-PMP", "Failed on $gatewayIp: ${e.message}")
            Result.failure(e)
        }
    }

    private fun queryNatPmpExternalIp(gw: InetAddress, timeoutMs: Int): String? {
        return try {
            val req = byteArrayOf(0, 0) // version 0, opcode 0
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(req, req.size, gw, PORT))
                val resp = ByteArray(12)
                val pkt = DatagramPacket(resp, resp.size)
                socket.receive(pkt)
                if (pkt.length < 12) return null
                val bb = ByteBuffer.wrap(pkt.data, 0, pkt.length)
                bb.get() // version
                bb.get() // opcode 128
                val code = bb.short.toInt() and 0xFFFF
                if (code != 0) return null
                bb.int // epoch
                val ipBytes = ByteArray(4)
                bb.get(ipBytes)
                InetAddress.getByAddress(ipBytes).hostAddress
            }
        } catch (_: Exception) {
            null
        }
    }

    suspend fun mapPcp(
        gatewayIp: String,
        localIp: String,
        internalPort: Int,
        externalPort: Int,
        lifetimeSec: Int = 3600,
        timeoutMs: Int = 2000
    ): Result<NatMappingResult> = withContext(Dispatchers.IO) {
        try {
            val gw = InetAddress.getByName(gatewayIp)
            val local4 = InetAddress.getByName(localIp) as? Inet4Address
                ?: return@withContext Result.failure(IllegalArgumentException("IPv4 local IP required for PCP"))
            val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }

            // RFC 6887: 24-byte header + 36-byte MAP payload = 60 bytes
            val bb = ByteBuffer.allocate(60).apply {
                put(2.toByte())                  // version 2
                put(1.toByte())                  // opcode MAP (R=0)
                putShort(0)                      // reserved
                putInt(lifetimeSec)              // requested lifetime
                put(ipv4MappedIpv6(local4))      // client IP (16 bytes)
                put(nonce)                       // mapping nonce (12 bytes)
                put(6.toByte())                  // protocol TCP = 6
                put(0.toByte()); put(0.toByte()); put(0.toByte()) // reserved
                putShort(internalPort.toShort())
                putShort(externalPort.toShort())
                put(ByteArray(16))               // suggested external IP = :: (wildcard)
            }.array()

            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(bb, bb.size, gw, PORT))
                val resp = ByteArray(128)
                val pkt = DatagramPacket(resp, resp.size)
                socket.receive(pkt)
                if (pkt.length < 60) return@withContext Result.failure(IllegalStateException("Short PCP reply"))
                val r = ByteBuffer.wrap(pkt.data, 0, pkt.length)
                val version = r.get().toInt() and 0xFF
                val opcode = r.get().toInt() and 0xFF
                r.get() // reserved
                val resultCode = r.get().toInt() and 0xFF
                val assignedLifetime = r.int
                r.int // epoch
                r.position(r.position() + 12) // reserved header
                val echoedNonce = ByteArray(12)
                r.get(echoedNonce)
                val protocol = r.get().toInt() and 0xFF
                r.position(r.position() + 3) // reserved
                val echoedInternal = r.short.toInt() and 0xFFFF
                val assignedExtPort = r.short.toInt() and 0xFFFF
                val extIpBytes = ByteArray(16)
                r.get(extIpBytes)
                val extIp = extractIpv4FromMapped(extIpBytes)

                if (version != 2 || opcode != 0x81 || resultCode != 0) {
                    return@withContext Result.failure(IllegalStateException("PCP code=$resultCode"))
                }
                if (!echoedNonce.contentEquals(nonce) || protocol != 6 ||
                    echoedInternal != internalPort ||
                    (lifetimeSec > 0 && (assignedExtPort == 0 || assignedLifetime <= 0))
                ) {
                    return@withContext Result.failure(
                        IllegalStateException(
                            "PCP reply did not confirm mapping (internal=$echoedInternal ext=$assignedExtPort lease=$assignedLifetime)"
                        )
                    )
                }
                AppLogStore.info("PCP", "Mapped TCP $assignedExtPort -> $localIp:$internalPort (lease ${assignedLifetime}s)")
                Result.success(
                    NatMappingResult(
                        protocol = "PCP",
                        externalPort = assignedExtPort,
                        externalIp = extIp,
                        lifetimeSeconds = assignedLifetime
                    )
                )
            }
        } catch (e: Exception) {
            AppLogStore.debug("PCP", "Failed on $gatewayIp: ${e.message}")
            Result.failure(e)
        }
    }

    private fun ipv4MappedIpv6(addr: Inet4Address): ByteArray {
        val out = ByteArray(16)
        out[10] = 0xFF.toByte()
        out[11] = 0xFF.toByte()
        System.arraycopy(addr.address, 0, out, 12, 4)
        return out
    }

    private fun extractIpv4FromMapped(bytes: ByteArray): String? {
        if (bytes.size != 16) return null
        val isMapped = (0..9).all { bytes[it].toInt() == 0 } &&
            (bytes[10].toInt() and 0xFF) == 0xFF &&
            (bytes[11].toInt() and 0xFF) == 0xFF
        return if (isMapped) {
            "${bytes[12].toInt() and 0xFF}.${bytes[13].toInt() and 0xFF}.${bytes[14].toInt() and 0xFF}.${bytes[15].toInt() and 0xFF}"
        } else null
    }
}
