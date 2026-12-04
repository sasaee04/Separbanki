package ir.separbanki.app.service

import java.nio.ByteBuffer

data class ParsedDnsPacket(
    val ipVersion: Int,
    val ipHeaderLength: Int,
    val dnsPayload: ByteArray,
    val domain: String?,
    val queryType: Int
)

/**
 * Pure Kotlin IPv4 / IPv6 UDP DNS packet codec and notification rate limiter.
 * Decoupled from Android VpnService so it can be unit-tested on the JVM with JUnit.
 */
object DnsPacketCodec {

    fun parseUdpDnsPacket(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F

        val ipHeaderLen: Int
        val protocol: Int
        when (version) {
            4 -> {
                ipHeaderLen = (packet[0].toInt() and 0x0F) * 4
                if (ipHeaderLen < 20 || length < ipHeaderLen + 8 + 12) return null
                protocol = packet[9].toInt() and 0xFF
            }
            6 -> {
                ipHeaderLen = 40
                if (length < ipHeaderLen + 8 + 12) return null
                protocol = packet[6].toInt() and 0xFF // Next Header (17 = UDP)
            }
            else -> return null
        }

        if (protocol != 17) return null // UDP only

        val dstPort = ((packet[ipHeaderLen + 2].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLen + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val udpPayloadOffset = ipHeaderLen + 8
        val dnsLen = length - udpPayloadOffset
        if (dnsLen < 12) return null
        val dnsQuery = packet.copyOfRange(udpPayloadOffset, udpPayloadOffset + dnsLen)
        val (domain, qtype) = parseDnsQuestion(dnsQuery)
        return ParsedDnsPacket(
            ipVersion = version,
            ipHeaderLength = ipHeaderLen,
            dnsPayload = dnsQuery,
            domain = domain,
            queryType = qtype
        )
    }

    fun parseDnsQuestion(dns: ByteArray): Pair<String?, Int> {
        if (dns.size < 13) return Pair(null, 0)
        val sb = StringBuilder()
        var pos = 12
        while (pos < dns.size) {
            val labelLen = dns[pos].toInt() and 0xFF
            if (labelLen == 0) {
                pos += 1
                break
            }
            if ((labelLen and 0xC0) != 0 || pos + 1 + labelLen > dns.size) {
                return Pair(null, 0)
            }
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dns, pos + 1, labelLen, Charsets.US_ASCII))
            pos += 1 + labelLen
        }
        val qtype = if (pos + 2 <= dns.size) {
            ((dns[pos].toInt() and 0xFF) shl 8) or (dns[pos + 1].toInt() and 0xFF)
        } else {
            0
        }
        return Pair(sb.toString().lowercase().ifBlank { null }, qtype)
    }

    fun isTruncatedResponse(dnsResponse: ByteArray): Boolean {
        if (dnsResponse.size < 3) return false
        return (dnsResponse[2].toInt() and 0x02) != 0
    }

    fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            // QR=1 (response), RD preserved, RA=1, RCODE=3 (NXDOMAIN)
            resp[2] = ((resp[2].toInt() and 0x01) or 0x80).toByte()
            resp[3] = 0x83.toByte()
        }
        return resp
    }

    fun buildRefusedResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            // QR=1, RD preserved, RA=1, RCODE=5 (REFUSED)
            resp[2] = ((resp[2].toInt() and 0x01) or 0x80).toByte()
            resp[3] = 0x85.toByte()
        }
        return resp
    }

    fun buildUdpReplyPacket(
        origIpPacket: ByteArray,
        parsed: ParsedDnsPacket,
        udpPayload: ByteArray
    ): ByteArray {
        return when (parsed.ipVersion) {
            4 -> buildIpv4UdpReply(origIpPacket, parsed.ipHeaderLength, udpPayload)
            6 -> buildIpv6UdpReply(origIpPacket, udpPayload)
            else -> throw IllegalArgumentException("Unsupported IP version ${parsed.ipVersion}")
        }
    }

    fun buildIpv4UdpReply(origIpPacket: ByteArray, origIpHeaderLen: Int, udpPayload: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)

        // Swap Source & Destination IPv4
        buf.put(origIpPacket, 16, 4)
        buf.put(origIpPacket, 12, 4)

        val ipChecksum = computeChecksum(out, 0, ipHeaderLen)
        out[10] = (ipChecksum ushr 8).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        // UDP Header (Swap Src & Dst Ports)
        out[20] = origIpPacket[origIpHeaderLen + 2]
        out[21] = origIpPacket[origIpHeaderLen + 3]
        out[22] = origIpPacket[origIpHeaderLen]
        out[23] = origIpPacket[origIpHeaderLen + 1]
        out[24] = (udpLen ushr 8).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        out[26] = 0
        out[27] = 0

        System.arraycopy(udpPayload, 0, out, 28, udpPayload.size)
        return out
    }

    fun buildIpv6UdpReply(origIpPacket: ByteArray, udpPayload: ByteArray): ByteArray {
        val ipHeaderLen = 40
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)

        // IPv6 Header: Version 6, Traffic Class 0, Flow Label 0
        out[0] = 0x60.toByte()
        out[1] = 0
        out[2] = 0
        out[3] = 0
        out[4] = (udpLen ushr 8).toByte()
        out[5] = (udpLen and 0xFF).toByte()
        out[6] = 17.toByte() // Next Header = UDP
        out[7] = 64.toByte() // Hop Limit

        // Swap Source (bytes 8..23) and Destination (bytes 24..39) IPv6 addresses
        System.arraycopy(origIpPacket, 24, out, 8, 16)
        System.arraycopy(origIpPacket, 8, out, 24, 16)

        // UDP Header (Swap Src & Dst Ports)
        out[40] = origIpPacket[42]
        out[41] = origIpPacket[43]
        out[42] = origIpPacket[40]
        out[43] = origIpPacket[41]
        out[44] = (udpLen ushr 8).toByte()
        out[45] = (udpLen and 0xFF).toByte()
        out[46] = 0
        out[47] = 0

        System.arraycopy(udpPayload, 0, out, 48, udpPayload.size)

        // IPv6 requires non-zero UDP checksum computed over IPv6 pseudo-header + UDP segment
        val udpChecksum = computeIpv6UdpChecksum(out, 8, 24, 40, udpLen)
        val finalChecksum = if (udpChecksum == 0) 0xFFFF else udpChecksum
        out[46] = (finalChecksum ushr 8).toByte()
        out[47] = (finalChecksum and 0xFF).toByte()

        return out
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length) {
            val high = (data[i].toInt() and 0xFF) shl 8
            val low = if (i + 1 < offset + length) data[i + 1].toInt() and 0xFF else 0
            sum += (high or low).toLong()
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeIpv6UdpChecksum(
        packet: ByteArray,
        srcOffset: Int,
        dstOffset: Int,
        udpOffset: Int,
        udpLen: Int
    ): Int {
        var sum = 0L

        fun addWords(offset: Int, len: Int) {
            var i = offset
            while (i < offset + len) {
                val high = (packet[i].toInt() and 0xFF) shl 8
                val low = if (i + 1 < offset + len) packet[i + 1].toInt() and 0xFF else 0
                sum += (high or low).toLong()
                i += 2
            }
        }

        // IPv6 pseudo-header: src (16B) + dst (16B) + upper-layer length (4B) + next header (17)
        addWords(srcOffset, 16)
        addWords(dstOffset, 16)
        sum += (udpLen ushr 16).toLong() and 0xFFFFL
        sum += (udpLen and 0xFFFF).toLong()
        sum += 17L

        // UDP header + payload
        addWords(udpOffset, udpLen)

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }
}

/**
 * Rate-limits per-domain and global DNS block notifications so a single phishing page
 * firing dozens of sub-requests does not flood the user's notification shade.
 */
class DnsNotificationRateLimiter(
    private val perDomainWindowMs: Long = 10 * 60 * 1000L,
    private val globalWindowMs: Long = 10 * 60 * 1000L,
    private val maxGlobalPerWindow: Int = 5
) {
    private val domainLastNotified = mutableMapOf<String, Long>()
    private val globalTimestamps = ArrayDeque<Long>()

    @Synchronized
    fun shouldNotify(domain: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val last = domainLastNotified[domain]
        if (last != null && nowMs - last < perDomainWindowMs) {
            return false
        }
        while (globalTimestamps.isNotEmpty() && nowMs - globalTimestamps.first() >= globalWindowMs) {
            globalTimestamps.removeFirst()
        }
        if (globalTimestamps.size >= maxGlobalPerWindow) {
            return false
        }
        domainLastNotified[domain] = nowMs
        globalTimestamps.addLast(nowMs)
        return true
    }
}
