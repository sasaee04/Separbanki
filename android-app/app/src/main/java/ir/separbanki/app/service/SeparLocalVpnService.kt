package ir.separbanki.app.service

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Layer 2: Rootless Local DNS Filter using Android VpnService.
 * Only routes DNS traffic (10.215.173.2) through the local TUN interface so normal browsing
 * bandwidth is unaffected while phishing domains (fake Shaparak/Sana/etc.) receive NXDOMAIN locally.
 */
class SeparLocalVpnService : VpnService() {

    companion object {
        const val ACTION_START = "ir.separbanki.app.VPN_START"
        const val ACTION_STOP = "ir.separbanki.app.VPN_STOP"

        private const val LOCAL_TUN_IP = "10.215.173.1"
        private const val LOCAL_DNS_IP = "10.215.173.2"
        private const val UPSTREAM_DNS = "1.1.1.1"
        private const val FOREGROUND_ID = 2001

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _blockedDomainsCount = MutableStateFlow(0)
        val blockedDomainsCount: StateFlow<Int> = _blockedDomainsCount.asStateFlow()
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private var workerThread: Thread? = null
    private val running = AtomicBoolean(false)
    private val blockedCounter = AtomicInteger(0)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopLocalVpn()
            return START_NOT_STICKY
        }
        startLocalVpn()
        return START_STICKY
    }

    private fun startLocalVpn() {
        if (running.getAndSet(true)) return

        startForeground(
            FOREGROUND_ID,
            AlertNotifier.buildVpnForegroundNotification(this, blockedCounter.get())
        )

        val builder = Builder()
            .setSession("سپر بانکی — فیلتر محلی DNS")
            .addAddress(LOCAL_TUN_IP, 32)
            .addDnsServer(LOCAL_DNS_IP)
            .addRoute(LOCAL_DNS_IP, 32)
            .setMtu(1500)

        tunInterface = builder.establish()
        if (tunInterface == null) {
            stopLocalVpn()
            return
        }

        _isRunning.value = true
        workerThread = Thread(::runDnsFilterLoop, "SeparLocalDnsLoop").apply { start() }
    }

    private fun stopLocalVpn() {
        running.set(false)
        _isRunning.value = false
        workerThread?.interrupt()
        workerThread = null
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopLocalVpn()
        super.onDestroy()
    }

    private fun runDnsFilterLoop() {
        val fd = tunInterface?.fileDescriptor ?: return
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)
        val packet = ByteArray(32767)

        while (running.get() && !Thread.currentThread().isInterrupted) {
            val length = try {
                input.read(packet)
            } catch (_: Exception) {
                break
            }
            if (length <= 28) continue

            // IPv4 (version 4) + UDP (protocol 17)
            val version = (packet[0].toInt() ushr 4) and 0x0F
            val protocol = packet[9].toInt() and 0xFF
            if (version != 4 || protocol != 17) continue

            val ipHeaderLen = (packet[0].toInt() and 0x0F) * 4
            if (length < ipHeaderLen + 8 + 12) continue

            val dstPort = ((packet[ipHeaderLen + 2].toInt() and 0xFF) shl 8) or
                (packet[ipHeaderLen + 3].toInt() and 0xFF)
            if (dstPort != 53) continue

            val udpPayloadOffset = ipHeaderLen + 8
            val dnsLen = length - udpPayloadOffset
            val dnsQuery = packet.copyOfRange(udpPayloadOffset, udpPayloadOffset + dnsLen)
            val domain = parseDnsQuestionDomain(dnsQuery)

            val dnsResponse: ByteArray? = if (domain != null && shouldBlockDomain(domain)) {
                val count = blockedCounter.incrementAndGet()
                _blockedDomainsCount.value = count
                ThreatHistoryStore.addRecord(
                    context = applicationContext,
                    source = "فیلتر محلی DNS",
                    title = "دامنه فیشینگ مسدود شد",
                    snippet = domain,
                    verdict = ThreatVerdict.DANGEROUS,
                    riskScore = 95
                )
                AlertNotifier.showThreatWarning(
                    context = applicationContext,
                    title = "دامنه جعلی مسدود شد!",
                    body = "سپر بانکی اتصال به دامنه پرخطر $domain را پیش از بارگذاری قطع کرد.",
                    notificationId = (domain.hashCode() and 0x7FFFFFFF)
                )
                buildNxDomainResponse(dnsQuery)
            } else {
                forwardDnsQuery(dnsQuery)
            }

            if (dnsResponse != null) {
                val replyPacket = buildIpv4UdpReply(packet, ipHeaderLen, dnsResponse)
                try {
                    output.write(replyPacket)
                } catch (_: Exception) {
                    break
                }
            }
        }
    }

    private fun shouldBlockDomain(domain: String): Boolean {
        val result = ThreatAnalyzer.analyzeUrl("https://$domain")
        return result.verdict == ThreatVerdict.DANGEROUS
    }

    private fun forwardDnsQuery(dnsQuery: ByteArray): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 3000
            val upstream = InetAddress.getByName(UPSTREAM_DNS)
            socket.send(DatagramPacket(dnsQuery, dnsQuery.size, upstream, 53))
            val recvBuf = ByteArray(4096)
            val respPacket = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(respPacket)
            recvBuf.copyOf(respPacket.length)
        } catch (_: Exception) {
            null
        } finally {
            socket?.close()
        }
    }

    private fun parseDnsQuestionDomain(dns: ByteArray): String? {
        if (dns.size < 13) return null
        val sb = StringBuilder()
        var pos = 12
        while (pos < dns.size) {
            val labelLen = dns[pos].toInt() and 0xFF
            if (labelLen == 0) break
            if ((labelLen and 0xC0) != 0 || pos + 1 + labelLen > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dns, pos + 1, labelLen, Charsets.US_ASCII))
            pos += 1 + labelLen
        }
        return sb.toString().lowercase().ifBlank { null }
    }

    private fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            // QR=1 (response), RD preserved, RA=1, RCODE=3 (NXDOMAIN)
            resp[2] = ((resp[2].toInt() and 0x01) or 0x80).toByte()
            resp[3] = 0x83.toByte()
        }
        return resp
    }

    private fun buildIpv4UdpReply(origIpPacket: ByteArray, origIpHeaderLen: Int, udpPayload: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        // IPv4 Header
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0) // ID
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64.toByte()) // TTL
        buf.put(17.toByte()) // Protocol UDP
        buf.putShort(0) // Checksum placeholder

        // Swap Source & Destination IP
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
        out[26] = 0 // UDP checksum optional in IPv4
        out[27] = 0

        System.arraycopy(udpPayload, 0, out, 28, udpPayload.size)
        return out
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            val high = (data[i].toInt() and 0xFF) shl 8
            val low = if (i + 1 < offset + length) data[i + 1].toInt() and 0xFF else 0
            sum += high or low
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }
}
