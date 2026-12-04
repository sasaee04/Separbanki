package ir.separbanki.app.service

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import ir.separbanki.app.data.DnsUpstreamPreset
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.RulesRepository
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.LinkedHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Layer 2: Rootless Local DNS Filter using Android VpnService.
 * - Supports both IPv4 and IPv6 UDP DNS queries via local TUN addresses/routes.
 * - Uses user-configurable upstream DNS resolvers (System/ISP default, Cloudflare, Google, Quad9, Custom)
 *   with automatic fallback across upstreams on timeout, plus TCP DNS fallback for truncated (TC=1) replies.
 * - Runs queries on a bounded 4-thread pool with a short-TTL (60s) LRU response cache.
 * - Rate-limits and groups block notifications to avoid spamming the user.
 * - Supports an explicitly opt-in, time-limited (30s) OTP DNS pause mode (honestly labeled: only pauses new
 *   DNS lookups on this VPN and cannot cut already-open sockets or Private DNS/DoH tunnels).
 */
class SeparLocalVpnService : VpnService() {

    companion object {
        const val ACTION_START = "ir.separbanki.app.VPN_START"
        const val ACTION_STOP = "ir.separbanki.app.VPN_STOP"
        const val ACTION_OTP_PAUSE_30S = "ir.separbanki.app.VPN_OTP_PAUSE_30S"

        private const val LOCAL_TUN_IPV4 = "10.215.173.1"
        private const val LOCAL_DNS_IPV4 = "10.215.173.2"
        private const val LOCAL_TUN_IPV6 = "fd00:53a7:b411::1"
        private const val LOCAL_DNS_IPV6 = "fd00:53a7:b411::2"
        private const val FOREGROUND_ID = 2001

        private const val CACHE_MAX_ENTRIES = 256
        private const val CACHE_TTL_MS = 60_000L

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _blockedDomainsCount = MutableStateFlow(0)
        val blockedDomainsCount: StateFlow<Int> = _blockedDomainsCount.asStateFlow()

        private val _otpPauseUntilMs = MutableStateFlow(0L)
        val otpPauseUntilMs: StateFlow<Long> = _otpPauseUntilMs.asStateFlow()

        private val _lastActiveUpstream = MutableStateFlow("پیش‌فرض سیستم")
        val lastActiveUpstream: StateFlow<String> = _lastActiveUpstream.asStateFlow()
    }

    private data class CachedDnsAnswer(
        val responseBytes: ByteArray,
        val expiresAtMs: Long
    )

    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var workerPool: ExecutorService? = null
    private val running = AtomicBoolean(false)
    private val blockedCounter = AtomicInteger(0)
    private val outputWriteLock = Any()
    private val rateLimiter = DnsNotificationRateLimiter()

    private val dnsCache = object : LinkedHashMap<String, CachedDnsAnswer>(CACHE_MAX_ENTRIES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedDnsAnswer>?): Boolean {
            return size > CACHE_MAX_ENTRIES
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ThreatHistoryStore.init(applicationContext)
        RulesRepository.init(applicationContext)

        when (intent?.action) {
            ACTION_STOP -> {
                stopLocalVpn()
                return START_NOT_STICKY
            }
            ACTION_OTP_PAUSE_30S -> {
                if (ThreatHistoryStore.otp30sVpnPauseEnabled.value) {
                    _otpPauseUntilMs.value = System.currentTimeMillis() + 30_000L
                    if (!running.get()) {
                        startLocalVpn()
                    }
                }
                return START_STICKY
            }
            else -> {
                startLocalVpn()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopLocalVpn()
        super.onRevoke()
    }

    private fun startLocalVpn() {
        if (running.getAndSet(true)) return

        startForeground(
            FOREGROUND_ID,
            AlertNotifier.buildVpnForegroundNotification(this, blockedCounter.get())
        )

        val builder = Builder()
            .setSession("سپر بانکی — فیلتر محلی DNS")
            .addAddress(LOCAL_TUN_IPV4, 32)
            .addDnsServer(LOCAL_DNS_IPV4)
            .addRoute(LOCAL_DNS_IPV4, 32)
            .addAddress(LOCAL_TUN_IPV6, 128)
            .addDnsServer(LOCAL_DNS_IPV6)
            .addRoute(LOCAL_DNS_IPV6, 128)
            .setMtu(1500)

        runCatching { builder.addDisallowedApplication(packageName) }

        tunInterface = builder.establish()
        if (tunInterface == null) {
            stopLocalVpn()
            return
        }

        _isRunning.value = true
        workerPool = Executors.newFixedThreadPool(4)
        readerThread = Thread(::runTunReaderLoop, "SeparLocalDnsReader").apply { start() }
    }

    private fun stopLocalVpn() {
        running.set(false)
        _isRunning.value = false
        _otpPauseUntilMs.value = 0L
        readerThread?.interrupt()
        readerThread = null
        workerPool?.shutdownNow()
        workerPool = null
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        synchronized(dnsCache) { dnsCache.clear() }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopLocalVpn()
        super.onDestroy()
    }

    private fun runTunReaderLoop() {
        val fd = tunInterface?.fileDescriptor ?: return
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)
        val readBuf = ByteArray(32767)

        while (running.get() && !Thread.currentThread().isInterrupted) {
            val length = try {
                input.read(readBuf)
            } catch (_: Exception) {
                break
            }
            if (length <= 0) continue

            val packetCopy = readBuf.copyOf(length)
            val parsed = DnsPacketCodec.parseUdpDnsPacket(packetCopy, length) ?: continue

            workerPool?.execute {
                handleDnsPacket(packetCopy, parsed, output)
            }
        }
    }

    private fun handleDnsPacket(
        origPacket: ByteArray,
        parsed: ParsedDnsPacket,
        output: FileOutputStream
    ) {
        val domain = parsed.domain
        val now = System.currentTimeMillis()

        val dnsResponse: ByteArray? = when {
            // Optional, explicitly opt-in 30-second OTP DNS pause for non-official domains
            now < _otpPauseUntilMs.value && domain != null && !isTrustedOfficialDomain(domain) -> {
                DnsPacketCodec.buildRefusedResponse(parsed.dnsPayload)
            }

            domain != null && shouldBlockDomain(domain) -> {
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
                if (rateLimiter.shouldNotify(domain, now)) {
                    AlertNotifier.showGroupedDnsBlockWarning(
                        context = applicationContext,
                        domain = domain,
                        totalBlocked = count
                    )
                }
                DnsPacketCodec.buildNxDomainResponse(parsed.dnsPayload)
            }

            else -> {
                resolveWithCacheAndFallback(domain, parsed.queryType, parsed.dnsPayload, now)
            }
        }

        if (dnsResponse != null && running.get()) {
            val replyPacket = DnsPacketCodec.buildUdpReplyPacket(origPacket, parsed, dnsResponse)
            synchronized(outputWriteLock) {
                try {
                    output.write(replyPacket)
                } catch (_: Exception) {
                    // TUN closed during shutdown
                }
            }
        }
    }

    private fun isTrustedOfficialDomain(domain: String): Boolean {
        return ir.separbanki.app.security.TrustedDomains.findOfficialEntity(domain) != null
    }

    private fun shouldBlockDomain(domain: String): Boolean {
        val result = ThreatAnalyzer.analyzeUrl("https://$domain")
        return result.verdict == ThreatVerdict.DANGEROUS
    }

    private fun resolveWithCacheAndFallback(
        domain: String?,
        qtype: Int,
        dnsQuery: ByteArray,
        nowMs: Long
    ): ByteArray? {
        val cacheKey = if (domain != null) "$domain:$qtype" else null
        if (cacheKey != null) {
            synchronized(dnsCache) {
                val cached = dnsCache[cacheKey]
                if (cached != null && nowMs < cached.expiresAtMs && cached.responseBytes.size >= 2) {
                    val patched = cached.responseBytes.copyOf()
                    // Copy incoming transaction ID into cached response
                    patched[0] = dnsQuery[0]
                    patched[1] = dnsQuery[1]
                    return patched
                }
            }
        }

        val upstreams = resolveUpstreamCandidates()
        for (upstreamIp in upstreams) {
            val udpReply = forwardDnsUdp(dnsQuery, upstreamIp)
            if (udpReply != null) {
                val finalReply = if (DnsPacketCodec.isTruncatedResponse(udpReply)) {
                    forwardDnsTcp(dnsQuery, upstreamIp) ?: udpReply
                } else {
                    udpReply
                }
                _lastActiveUpstream.value = upstreamIp
                if (cacheKey != null) {
                    synchronized(dnsCache) {
                        dnsCache[cacheKey] = CachedDnsAnswer(finalReply.copyOf(), nowMs + CACHE_TTL_MS)
                    }
                }
                return finalReply
            }
        }
        return null
    }

    private fun resolveUpstreamCandidates(): List<String> {
        val preset = ThreatHistoryStore.dnsPreset.value
        val candidates = mutableListOf<String>()

        when (preset) {
            DnsUpstreamPreset.SYSTEM_ISP -> {
                candidates.addAll(getSystemDnsServers())
                candidates.addAll(listOf("9.9.9.9", "1.1.1.1", "8.8.8.8"))
            }
            DnsUpstreamPreset.CUSTOM -> {
                val custom = ThreatHistoryStore.customDnsIp.value.trim()
                if (isValidIpLiteral(custom)) {
                    candidates.add(custom)
                }
                candidates.addAll(getSystemDnsServers())
                candidates.add("9.9.9.9")
            }
            else -> {
                candidates.addAll(preset.defaultServers)
                candidates.addAll(getSystemDnsServers())
                candidates.add("9.9.9.9")
            }
        }

        return candidates
            .filter { it != LOCAL_DNS_IPV4 && it != LOCAL_DNS_IPV6 && it.isNotBlank() }
            .distinct()
    }

    private fun getSystemDnsServers(): List<String> {
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
            val network = cm.activeNetwork ?: return emptyList()
            val props = cm.getLinkProperties(network) ?: return emptyList()
            props.dnsServers
                .mapNotNull { it.hostAddress?.substringBefore('%') }
                .filter { it != LOCAL_DNS_IPV4 && it != LOCAL_DNS_IPV6 }
                .sortedBy { if (it.contains(':')) 1 else 0 } // Prefer IPv4 upstream first for broad ISP compatibility
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun isValidIpLiteral(ip: String): Boolean {
        if (ip.isBlank()) return false
        return try {
            val addr = InetAddress.getByName(ip)
            addr is Inet4Address || ip.contains(':')
        } catch (_: Exception) {
            false
        }
    }

    private fun forwardDnsUdp(dnsQuery: ByteArray, upstreamIp: String): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 2000
            val upstream = InetAddress.getByName(upstreamIp)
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

    private fun forwardDnsTcp(dnsQuery: ByteArray, upstreamIp: String): ByteArray? {
        var socket: Socket? = null
        return try {
            socket = Socket()
            protect(socket)
            socket.connect(InetSocketAddress(InetAddress.getByName(upstreamIp), 53), 2500)
            socket.soTimeout = 2500
            val out = DataOutputStream(socket.getOutputStream())
            val input = DataInputStream(socket.getInputStream())
            out.writeShort(dnsQuery.size)
            out.write(dnsQuery)
            out.flush()
            val respLen = input.readUnsignedShort()
            if (respLen <= 0 || respLen > 8192) return null
            val resp = ByteArray(respLen)
            input.readFully(resp)
            resp
        } catch (_: Exception) {
            null
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {
            }
        }
    }
}
