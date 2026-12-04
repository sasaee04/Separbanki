package ir.separbanki.app

import ir.separbanki.app.security.PiiRedactor
import ir.separbanki.app.security.RulesRepository
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict
import ir.separbanki.app.service.DnsNotificationRateLimiter
import ir.separbanki.app.service.DnsPacketCodec
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class ThreatAnalyzerAndRedactorTest {

    @Test
    fun passesAllSharedGoldenCasesFromJson() {
        val stream = javaClass.classLoader?.getResourceAsStream("golden-cases.json")
        assertNotNull("golden-cases.json must be synced into app/src/test/resources/", stream)
        val raw = stream!!.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val cases = JSONObject(raw).getJSONArray("cases")
        assertTrue("Expected at least 10 golden cases", cases.length() >= 10)

        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            val mode = c.getString("mode")
            val expectedArr = c.getJSONArray("expectedVerdicts")
            val expectedVerdicts = buildSet {
                for (j in 0 until expectedArr.length()) {
                    add(expectedArr.getString(j).uppercase())
                }
            }
            val minScore = c.getInt("minScore")
            val maxScore = c.getInt("maxScore")

            val result = when (mode) {
                "url" -> ThreatAnalyzer.analyzeUrl(c.getString("url"))
                "sms" -> ThreatAnalyzer.analyzeSms(c.getString("message"), c.optString("sender", ""))
                "apk" -> {
                    val permsArr = c.getJSONArray("permissions")
                    val perms = List(permsArr.length()) { idx -> permsArr.getString(idx) }
                    ThreatAnalyzer.analyzeApk(
                        appName = c.getString("appName"),
                        packageName = c.getString("packageName"),
                        permissions = perms
                    )
                }
                else -> throw IllegalArgumentException("Unknown golden mode: $mode")
            }

            assertTrue(
                "Golden case $id verdict ${result.verdict.name} not in $expectedVerdicts (score=${result.riskScore})",
                expectedVerdicts.contains(result.verdict.name)
            )
            assertTrue(
                "Golden case $id score ${result.riskScore} < minScore $minScore",
                result.riskScore >= minScore
            )
            assertTrue(
                "Golden case $id score ${result.riskScore} > maxScore $maxScore",
                result.riskScore <= maxScore
            )
        }
    }

    @Test
    fun detectsBankOtpNotificationsAccurately() {
        assertTrue(ThreatAnalyzer.isBankOtpNotification("بانک ملت: رمز پویا: 482915 مبلغ 250000 ریال"))
        assertFalse(ThreatAnalyzer.isBankOtpNotification("سلام خوبی؟ فردا ساعت ۱۰ می‌بینمت."))
    }

    @Test
    fun redactsPersonalDataWhilePreservingUrls() {
        val raw = "جناب آقای علی رضایی کارت ۶۰۳۷-۹۹۱۸-۱۲۳۴-۵۶۷۸ و رمز پویا: 482915 مبلغ 250000 ریال در https://shaparak-ir.xyz/pay"
        val out = PiiRedactor.redact(raw, "09123456789")
        assertFalse(out.redactedText.contains("6037"))
        assertFalse(out.redactedText.contains("482915"))
        assertFalse(out.redactedText.contains("علی رضایی"))
        assertTrue(out.redactedText.contains("https://shaparak-ir.xyz/pay"))
        assertEquals("[شماره-موبایل-شخصی]", out.redactedSender)
    }

    @Test
    fun computesStandardSha256() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ThreatAnalyzer.sha256("abc".toByteArray())
        )
    }

    @Test
    fun parsesIpv4AndIpv6DnsPacketsAndBuildsNxDomainReply() {
        val dnsQuery = buildSimpleDnsQuery("shaparak-ir.xyz")

        // IPv4 UDP packet to port 53
        val ipv4Packet = ByteArray(20 + 8 + dnsQuery.size)
        ipv4Packet[0] = 0x45.toByte()
        ipv4Packet[9] = 17.toByte() // UDP
        ipv4Packet[12] = 10; ipv4Packet[13] = 215.toByte(); ipv4Packet[14] = 173.toByte(); ipv4Packet[15] = 1
        ipv4Packet[16] = 10; ipv4Packet[17] = 215.toByte(); ipv4Packet[18] = 173.toByte(); ipv4Packet[19] = 2
        ipv4Packet[20] = 0xD4.toByte(); ipv4Packet[21] = 0x31 // srcPort 54321
        ipv4Packet[22] = 0x00; ipv4Packet[23] = 53 // dstPort 53
        System.arraycopy(dnsQuery, 0, ipv4Packet, 28, dnsQuery.size)

        val parsedV4 = DnsPacketCodec.parseUdpDnsPacket(ipv4Packet, ipv4Packet.size)
        assertNotNull(parsedV4)
        assertEquals(4, parsedV4!!.ipVersion)
        assertEquals("shaparak-ir.xyz", parsedV4.domain)

        val nx = DnsPacketCodec.buildNxDomainResponse(parsedV4.dnsPayload)
        assertEquals(0x83, nx[3].toInt() and 0xFF) // RA=1, RCODE=3 (NXDOMAIN)

        val replyV4 = DnsPacketCodec.buildUdpReplyPacket(ipv4Packet, parsedV4, nx)
        assertEquals(ipv4Packet[16], replyV4[12]) // swapped src/dst IP
        assertEquals(53, replyV4[21].toInt() and 0xFF) // swapped srcPort = 53

        // IPv6 UDP packet to port 53
        val ipv6Packet = ByteArray(40 + 8 + dnsQuery.size)
        ipv6Packet[0] = 0x60.toByte()
        ipv6Packet[6] = 17.toByte() // Next Header = UDP
        ipv6Packet[8] = 0xFD.toByte(); ipv6Packet[23] = 1 // src fd00::1
        ipv6Packet[24] = 0xFD.toByte(); ipv6Packet[39] = 2 // dst fd00::2
        ipv6Packet[40] = 0xD4.toByte(); ipv6Packet[41] = 0x31
        ipv6Packet[42] = 0x00; ipv6Packet[43] = 53
        System.arraycopy(dnsQuery, 0, ipv6Packet, 48, dnsQuery.size)

        val parsedV6 = DnsPacketCodec.parseUdpDnsPacket(ipv6Packet, ipv6Packet.size)
        assertNotNull(parsedV6)
        assertEquals(6, parsedV6!!.ipVersion)
        assertEquals("shaparak-ir.xyz", parsedV6.domain)

        val replyV6 = DnsPacketCodec.buildUdpReplyPacket(ipv6Packet, parsedV6, nx)
        assertEquals(0x60, replyV6[0].toInt() and 0xF0)
        assertEquals(2, replyV6[23].toInt() and 0xFF) // swapped src IPv6 last byte
        assertEquals(1, replyV6[39].toInt() and 0xFF) // swapped dst IPv6 last byte
        val udpChecksum = ((replyV6[46].toInt() and 0xFF) shl 8) or (replyV6[47].toInt() and 0xFF)
        assertTrue("IPv6 UDP checksum must be non-zero", udpChecksum != 0)
    }

    @Test
    fun rateLimitsDnsBlockNotificationsPerDomainAndGlobally() {
        val limiter = DnsNotificationRateLimiter(
            perDomainWindowMs = 60_000L,
            globalWindowMs = 60_000L,
            maxGlobalPerWindow = 3
        )
        assertTrue(limiter.shouldNotify("a.xyz", 1000L))
        assertFalse(limiter.shouldNotify("a.xyz", 2000L)) // same domain within window
        assertTrue(limiter.shouldNotify("b.xyz", 3000L))
        assertTrue(limiter.shouldNotify("c.xyz", 4000L))
        assertFalse(limiter.shouldNotify("d.xyz", 5000L)) // global cap reached
        assertTrue(limiter.shouldNotify("d.xyz", 70_000L)) // window expired
    }

    @Test
    fun rulesRepositoryLoadsBundledSharedRules() {
        val rules = RulesRepository.activeRules
        assertEquals(1, rules.schemaVersion)
        assertTrue(rules.trustedDomains.size >= 50)
        assertTrue(rules.urgencyPatterns.isNotEmpty())
    }

    private fun buildSimpleDnsQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        // 12-byte DNS header
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0) // root label
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // QTYPE=A, QCLASS=IN
        return out.toByteArray()
    }
}
