package ir.separbanki.app

import ir.separbanki.app.security.PiiRedactor
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatAnalyzerAndRedactorTest {

    @Test
    fun detectsFakeShaparakDomainAndAllowsOfficial() {
        val fake = ThreatAnalyzer.analyzeUrl("https://shaparak-ir.xyz/pay")
        assertEquals(ThreatVerdict.DANGEROUS, fake.verdict)
        assertTrue(fake.riskScore >= 80)

        val official = ThreatAnalyzer.analyzeUrl("https://sep.shaparak.ir/OnlinePG")
        assertEquals(ThreatVerdict.SAFE, official.verdict)
    }

    @Test
    fun detectsSanaPhishingSmsFromPersonalMobile() {
        val sms = "اخطار فوری قوه قضاییه: ابلاغیه ثنا ظرف ۲ ساعت: https://adliran-sana.top/view"
        val res = ThreatAnalyzer.analyzeSms(sms, "09381249011")
        assertEquals(ThreatVerdict.DANGEROUS, res.verdict)
        assertTrue(res.riskScore >= 85)
    }

    @Test
    fun detectsYaranehMalwareApkWithSmsPermissions() {
        val res = ThreatAnalyzer.analyzeApk(
            appName = "استعلام یارانه.apk",
            packageName = "com.fake.yarane",
            permissions = listOf(
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.INTERNET"
            )
        )
        assertEquals(ThreatVerdict.DANGEROUS, res.verdict)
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
}
