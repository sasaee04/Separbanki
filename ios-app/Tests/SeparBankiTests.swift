import XCTest

final class SeparBankiTests: XCTestCase {
    func testDetectsFakeShaparakAndAllowsOfficial() {
        let fake = ThreatAnalyzer.analyzeUrl("https://shaparak-ir.xyz/pay")
        XCTAssertEqual(fake.verdict, .dangerous)

        let official = ThreatAnalyzer.analyzeUrl("https://sep.shaparak.ir/OnlinePG")
        XCTAssertEqual(official.verdict, .safe)
    }

    func testDetectsSanaSmsPhishing() {
        let sms = "ابلاغیه فوری ثنا ظرف ۲ ساعت: https://adliran-sana.top/view"
        let res = ThreatAnalyzer.analyzeSms(message: sms, sender: "09381249011")
        XCTAssertEqual(res.verdict, .dangerous)
    }

    func testRedactsPiiAndKeepsUrl() {
        let raw = "جناب آقای علی رضایی کارت ۶۰۳۷-۹۹۱۸-۱۲۳۴-۵۶۷۸ و رمز پویا: 482915 در https://shaparak-ir.xyz/pay"
        let out = PiiRedactor.redact(text: raw, sender: "09123456789")
        XCTAssertFalse(out.redactedText.contains("6037"))
        XCTAssertFalse(out.redactedText.contains("482915"))
        XCTAssertTrue(out.redactedText.contains("https://shaparak-ir.xyz/pay"))
        XCTAssertEqual(out.redactedSender, "[شماره-موبایل-شخصی]")
    }

    func testCryptoKitSha256() {
        let digest = ThreatAnalyzer.sha256(data: Data("abc".utf8))
        XCTAssertEqual(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }
}
