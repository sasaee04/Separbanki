import XCTest

private struct GoldenCase: Decodable {
    let id: String
    let mode: String
    let url: String?
    let sender: String?
    let message: String?
    let appName: String?
    let packageName: String?
    let permissions: [String]?
    let expectedVerdicts: [String]
    let minScore: Int
    let maxScore: Int
}

private struct GoldenSuite: Decodable {
    let schemaVersion: Int
    let cases: [GoldenCase]
}

final class SeparBankiTests: XCTestCase {

    func testPassesAllSharedGoldenCasesFromJson() throws {
        let bundle = Bundle(for: SeparBankiTests.self)
        let url = bundle.url(forResource: "golden-cases", withExtension: "json")
            ?? bundle.url(forResource: "golden-cases", withExtension: "json", subdirectory: "Resources")
        let unwrappedUrl = try XCTUnwrap(url, "golden-cases.json must be synced into ios-app/Tests/Resources/")
        let data = try Data(contentsOf: unwrappedUrl)
        let suite = try JSONDecoder().decode(GoldenSuite.self, from: data)
        XCTAssertGreaterThanOrEqual(suite.cases.count, 10)

        for item in suite.cases {
            let result: AnalysisResult
            switch item.mode {
            case "url":
                result = ThreatAnalyzer.analyzeUrl(item.url ?? "")
            case "sms":
                result = ThreatAnalyzer.analyzeSms(message: item.message ?? "", sender: item.sender ?? "")
            case "apk":
                result = ThreatAnalyzer.analyzeApk(
                    appName: item.appName ?? "",
                    packageName: item.packageName ?? "",
                    permissions: item.permissions ?? []
                )
            default:
                XCTFail("Unknown golden case mode: \(item.mode)")
                continue
            }

            XCTAssertTrue(
                item.expectedVerdicts.contains(result.verdict.rawValue),
                "Case \(item.id): verdict \(result.verdict.rawValue) not in \(item.expectedVerdicts) (score=\(result.riskScore))"
            )
            XCTAssertGreaterThanOrEqual(result.riskScore, item.minScore, "Case \(item.id) score below minScore")
            XCTAssertLessThanOrEqual(result.riskScore, item.maxScore, "Case \(item.id) score above maxScore")
        }
    }

    func testVerifiesBundledEd25519RulesSignature() throws {
        let bundle = Bundle(for: SeparBankiTests.self)
        let rulesUrl = bundle.url(forResource: "rules.v1", withExtension: "json")
            ?? bundle.url(forResource: "rules.v1", withExtension: "json", subdirectory: "Resources")
        let sigUrl = bundle.url(forResource: "rules.v1", withExtension: "sig")
            ?? bundle.url(forResource: "rules.v1", withExtension: "sig", subdirectory: "Resources")
        let pubUrl = bundle.url(forResource: "rules.pub", withExtension: "pem")
            ?? bundle.url(forResource: "rules.pub", withExtension: "pem", subdirectory: "Resources")

        let rulesData = try Data(contentsOf: XCTUnwrap(rulesUrl))
        let sigString = try String(contentsOf: XCTUnwrap(sigUrl), encoding: .utf8)
        let pubPem = try String(contentsOf: XCTUnwrap(pubUrl), encoding: .utf8)

        XCTAssertTrue(
            RulesRepository.verifyEd25519Signature(payload: rulesData, signatureBase64: sigString, publicKeyPem: pubPem),
            "Bundled rules.v1.json signature must verify against rules.pub.pem"
        )
        XCTAssertFalse(
            RulesRepository.verifyEd25519Signature(payload: Data("tampered".utf8), signatureBase64: sigString, publicKeyPem: pubPem),
            "Tampered payload must fail Ed25519 verification"
        )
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
