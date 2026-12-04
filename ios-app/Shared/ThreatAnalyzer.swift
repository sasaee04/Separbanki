import CryptoKit
import Foundation

public enum ThreatVerdict: String, Codable {
    case safe
    case suspicious
    case dangerous

    public var labelFa: String {
        switch self {
        case .safe: return "امن"
        case .suspicious: return "مشکوک"
        case .dangerous: return "خطرناک"
        }
    }
}

public struct ThreatSignal: Identifiable, Equatable {
    public let id: String
    public let label: String
    public let detail: String
    public let weight: Int
}

public struct AnalysisResult: Equatable {
    public let mode: String
    public let verdict: ThreatVerdict
    public let riskScore: Int
    public let headline: String
    public let summary: String
    public let impersonatedEntity: String?
    public let signals: [ThreatSignal]
    public let recommendedAction: String
    public let extractedUrls: [String]
}

/// 100% on-device Iranian anti-phishing analyzer for iOS app and offline ILMessageFilterExtension.
public enum ThreatAnalyzer {
    public static let officialDomains: [(domain: String, entity: String)] = [
        ("shaparak.ir", "شبکه الکترونیکی پرداخت کارت (شاپرک)"),
        ("pep.co.ir", "پرداخت الکترونیک پاسارگاد"),
        ("sadadpsp.ir", "پرداخت الکترونیک سداد"),
        ("behpardakht.com", "به‌پرداخت ملت"),
        ("sep.ir", "پرداخت الکترونیک سامان کیش"),
        ("asanpardakht.ir", "آسان‌پرداخت"),
        ("cbi.ir", "بانک مرکزی ایران"),
        ("bmi.ir", "بانک ملی ایران"),
        ("bankmellat.ir", "بانک ملت"),
        ("bsi.ir", "بانک صادرات ایران"),
        ("tejaratbank.ir", "بانک تجارت"),
        ("banksepah.ir", "بانک سپه"),
        ("bpi.ir", "بانک پاسارگاد"),
        ("sb24.ir", "بانک سامان"),
        ("blubank.com", "بلوبانک"),
        ("wepod.ir", "ویپاد"),
        ("adliran.ir", "سامانه ثنا (قوه قضاییه)"),
        ("sana.adliran.ir", "سامانه ابلاغ قضایی ثنا"),
        ("my.gov.ir", "پنجره ملی خدمات دولت هوشمند"),
        ("gov.ir", "سامانه رسمی دولتی"),
        ("fata.gov.ir", "پلیس فتا"),
        ("post.ir", "شرکت ملی پست"),
        ("sahamedalat.ir", "سامانه رسمی سهام عدالت"),
        ("digikala.com", "دیجی‌کالا"),
        ("snapp.ir", "اسنپ"),
        ("divar.ir", "دیوار")
    ]

    private static let brandKeywords: [(keyword: String, entity: String, official: String)] = [
        ("shaparak", "شبکه شاپرک", "shaparak.ir"),
        ("adliran", "سامانه ثنا", "adliran.ir"),
        ("sana", "سامانه ثنا", "sana.adliran.ir"),
        ("eblagh", "ابلاغیه قضایی ثنا", "adliran.ir"),
        ("saham", "سهام عدالت", "sahamedalat.ir"),
        ("yarane", "سامانه یارانه", "my.gov.ir"),
        ("kalabarg", "کالابرگ", "my.gov.ir"),
        ("mellat", "بانک ملت", "bankmellat.ir"),
        ("melli", "بانک ملی", "bmi.ir"),
        ("post-ir", "شرکت ملی پست", "post.ir")
    ]

    private static let suspiciousTlds = [
        ".xyz", ".top", ".online", ".site", ".click", ".club", ".shop",
        ".buzz", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".vip", ".work"
    ]

    private static let shorteners = [
        "bit.ly", "tinyurl.com", "yun.ir", "b2n.ir", "cutt.ly", "t.ly", "is.gd", "zil.ink"
    ]

    public static func sha256(data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func levenshteinDistance(_ a: String, _ b: String) -> Int {
        let aChars = Array(a)
        let bChars = Array(b)
        let m = aChars.count
        let n = bChars.count
        var dp = Array(repeating: Array(repeating: 0, count: n + 1), count: m + 1)
        for i in 0...m { dp[i][0] = i }
        for j in 0...n { dp[0][j] = j }
        for i in 1...m {
            for j in 1...n {
                let cost = aChars[i - 1] == bChars[j - 1] ? 0 : 1
                dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            }
        }
        return dp[m][n]
    }

    public static func extractUrls(from text: String) -> [String] {
        let pattern = #"(?:https?://)?(?:www\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:/[^\s،؛]*)?"#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return []
        }
        let ns = text as NSString
        let matches = regex.matches(in: text, range: NSRange(location: 0, length: ns.length))
        var seen = Set<String>()
        var urls: [String] = []
        for m in matches {
            let candidate = ns.substring(with: m.range)
                .trimmingCharacters(in: CharacterSet(charactersIn: ".)،؛"))
            let lower = candidate.lowercased()
            if candidate.contains("."),
               candidate.range(of: #"^\d+\.\d+$"#, options: .regularExpression) == nil,
               !lower.hasSuffix(".apk"),
               seen.insert(candidate).inserted {
                urls.append(candidate)
            }
        }
        return urls
    }

    private static func scoreToVerdict(_ score: Int) -> ThreatVerdict {
        if score >= 60 { return .dangerous }
        if score >= 28 { return .suspicious }
        return .safe
    }

    public static func analyzeUrl(_ rawUrl: String) -> AnalysisResult {
        let trimmed = rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let withProto = trimmed.lowercased().hasPrefix("http://") || trimmed.lowercased().hasPrefix("https://")
            ? trimmed
            : "https://\(trimmed)"
        guard let url = URL(string: withProto),
              let rawHost = url.host?.lowercased(),
              rawHost.contains(".") else {
            return AnalysisResult(
                mode: "url",
                verdict: .suspicious,
                riskScore: 45,
                headline: "فرمت آدرس وب معتبر نیست",
                summary: "آدرس واردشده ساختار استاندارد دامنه اینترنتی ندارد.",
                impersonatedEntity: nil,
                signals: [ThreatSignal(id: "INVALID_URL", label: "ساختار آدرس نامعتبر", detail: "لطفاً آدرس کامل سایت را وارد کنید.", weight: 45)],
                recommendedAction: "از باز کردن آدرس‌های نامشخص خودداری کنید.",
                extractedUrls: []
            )
        }

        let hostname = rawHost.hasPrefix("www.") ? String(rawHost.dropFirst(4)) : rawHost

        if let official = officialDomains.first(where: { hostname == $0.domain || hostname.hasSuffix(".\($0.domain)") }) {
            let isHttp = trimmed.lowercased().hasPrefix("http://")
            let score = isHttp ? 28 : 4
            return AnalysisResult(
                mode: "url",
                verdict: scoreToVerdict(score),
                riskScore: score,
                headline: isHttp ? "دامنه رسمی با اتصال ناامن" : "لینک امن و رسمی تأیید شد",
                summary: "دامنه \(hostname) متعلق به \(official.entity) است.",
                impersonatedEntity: nil,
                signals: [ThreatSignal(id: "OFFICIAL", label: "دامنه رسمی (\(official.entity))", detail: "تأییدشده در فهرست رسمی سپر بانکی.", weight: isHttp ? 28 : 0)],
                recommendedAction: "همچنان هنگام پرداخت قفل HTTPS و پسوند shaparak.ir را بررسی کنید.",
                extractedUrls: [trimmed]
            )
        }

        var signals: [ThreatSignal] = []
        var riskScore = 0
        var impersonated: String?

        for brand in brandKeywords where hostname.contains(brand.keyword) {
            impersonated = brand.entity
            signals.append(ThreatSignal(id: "BRAND", label: "جعل نام \(brand.entity)", detail: "دامنه رسمی \(brand.official) نیست.", weight: 55))
            riskScore += 55
            break
        }

        if impersonated == nil {
            let mainLabel = hostname.components(separatedBy: ".").first ?? ""
            for (target, entity, official) in [("shaparak", "شبکه شاپرک", "shaparak.ir"), ("adliran", "سامانه ثنا", "adliran.ir")] {
                let dist = levenshteinDistance(mainLabel, target)
                if dist > 0 && dist <= 2 {
                    impersonated = entity
                    signals.append(ThreatSignal(id: "TYPO", label: "تشابه نوشتاری با \(official)", detail: "تغییر \(dist) حرف برای فریب چشم.", weight: 52))
                    riskScore += 52
                    break
                }
            }
        }

        if let tld = suspiciousTlds.first(where: { hostname.hasSuffix($0) }) {
            signals.append(ThreatSignal(id: "TLD", label: "پسوند دامنه پرخطر (\(tld))", detail: "نهادهای بانکی ایران از این پسوند استفاده نمی‌کنند.", weight: 30))
            riskScore += 30
        }

        if shorteners.contains(where: { hostname == $0 || hostname.hasSuffix(".\($0)") }) {
            signals.append(ThreatSignal(id: "SHORT", label: "لینک کوتاه‌شده", detail: "مقصد واقعی لینک پنهان شده است.", weight: 32))
            riskScore += 32
        }

        if signals.isEmpty {
            signals.append(ThreatSignal(id: "UNKNOWN", label: "دامنه ناشناس", detail: "در فهرست دامنه‌های رسمی ثبت نیست.", weight: 16))
            riskScore = 16
        }

        let finalScore = min(100, riskScore)
        let verdict = scoreToVerdict(finalScore)
        return AnalysisResult(
            mode: "url",
            verdict: verdict,
            riskScore: finalScore,
            headline: verdict == .dangerous ? "خطر فیشینگ! لینک جعلی شناسایی شد" : (verdict == .suspicious ? "لینک مشکوک" : "تهدید بانکی آشکاری شناسایی نشد"),
            summary: verdict == .dangerous ? "دامنه \(hostname) ارتباطی با \(impersonated ?? "نهاد رسمی") ندارد." : "پیش از ورود اطلاعات بانکی، اصالت سایت را بررسی کنید.",
            impersonatedEntity: impersonated,
            signals: signals,
            recommendedAction: verdict == .dangerous ? "روی لینک کلیک نکنید و هیچ اطلاعات کارتی وارد ننمایید." : "در صورت پرداخت فقط از درگاه‌های *.shaparak.ir استفاده کنید.",
            extractedUrls: [trimmed]
        )
    }

    public static func analyzeSms(message: String, sender: String = "") -> AnalysisResult {
        let text = message.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSender = PiiRedactor.toLatinDigits(sender.trimmingCharacters(in: .whitespacesAndNewlines))
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")

        var signals: [ThreatSignal] = []
        var riskScore = 0
        var impersonated: String?

        let isPersonalMobile = cleanSender.range(of: #"^(?:\+98|0098|0)?9\d{9}$"#, options: .regularExpression) != nil
        let hasOfficialClaim = text.range(of: #"(ثنا|قوه\s*قضاییه|بانک|شاپرک|پست|سهام\s*عدالت|یارانه|پلیس\s*فتا)"#, options: .regularExpression) != nil

        if isPersonalMobile && hasOfficialClaim {
            signals.append(ThreatSignal(id: "PERSONAL_SENDER", label: "ارسال پیام رسمی از شماره شخصی", detail: "نهادهای قضایی و بانکی هرگز از خط شخصی پیامک نمی‌فرستند.", weight: 38))
            riskScore += 38
        }

        let patterns: [(pattern: String, label: String, weight: Int)] = [
            (#"(مسدود|تعلیق|بسته\s*خواهد\s*شد|ابطال\s*کارت)"#, "تهدید به مسدودی حساب", 32),
            (#"(فوری|ظرف\s*\d+\s*ساعت|تا\s*امشب|آخرین\s*مهلت)"#, "فشار زمانی مصنوعی", 22),
            (#"(ابلاغیه|ثنا|شکواییه|قوه\s*قضاییه)"#, "جعل ابلاغیه ثنا", 30),
            (#"(سهام\s*عدالت|یارانه|کالابرگ|مرسوله\s*پستی)"#, "طعمه یارانه یا مرسوله پستی", 26),
            (#"(رمز\s*پویا|رمز\s*دوم|cvv2|۲۰۰۰\s*تومان|۵۰۰۰\s*تومان)"#, "درخواست اطلاعات بانکی یا پرداخت خرد", 28),
            (#"(\.apk|نصب\s*برنامه|فایل\s*نصب)"#, "دعوت به نصب فایل ناشناس", 35)
        ]

        for (idx, item) in patterns.enumerated() {
            if text.range(of: item.pattern, options: [.regularExpression, .caseInsensitive]) != nil {
                signals.append(ThreatSignal(id: "SMS_\(idx)", label: item.label, detail: "نشانه مهندسی اجتماعی در پیامک.", weight: item.weight))
                riskScore += item.weight
            }
        }

        let urls = extractUrls(from: text)
        for url in urls {
            let urlRes = analyzeUrl(url)
            if impersonated == nil { impersonated = urlRes.impersonatedEntity }
            if urlRes.verdict == .dangerous {
                signals.append(ThreatSignal(id: "URL_\(url)", label: "لینک فیشینگ داخل پیام", detail: urlRes.summary, weight: 42))
                riskScore += 42
            } else if urlRes.verdict == .suspicious {
                signals.append(ThreatSignal(id: "URL_\(url)", label: "لینک مشکوک داخل پیام", detail: urlRes.summary, weight: 22))
                riskScore += 22
            }
        }

        let normalizedText = PiiRedactor.toLatinDigits(text)
        let genuineBankAlert = normalizedText.range(of: #"(برداشت|واریز|مانده|رمز\s*پویا\s*[:：]?\s*\d{5,8})"#, options: .regularExpression) != nil
            && urls.isEmpty
            && !isPersonalMobile
            && text.range(of: #"(مسدود|کلیک|لینک|نصب)"#, options: .regularExpression) == nil

        if genuineBankAlert {
            riskScore = min(riskScore, 8)
            signals = [ThreatSignal(id: "GENUINE", label: "پیامک رسمی بانکی بدون لینک", detail: "نشانه فیشینگ یافت نشد.", weight: 0)]
            impersonated = nil
        }

        if signals.isEmpty {
            signals.append(ThreatSignal(id: "CLEAN", label: "نشانه کلاهبرداری یافت نشد", detail: "بررسی آفلاین روی آیفون تهدیدی تشخیص نداد.", weight: 0))
        }

        let finalScore = min(100, riskScore)
        let verdict = scoreToVerdict(finalScore)
        return AnalysisResult(
            mode: "sms",
            verdict: verdict,
            riskScore: finalScore,
            headline: verdict == .dangerous ? "هشدار کلاهبرداری و فیشینگ بانکی!" : (verdict == .suspicious ? "پیام مشکوک" : "پیام امن تشخیص داده شد"),
            summary: verdict == .dangerous ? "این پیامک الگوی کلاهبرداری بانکی دارد." : "در صورت تردید از طریق سامانه رسمی استعلام بگیرید.",
            impersonatedEntity: verdict == .safe ? nil : impersonated,
            signals: signals,
            recommendedAction: verdict == .dangerous ? "پیام را حذف کنید و روی لینک آن نزنید." : "هرگز رمز پویا را در اختیار دیگران قرار ندهید.",
            extractedUrls: urls
        )
    }
}
