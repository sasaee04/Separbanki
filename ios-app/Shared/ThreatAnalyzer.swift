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
/// Consumes the shared rule bundle (shared/rules/rules.v1.json) via RulesRepository.
public enum ThreatAnalyzer {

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
        let rules = RulesRepository.activeRules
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

        if let official = rules.trustedDomains.first(where: { hostname == $0.domain || hostname.hasSuffix(".\($0.domain)") }) {
            let isHttp = trimmed.lowercased().hasPrefix("http://")
            let score = isHttp ? 28 : 4
            return AnalysisResult(
                mode: "url",
                verdict: scoreToVerdict(score),
                riskScore: score,
                headline: isHttp ? "دامنه رسمی با اتصال ناامن" : "لینک امن و رسمی تأیید شد",
                summary: "دامنه \(hostname) متعلق به \(official.entity) است.",
                impersonatedEntity: nil,
                signals: [ThreatSignal(id: isHttp ? "INSECURE_HTTP" : "OFFICIAL", label: isHttp ? "پروتکل ناامن HTTP" : "دامنه رسمی (\(official.entity))", detail: "تأییدشده در فهرست رسمی سپر بانکی.", weight: isHttp ? 28 : 0)],
                recommendedAction: "همچنان هنگام پرداخت قفل HTTPS و پسوند shaparak.ir را بررسی کنید.",
                extractedUrls: [trimmed]
            )
        }

        var signals: [ThreatSignal] = []
        var riskScore = 0
        var impersonated: String?

        for brand in rules.brandKeywords where hostname.contains(brand.keyword) {
            impersonated = brand.entity
            signals.append(ThreatSignal(id: "BRAND", label: "جعل نام \(brand.entity)", detail: "دامنه رسمی \(brand.official) نیست.", weight: 55))
            riskScore += 55
            break
        }

        if impersonated == nil {
            let mainLabel = hostname.components(separatedBy: ".").first ?? ""
            for target in rules.coreTypoTargets {
                let dist = levenshteinDistance(mainLabel, target.label)
                if dist > 0 && dist <= 2 {
                    impersonated = target.entity
                    signals.append(ThreatSignal(id: "TYPO", label: "تشابه نوشتاری با \(target.official)", detail: "تغییر \(dist) حرف برای فریب چشم.", weight: 52))
                    riskScore += 52
                    break
                }
            }
        }

        if let tld = rules.suspiciousTlds.first(where: { hostname.hasSuffix($0) }) {
            signals.append(ThreatSignal(id: "TLD", label: "پسوند دامنه پرخطر (\(tld))", detail: "نهادهای بانکی ایران از این پسوند استفاده نمی‌کنند.", weight: 30))
            riskScore += 30
        }

        if rules.shorteners.contains(where: { hostname == $0 || hostname.hasSuffix(".\($0)") }) {
            signals.append(ThreatSignal(id: "SHORT", label: "لینک کوتاه‌شده", detail: "مقصد واقعی لینک پنهان شده است.", weight: 32))
            riskScore += 32
        }

        if hostname.range(of: #"^\d{1,3}(?:\.\d{1,3}){3}$"#, options: .regularExpression) != nil {
            signals.append(ThreatSignal(id: "RAW_IP", label: "استفاده از آدرس IP به جای دامنه رسمی", detail: "درگاه‌های پرداخت معتبر هرگز روی IP عددی نیستند.", weight: 48))
            riskScore += 48
        }

        if trimmed.range(of: #"\.apk(\?|$)"#, options: [.regularExpression, .caseInsensitive]) != nil {
            signals.append(ThreatSignal(id: "DIRECT_APK", label: "لینک دانلود مستقیم فایل APK", detail: "دانلود مستقیم فایل نصبی اندروید از لینک ناشناس پرخطر است.", weight: 45))
            riskScore += 45
        }

        if hostname.range(of: #"(pay|bank|card|ir-|gov-|portal|login|verify)"#, options: [.regularExpression, .caseInsensitive]) != nil && !hostname.hasSuffix(".ir") {
            signals.append(ThreatSignal(id: "BANK_SLUG", label: "واژگان بانکی در دامنه غیرایرانی", detail: "ترکیب واژه‌های پرداخت خارج از بستر رسمی کشور.", weight: 24))
            riskScore += 24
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
        let rules = RulesRepository.activeRules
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

        for item in rules.urgencyPatterns {
            var opts: String.CompareOptions = [.regularExpression]
            if item.caseInsensitive {
                opts.insert(.caseInsensitive)
            }
            if text.range(of: item.pattern, options: opts) != nil {
                signals.append(ThreatSignal(id: item.id, label: item.label, detail: item.detail, weight: item.weight))
                riskScore += item.weight
            }
        }

        let urls = extractUrls(from: text)
        var maxUrlScore = 0
        for url in urls {
            let urlRes = analyzeUrl(url)
            if urlRes.riskScore > maxUrlScore { maxUrlScore = urlRes.riskScore }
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
            && !text.lowercased().contains(".apk")
            && !isPersonalMobile
            && text.range(of: #"(مسدود|کلیک|لینک|نصب)"#, options: .regularExpression) == nil

        if genuineBankAlert {
            riskScore = min(riskScore, 8)
            signals = [ThreatSignal(id: "GENUINE", label: "پیامک رسمی بانکی بدون لینک", detail: "نشانه فیشینگ یافت نشد.", weight: 0)]
            impersonated = nil
        } else if !urls.isEmpty && maxUrlScore <= 10 && riskScore < 30 && !isPersonalMobile {
            riskScore = min(riskScore, 12)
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

    public static func analyzeApk(appName: String, packageName: String, permissions: [String]) -> AnalysisResult {
        let rules = RulesRepository.activeRules
        let unique = Array(Set(permissions))
        var signals: [ThreatSignal] = []
        var riskScore = 0
        var criticalCount = 0

        for perm in unique {
            let shortName = perm.replacingOccurrences(of: "android.permission.", with: "")
            guard let info = rules.apkPermissionWeights[shortName] else { continue }
            if info.critical { criticalCount += 1 }
            if info.riskWeight >= 10 {
                signals.append(ThreatSignal(id: "PERM_\(shortName)", label: info.titleFa, detail: info.reason, weight: info.riskWeight))
            }
            riskScore += info.riskWeight
        }

        let hasReadSms = unique.contains { $0.hasSuffix("READ_SMS") || $0.hasSuffix("RECEIVE_SMS") }
        let hasInternet = unique.contains { $0.hasSuffix("INTERNET") }
        if hasReadSms && hasInternet {
            signals.append(ThreatSignal(id: "OTP_STEALER", label: "الگوی سرقت رمز پویا", detail: "ترکیب خواندن پیامک + اینترنت.", weight: 30))
            riskScore += 30
        }

        let hasA11y = unique.contains { $0.hasSuffix("BIND_ACCESSIBILITY_SERVICE") }
        let hasOverlay = unique.contains { $0.hasSuffix("SYSTEM_ALERT_WINDOW") }
        if hasA11y && hasOverlay {
            signals.append(ThreatSignal(id: "REMOTE_TAKEOVER", label: "کنترل کامل صفحه", detail: "ترکیب Accessibility + Overlay.", weight: 28))
            riskScore += 28
        }

        let isBaitName = appName.range(of: rules.apkBaitRegex, options: .regularExpression) != nil
        if isBaitName && criticalCount > 0 {
            signals.append(ThreatSignal(id: "BAIT_APK", label: "تضاد نام برنامه با مجوزهای حساس", detail: "نام فریبنده همراه مجوز حساس.", weight: 25))
            riskScore += 25
        }

        if signals.isEmpty {
            signals.append(ThreatSignal(id: "SAFE_PERMS", label: "مجوزها در محدوده عادی است", detail: "مجوز خطرناک بانکی یافت نشد.", weight: 0))
        }

        let finalScore = min(100, riskScore)
        let verdict = scoreToVerdict(finalScore)
        return AnalysisResult(
            mode: "apk",
            verdict: verdict,
            riskScore: finalScore,
            headline: verdict == .dangerous ? "هشدار! اپلیکیشن مخرب شناسایی شد" : (verdict == .suspicious ? "نیاز به بررسی" : "مجوزهای عادی"),
            summary: "تحلیل \(packageName) با \(unique.count) مجوز انجام شد.",
            impersonatedEntity: isBaitName && criticalCount > 0 ? "اپلیکیشن جعلی خدمات دولتی" : nil,
            signals: signals,
            recommendedAction: verdict == .dangerous ? "این فایل APK را نصب نکنید." : "اپلیکیشن‌ها را فقط از فروشگاه معتبر دریافت کنید.",
            extractedUrls: []
        )
    }
}
