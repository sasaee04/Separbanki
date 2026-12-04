import Foundation

public struct RedactionResult: Equatable {
    public let redactedText: String
    public let redactedSender: String
    public let totalRedactions: Int
}

/// On-device client-side PII redactor used prior to optional, user-consented cloud analysis.
/// Preserves URLs/domains intact while stripping Iranian bank cards, IBAN/Sheba, phones,
/// national codes, OTPs, monetary amounts, and detectable personal names.
public enum PiiRedactor {
    private static let digitMap: [Character: Character] = [
        "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4",
        "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9",
        "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
        "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9"
    ]

    public static func toLatinDigits(_ input: String) -> String {
        String(input.map { digitMap[$0] ?? $0 })
    }

    public static func isValidIranianNationalCode(_ raw: String) -> Bool {
        let digits = toLatinDigits(raw).filter(\.isNumber)
        guard digits.count == 10 else { return false }
        let chars = Array(digits)
        if chars.allSatisfy({ $0 == chars[0] }) { return false }
        var sum = 0
        for i in 0..<9 {
            sum += (Int(String(chars[i])) ?? 0) * (10 - i)
        }
        let rem = sum % 11
        let check = Int(String(chars[9])) ?? -1
        return rem < 2 ? check == rem : check == 11 - rem
    }

    public static func redact(text: String, sender: String = "") -> RedactionResult {
        var count = 0
        var preservedUrls: [String] = []

        // 1. Protect URLs / domains so numbers in links stay intact
        let urlPattern = #"(?:https?://[^\s،؛<>()]+|(?:www\.)?[a-zA-Z0-9-]+\.(?:ir|com|net|org|xyz|top|online|site|click|club|shop|buzz|tk|ml|ga|cf|gq|icu|vip|work|io|co|ly|ink)(?:/[^\s،؛<>()]*)?)"#
        var working = replaceMatches(in: text, pattern: urlPattern, options: [.caseInsensitive]) { match in
            let idx = preservedUrls.count
            preservedUrls.append(match)
            return "__URL_KEEP_\(idx)__"
        }

        working = toLatinDigits(working)

        // 2. IBAN / Sheba
        working = replaceMatches(in: working, pattern: #"\bIR(?:[\s-]?\d){24}\b"#, options: [.caseInsensitive]) { _ in
            count += 1
            return "[شبا-حذف-شد]"
        }

        // 3. 16-digit card numbers
        working = replaceMatches(in: working, pattern: #"(?<!\d)(?:\d{4}[\s-]?){3}\d{4}(?!\d)"#) { _ in
            count += 1
            return "[شماره-کارت-حذف-شد]"
        }

        // 4. Iranian mobile & landline numbers
        working = replaceMatches(in: working, pattern: #"(?<!\d)(?:\+98|0098|0)[\s-]?9\d{2}[\s-]?\d{3}[\s-]?\d{4}(?!\d)"#) { _ in
            count += 1
            return "[شماره-تلفن-حذف-شد]"
        }
        working = replaceMatches(in: working, pattern: #"(?<!\d)0(?:[1-8]\d)[\s-]?\d{4}[\s-]?\d{4}(?!\d)"#) { _ in
            count += 1
            return "[شماره-تلفن-حذف-شد]"
        }

        // 5. OTP / verification codes
        working = replaceGroupMatches(
            in: working,
            pattern: #"((?:رمز\s*(?:پویا|دوم|یکبار\s*مصرف|یک‌بارمصرف|تأیید|تایید|عبور)?|کد\s*(?:تأیید|تایید|امنیتی|ورود|پیگیری)?|otp|code|pin)\s*[:：\-]?\s*)(\d{4,8})\b"#,
            options: [.caseInsensitive]
        ) { groups in
            count += 1
            return "\(groups[1])[کد-تأیید-حذف-شد]"
        }

        // 6. National codes (10 digits with valid checksum)
        working = replaceMatches(in: working, pattern: #"(?<!\d)\d{10}(?!\d)"#) { match in
            if isValidIranianNationalCode(match) {
                count += 1
                return "[کد-ملی-حذف-شد]"
            }
            return match
        }

        // 7. Monetary amounts
        working = replaceMatches(in: working, pattern: #"(?<!\d)\d[\d,،.]*\s*(?:میلیارد|میلیون|هزار)?\s*(?:ریال|تومان|تومن)"#) { _ in
            count += 1
            return "[مبلغ-حذف-شد]"
        }

        // 8. Detectable personal names after honorifics
        working = replaceGroupMatches(
            in: working,
            pattern: #"((?:جناب\s*آقای|سرکار\s*خانم|آقای|خانم|به‌نام|به\s*نام|صاحب\s*حساب)\s+)([\u0600-\u06FF]{2,18}(?:\s+[\u0600-\u06FF]{2,20})?)"#
        ) { groups in
            let candidate = groups[2].trimmingCharacters(in: .whitespaces)
            if ["گرامی", "محترم", "عزیز", "مشترک"].contains(candidate) {
                return groups[0]
            }
            count += 1
            return "\(groups[1])[نام-حذف-شد]"
        }

        // Restore URLs intact
        for (idx, url) in preservedUrls.enumerated() {
            working = working.replacingOccurrences(of: "__URL_KEEP_\(idx)__", with: url)
        }

        var redactedSender = sender.trimmingCharacters(in: .whitespacesAndNewlines)
        if !redactedSender.isEmpty {
            let cleaned = toLatinDigits(redactedSender)
                .replacingOccurrences(of: " ", with: "")
                .replacingOccurrences(of: "-", with: "")
            if cleaned.range(of: #"^(?:\+98|0098|0)?9\d{9}$"#, options: .regularExpression) != nil {
                count += 1
                redactedSender = "[شماره-موبایل-شخصی]"
            }
        }

        return RedactionResult(
            redactedText: working,
            redactedSender: redactedSender,
            totalRedactions: count
        )
    }

    private static func replaceMatches(
        in input: String,
        pattern: String,
        options: NSRegularExpression.Options = [],
        transform: (String) -> String
    ) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: options) else { return input }
        let ns = input as NSString
        let matches = regex.matches(in: input, range: NSRange(location: 0, length: ns.length))
        var result = input
        for m in matches.reversed() {
            guard let range = Range(m.range, in: result) else { continue }
            let matched = String(result[range])
            result.replaceSubrange(range, with: transform(matched))
        }
        return result
    }

    private static func replaceGroupMatches(
        in input: String,
        pattern: String,
        options: NSRegularExpression.Options = [],
        transform: ([String]) -> String
    ) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: options) else { return input }
        let ns = input as NSString
        let matches = regex.matches(in: input, range: NSRange(location: 0, length: ns.length))
        var result = input
        for m in matches.reversed() {
            guard let fullRange = Range(m.range, in: result) else { continue }
            var groups: [String] = []
            for idx in 0..<m.numberOfRanges {
                let r = m.range(at: idx)
                if r.location != NSNotFound, let swiftRange = Range(r, in: result) {
                    groups.append(String(result[swiftRange]))
                } else {
                    groups.append("")
                }
            }
            result.replaceSubrange(fullRange, with: transform(groups))
        }
        return result
    }
}
