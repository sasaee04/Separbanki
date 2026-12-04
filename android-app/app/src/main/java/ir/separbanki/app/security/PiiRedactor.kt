package ir.separbanki.app.security

data class RedactionResult(
    val redactedText: String,
    val redactedSender: String,
    val totalRedactions: Int
)

/**
 * On-device PII redactor before any optional, user-consented cloud analysis.
 * Redacts Iranian bank cards, IBAN/Sheba, phone numbers, national codes, OTPs, amounts, and names
 * while keeping URLs and domains intact for phishing inspection.
 */
object PiiRedactor {
    private val digitMap = mapOf(
        '۰' to '0', '۱' to '1', '۲' to '2', '۳' to '3', '۴' to '4',
        '۵' to '5', '۶' to '6', '۷' to '7', '۸' to '8', '۹' to '9',
        '٠' to '0', '١' to '1', '٢' to '2', '٣' to '3', '٤' to '4',
        '٥' to '5', '٦' to '6', '٧' to '7', '٨' to '8', '٩' to '9'
    )

    private val urlProtectRegex = Regex(
        """(?:https?://[^\s،؛<>()]+|(?:www\.)?[a-zA-Z0-9-]+\.(?:ir|com|net|org|xyz|top|online|site|click|club|shop|buzz|tk|ml|ga|cf|gq|icu|vip|work|io|co|ly|ink)(?:/[^\s،؛<>()]*)?)""",
        RegexOption.IGNORE_CASE
    )
    private val ibanRegex = Regex("""\bIR(?:[\s-]?\d){24}\b""", RegexOption.IGNORE_CASE)
    private val cardRegex = Regex("""(?<!\d)(?:\d{4}[\s-]?){3}\d{4}(?!\d)""")
    private val mobileRegex = Regex("""(?<!\d)(?:\+98|0098|0)[\s-]?9\d{2}[\s-]?\d{3}[\s-]?\d{4}(?!\d)""")
    private val landlineRegex = Regex("""(?<!\d)0(?:[1-8]\d)[\s-]?\d{4}[\s-]?\d{4}(?!\d)""")
    private val otpRegex = Regex(
        """((?:رمز\s*(?:پویا|دوم|یکبار\s*مصرف|یک‌بارمصرف|تأیید|تایید|عبور)?|کد\s*(?:تأیید|تایید|امنیتی|ورود|پیگیری)?|otp|code|pin)\s*[:：\-]?\s*)(\d{4,8})\b""",
        RegexOption.IGNORE_CASE
    )
    private val labeledNationalCodeRegex = Regex("""((?:کد\s*ملی|شماره\s*ملی)\s*[:：\-]?\s*)(\d{3}[\s-]?\d{6}[\s-]?\d|\d{10})(?!\d)""")
    private val raw10DigitRegex = Regex("""(?<!\d)(\d{10})(?!\d)""")
    private val amountRegex = Regex("""(?<!\d)\d[\d,،.]*\s*(?:میلیارد|میلیون|هزار)?\s*(?:ریال|تومان|تومن)""")
    private val nameRegex = Regex(
        """((?:جناب\s*آقای|سرکار\s*خانم|آقای|خانم|به‌نام|به\s*نام|صاحب\s*حساب|مشتری\s*گرامی)\s+)([\u0600-\u06FF]{2,18}(?:\s+[\u0600-\u06FF]{2,20})?)"""
    )

    fun toLatinDigits(input: String): String {
        val sb = StringBuilder(input.length)
        for (ch in input) {
            sb.append(digitMap[ch] ?: ch)
        }
        return sb.toString()
    }

    fun isValidIranianNationalCode(raw: String): Boolean {
        val digits = toLatinDigits(raw).filter { it.isDigit() }
        if (digits.length != 10) return false
        if (digits.all { it == digits[0] }) return false
        var sum = 0
        for (i in 0 until 9) {
            sum += (digits[i] - '0') * (10 - i)
        }
        val rem = sum % 11
        val check = digits[9] - '0'
        return if (rem < 2) check == rem else check == 11 - rem
    }

    fun redact(text: String, sender: String = ""): RedactionResult {
        var count = 0
        val preservedUrls = mutableListOf<String>()

        var working = urlProtectRegex.replace(text) { m ->
            val idx = preservedUrls.size
            preservedUrls.add(m.value)
            "__URL_KEEP_${idx}__"
        }

        working = toLatinDigits(working)

        working = ibanRegex.replace(working) {
            count++
            "[شبا-حذف-شد]"
        }
        working = cardRegex.replace(working) {
            count++
            "[شماره-کارت-حذف-شد]"
        }
        working = mobileRegex.replace(working) {
            count++
            "[شماره-تلفن-حذف-شد]"
        }
        working = landlineRegex.replace(working) {
            count++
            "[شماره-تلفن-حذف-شد]"
        }
        working = otpRegex.replace(working) { m ->
            count++
            "${m.groupValues[1]}[کد-تأیید-حذف-شد]"
        }
        working = labeledNationalCodeRegex.replace(working) { m ->
            count++
            "${m.groupValues[1]}[کد-ملی-حذف-شد]"
        }
        working = raw10DigitRegex.replace(working) { m ->
            if (isValidIranianNationalCode(m.value)) {
                count++
                "[کد-ملی-حذف-شد]"
            } else {
                m.value
            }
        }
        working = amountRegex.replace(working) {
            count++
            "[مبلغ-حذف-شد]"
        }
        working = nameRegex.replace(working) { m ->
            val candidate = m.groupValues[2].trim()
            if (candidate in setOf("گرامی", "محترم", "عزیز", "مشترک")) {
                m.value
            } else {
                count++
                "${m.groupValues[1]}[نام-حذف-شد]"
            }
        }

        working = Regex("""__URL_KEEP_(\d+)__""").replace(working) { m ->
            val idx = m.groupValues[1].toIntOrNull()
            if (idx != null && idx in preservedUrls.indices) preservedUrls[idx] else ""
        }

        var redactedSender = sender.trim()
        if (redactedSender.isNotEmpty()) {
            val normalizedSender = toLatinDigits(redactedSender).replace(Regex("""[\s-]"""), "")
            if (Regex("""^(?:\+98|0098|0)?9\d{9}$""").matches(normalizedSender)) {
                count++
                redactedSender = "[شماره-موبایل-شخصی]"
            }
        }

        return RedactionResult(
            redactedText = working,
            redactedSender = redactedSender,
            totalRedactions = count
        )
    }
}
