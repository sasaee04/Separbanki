package ir.separbanki.app.security

import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import kotlin.math.min

enum class ThreatVerdict(val labelFa: String) {
    SAFE("امن"),
    SUSPICIOUS("مشکوک"),
    DANGEROUS("خطرناک")
}

data class ThreatSignal(
    val code: String,
    val label: String,
    val detail: String,
    val weight: Int
)

data class AnalysisResult(
    val mode: String,
    val verdict: ThreatVerdict,
    val riskScore: Int,
    val headline: String,
    val summary: String,
    val impersonatedEntity: String?,
    val signals: List<ThreatSignal>,
    val recommendedAction: String,
    val extractedUrls: List<String> = emptyList(),
    val sha256Hex: String? = null
)

/**
 * 100% on-device Iranian anti-phishing rules engine + real SHA-256 file hashing.
 */
object ThreatAnalyzer {
    private val suspiciousTlds = listOf(
        ".xyz", ".top", ".online", ".site", ".click", ".club", ".shop",
        ".buzz", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".vip", ".work"
    )

    private val shortenerDomains = listOf(
        "bit.ly", "tinyurl.com", "yun.ir", "b2n.ir", "cutt.ly", "t.ly", "is.gd", "zil.ink"
    )

    private val urlExtractRegex = Regex(
        """(?:https?://)?(?:www\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:/[^\s،؛]*)?""",
        RegexOption.IGNORE_CASE
    )

    private data class UrgencyRule(
        val regex: Regex,
        val label: String,
        val detail: String,
        val weight: Int
    )

    private val urgencyRules = listOf(
        UrgencyRule(
            Regex("""(مسدود|تعلیق|بسته\s*خواهد\s*شد|قطع\s*می[\u200c\s]?شود|ابطال\s*کارت|بلوکه)"""),
            "ایجاد ترس و تهدید به مسدودی حساب",
            "کلاهبرداران با تهدید به مسدودی فوری فرصت بررسی را از کاربر می‌گیرند.",
            32
        ),
        UrgencyRule(
            Regex("""(فوری|ظرف\s*\d+\s*ساعت|تا\s*امشب|آخرین\s*مهلت|اخطار\s*نهایی|همین\s*الان)"""),
            "فشار زمانی و فوریت مصنوعی",
            "عبارت‌های عجولانه نشانه کلاسیک مهندسی اجتماعی در پیامک‌های جعلی است.",
            22
        ),
        UrgencyRule(
            Regex("""(ابلاغیه|ثنا|شکواییه|احضاریه|قوه\s*قضاییه|دادگاه|پرونده\s*قضایی)"""),
            "جعل ابلاغیه قضایی (ثنا)",
            "ابلاغیه‌های رسمی ثنا هرگز همراه لینک مستقیم پرداخت یا فایل APK از خط شخصی ارسال نمی‌شوند.",
            30
        ),
        UrgencyRule(
            Regex("""(سهام\s*عدالت|یارانه|کالابرگ|واریز\s*سود|حمایت\s*معیشتی|بسته\s*پستی|مرسوله\s*پستی)"""),
            "طعمه مالی یا بسته پستی",
            "وعده سود سهام عدالت، یارانه یا پیگیری مرسوله پستی رایج‌ترین طعمه سرقت بانکی است.",
            26
        ),
        UrgencyRule(
            Regex("""(رمز\s*پویا|رمز\s*دوم|cvv2|شماره\s*کارت|اطلاعات\s*کارت|۲۰۰۰\s*تومان|۵۰۰۰\s*تومان|هزینه\s*ثبت)""", RegexOption.IGNORE_CASE),
            "درخواست اطلاعات بانکی یا پرداخت خرد جعلی",
            "درخواست پرداخت مبلغ اندک برای کشاندن کاربر به درگاه جعلی شاپرک طراحی می‌شود.",
            28
        ),
        UrgencyRule(
            Regex("""(\.apk|نصب\s*برنامه|فایل\s*نصب|اپلیکیشن\s*را\s*نصب)""", RegexOption.IGNORE_CASE),
            "دعوت به نصب فایل APK خارج از فروشگاه رسمی",
            "فایل‌های APK ارسالی در پیام‌رسان‌ها یکی از عوامل اصلی سرقت پیامک رمز پویا هستند.",
            35
        )
    )

    private val dangerousPermissions = mapOf(
        "android.permission.READ_SMS" to Triple("خواندن پیامک‌ها (READ_SMS)", 42, true),
        "READ_SMS" to Triple("خواندن پیامک‌ها (READ_SMS)", 42, true),
        "android.permission.RECEIVE_SMS" to Triple("شنود پیامک ورودی (RECEIVE_SMS)", 35, true),
        "RECEIVE_SMS" to Triple("شنود پیامک ورودی (RECEIVE_SMS)", 35, true),
        "android.permission.SEND_SMS" to Triple("ارسال خودکار پیامک (SEND_SMS)", 30, true),
        "SEND_SMS" to Triple("ارسال خودکار پیامک (SEND_SMS)", 30, true),
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to Triple("سرویس دسترسی‌پذیری (Accessibility)", 45, true),
        "BIND_ACCESSIBILITY_SERVICE" to Triple("سرویس دسترسی‌پذیری (Accessibility)", 45, true),
        "android.permission.SYSTEM_ALERT_WINDOW" to Triple("نمایش روی برنامه‌ها (Overlay)", 28, true),
        "SYSTEM_ALERT_WINDOW" to Triple("نمایش روی برنامه‌ها (Overlay)", 28, true),
        "android.permission.REQUEST_INSTALL_PACKAGES" to Triple("نصب برنامه‌های دیگر", 24, false),
        "REQUEST_INSTALL_PACKAGES" to Triple("نصب برنامه‌های دیگر", 24, false),
        "android.permission.READ_CONTACTS" to Triple("دسترسی به مخاطبین", 12, false),
        "READ_CONTACTS" to Triple("دسترسی به مخاطبین", 12, false),
        "android.permission.INTERNET" to Triple("اینترنت", 4, false),
        "INTERNET" to Triple("اینترنت", 4, false)
    )

    fun sha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun sha256(stream: InputStream): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val read = stream.read(buffer)
            if (read <= 0) break
            md.update(buffer, 0, read)
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun extractUrls(text: String): List<String> {
        return urlExtractRegex.findAll(text)
            .map { it.value.trimEnd('.', ')', '،', '؛') }
            .filter {
                it.contains('.') &&
                    !Regex("""^\d+\.\d+$""").matches(it) &&
                    !it.lowercase().endsWith(".apk")
            }
            .distinct()
            .toList()
    }

    fun levenshteinDistance(a: String, b: String): Int {
        val m = a.length
        val n = b.length
        val dp = Array(m + 1) { IntArray(n + 1) }
        for (i in 0..m) dp[i][0] = i
        for (j in 0..n) dp[0][j] = j
        for (i in 1..m) {
            for (j in 1..n) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                dp[i][j] = min(
                    min(dp[i - 1][j] + 1, dp[i][j - 1] + 1),
                    dp[i - 1][j - 1] + cost
                )
            }
        }
        return dp[m][n]
    }

    private fun normalizeHostname(rawUrl: String): String? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return null
        val withProto = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            trimmed
        } else {
            "https://$trimmed"
        }
        return try {
            val host = URI(withProto).host?.lowercase()?.removePrefix("www.")
            if (host != null && host.contains('.')) host else null
        } catch (_: Exception) {
            null
        }
    }

    private fun scoreToVerdict(score: Int): ThreatVerdict = when {
        score >= 60 -> ThreatVerdict.DANGEROUS
        score >= 28 -> ThreatVerdict.SUSPICIOUS
        else -> ThreatVerdict.SAFE
    }

    fun analyzeUrl(rawUrl: String): AnalysisResult {
        val hostname = normalizeHostname(rawUrl)
            ?: return AnalysisResult(
                mode = "url",
                verdict = ThreatVerdict.SUSPICIOUS,
                riskScore = 45,
                headline = "فرمت آدرس وب معتبر نیست",
                summary = "آدرس واردشده ساختار استاندارد دامنه اینترنتی ندارد.",
                impersonatedEntity = null,
                signals = listOf(ThreatSignal("INVALID_URL", "ساختار آدرس نامعتبر", "آدرس ناقص یا نامعتبر است.", 45)),
                recommendedAction = "از باز کردن آدرس‌های نامشخص خودداری کنید."
            )

        val officialEntity = TrustedDomains.findOfficialEntity(hostname)
        if (officialEntity != null) {
            val isHttp = rawUrl.trim().startsWith("http://", ignoreCase = true)
            val score = if (isHttp) 28 else 4
            return AnalysisResult(
                mode = "url",
                verdict = scoreToVerdict(score),
                riskScore = score,
                headline = if (isHttp) "دامنه رسمی با اتصال ناامن HTTP" else "لینک امن و رسمی تأیید شد",
                summary = "دامنه $hostname متعلق به $officialEntity است.",
                impersonatedEntity = null,
                signals = listOf(
                    ThreatSignal(
                        code = if (isHttp) "INSECURE_HTTP" else "TRUSTED_OFFICIAL",
                        label = if (isHttp) "پروتکل ناامن HTTP" else "دامنه رسمی تأییدشده ($officialEntity)",
                        detail = "دامنه در فهرست رسمی سپر بانکی ثبت شده است.",
                        weight = if (isHttp) 28 else 0
                    )
                ),
                recommendedAction = "هنگام پرداخت همواره پسوند دقیق shaparak.ir و قفل HTTPS را بررسی کنید.",
                extractedUrls = listOf(rawUrl.trim())
            )
        }

        val signals = mutableListOf<ThreatSignal>()
        var riskScore = 0
        var impersonated: String? = null

        for (brand in TrustedDomains.brandKeywords) {
            if (hostname.contains(brand.keyword)) {
                impersonated = brand.entity
                signals.add(
                    ThreatSignal(
                        "TYPOSQUATTING_BRAND",
                        "جعل نام و تشابه اسمی با ${brand.entity}",
                        "این آدرس از نام «${brand.keyword}» استفاده کرده اما دامنه رسمی ${brand.official} نیست.",
                        55
                    )
                )
                riskScore += 55
                break
            }
        }

        if (impersonated == null) {
            val mainLabel = hostname.substringBefore('.')
            val coreTargets = listOf(
                Triple("shaparak", "شبکه شاپرک", "shaparak.ir"),
                Triple("adliran", "سامانه ثنا", "adliran.ir"),
                Triple("sahamedalat", "سهام عدالت", "sahamedalat.ir"),
                Triple("digikala", "دیجی‌کالا", "digikala.com")
            )
            for ((label, entity, official) in coreTargets) {
                val dist = levenshteinDistance(mainLabel, label)
                if (dist in 1..2) {
                    impersonated = entity
                    signals.add(
                        ThreatSignal(
                            "LEVENSHTEIN_SPOOF",
                            "تشابه نوشتاری خطرناک با $official",
                            "تغییر $dist حرف در نام دامنه برای فریب چشم شناسایی شد.",
                            52
                        )
                    )
                    riskScore += 52
                    break
                }
            }
        }

        val matchedTld = suspiciousTlds.firstOrNull { hostname.endsWith(it) }
        if (matchedTld != null) {
            signals.add(
                ThreatSignal(
                    "HIGH_RISK_TLD",
                    "پسوند دامنه پرخطر ($matchedTld)",
                    "بانک‌ها و سامانه‌های دولتی ایران از پسوندهایی مانند .xyz یا .top استفاده نمی‌کنند.",
                    30
                )
            )
            riskScore += 30
        }

        if (shortenerDomains.any { hostname == it || hostname.endsWith(".$it") }) {
            signals.add(
                ThreatSignal(
                    "URL_SHORTENER",
                    "لینک کوتاه‌شده برای مخفی کردن مقصد",
                    "کوتاه‌کننده‌های لینک اغلب برای پنهان کردن درگاه جعلی به کار می‌روند.",
                    32
                )
            )
            riskScore += 32
        }

        if (Regex("""^\d{1,3}(?:\.\d{1,3}){3}$""").matches(hostname)) {
            signals.add(
                ThreatSignal(
                    "RAW_IP_URL",
                    "استفاده از آدرس IP به جای دامنه رسمی",
                    "صفحات پرداخت معتبر هرگز روی IP عددی میزبانی نمی‌شوند.",
                    48
                )
            )
            riskScore += 48
        }

        if (Regex("""\.apk(\?|$)""", RegexOption.IGNORE_CASE).containsMatchIn(rawUrl)) {
            signals.add(
                ThreatSignal(
                    "DIRECT_APK_LINK",
                    "لینک دانلود مستقیم فایل APK",
                    "دانلود مستقیم فایل نصبی اندروید از لینک ناشناس بسیار پرخطر است.",
                    45
                )
            )
            riskScore += 45
        }

        if (Regex("""(pay|bank|card|ir-|gov-|portal|login|verify)""", RegexOption.IGNORE_CASE).containsMatchIn(hostname) && !hostname.endsWith(".ir")) {
            signals.add(
                ThreatSignal(
                    "SUSPICIOUS_BANK_SLUG",
                    "واژگان بانکی در دامنه غیرایرانی",
                    "ترکیب واژه‌های پرداخت یا دولتی خارج از بستر رسمی کشور.",
                    24
                )
            )
            riskScore += 24
        }

        if (signals.isEmpty()) {
            signals.add(
                ThreatSignal(
                    "UNKNOWN_DOMAIN",
                    "دامنه ناشناس در فهرست محلی",
                    "نشانه قطعی فیشینگ بانکی یافت نشد، اما دامنه در فهرست رسمی ثبت نیست.",
                    16
                )
            )
            riskScore = 16
        }

        val finalScore = min(100, riskScore)
        val verdict = scoreToVerdict(finalScore)

        return AnalysisResult(
            mode = "url",
            verdict = verdict,
            riskScore = finalScore,
            headline = when (verdict) {
                ThreatVerdict.DANGEROUS -> "خطر فیشینگ! لینک جعلی شناسایی شد"
                ThreatVerdict.SUSPICIOUS -> "لینک مشکوک — پیش از باز کردن بررسی کنید"
                ThreatVerdict.SAFE -> "تهدید بانکی آشکاری شناسایی نشد"
            },
            summary = when (verdict) {
                ThreatVerdict.DANGEROUS -> "دامنه $hostname ارتباطی با ${impersonated ?: "نهاد رسمی"} ندارد و برای سرقت بانکی طراحی شده است."
                ThreatVerdict.SUSPICIOUS -> "این لینک نشانه‌های احتیاط دارد؛ اطلاعات کارت بانکی وارد نکنید."
                ThreatVerdict.SAFE -> "الگوی جعل بانکی دیده نشد، اما همچنان احتیاط کنید."
            },
            impersonatedEntity = impersonated,
            signals = signals,
            recommendedAction = if (verdict == ThreatVerdict.DANGEROUS) {
                "به‌هیچ‌وجه روی لینک کلیک نکنید و در صورت ورود اطلاعات، فوراً رمز دوم را غیرفعال نمایید."
            } else {
                "پیش از پرداخت همیشه آدرس نهایی درگاه را با پسوند shaparak.ir تطبیق دهید."
            },
            extractedUrls = listOf(rawUrl.trim())
        )
    }

    fun analyzeSms(message: String, sender: String = ""): AnalysisResult {
        val text = message.trim()
        val cleanSender = PiiRedactor.toLatinDigits(sender.trim())
        val signals = mutableListOf<ThreatSignal>()
        var riskScore = 0
        var impersonated: String? = null

        val isPersonalMobile = Regex("""^(?:\+98|0098|0)?9\d{9}$""")
            .matches(cleanSender.replace(Regex("""[\s-]"""), ""))
        val hasOfficialClaim = Regex("""(ثنا|قوه\s*قضاییه|بانک|شاپرک|پست|سهام\s*عدالت|یارانه|پلیس\s*فتا)""")
            .containsMatchIn(text)

        if (isPersonalMobile && hasOfficialClaim) {
            signals.add(
                ThreatSignal(
                    "PERSONAL_SENDER_OFFICIAL_CLAIM",
                    "ارسال پیام رسمی از شماره موبایل شخصی",
                    "نهادهای قضایی و بانکی هرگز از خط شخصی پیامک ارسال نمی‌کنند.",
                    38
                )
            )
            riskScore += 38
        }

        for (rule in urgencyRules) {
            if (rule.regex.containsMatchIn(text)) {
                signals.add(ThreatSignal("SMS_${signals.size + 1}", rule.label, rule.detail, rule.weight))
                riskScore += rule.weight
            }
        }

        impersonated = when {
            Regex("""(ثنا|ابلاغیه|قوه\s*قضاییه)""").containsMatchIn(text) -> "سامانه ثنا (قوه قضاییه)"
            Regex("""(سهام\s*عدالت|یارانه)""").containsMatchIn(text) -> "سامانه یارانه / سهام عدالت"
            Regex("""(پست|مرسوله)""").containsMatchIn(text) -> "شرکت ملی پست"
            Regex("""(شاپرک|بانک|کارت\s*بانکی)""").containsMatchIn(text) -> "شبکه بانکی / شاپرک"
            else -> null
        }

        val urls = extractUrls(text)
        var maxUrlScore = 0
        for (url in urls) {
            val res = analyzeUrl(url)
            if (res.riskScore > maxUrlScore) maxUrlScore = res.riskScore
            if (res.impersonatedEntity != null && impersonated == null) {
                impersonated = res.impersonatedEntity
            }
            if (res.verdict == ThreatVerdict.DANGEROUS) {
                signals.add(ThreatSignal("EMBEDDED_PHISHING_URL", "لینک فیشینگ داخل پیام ($url)", res.summary, 42))
                riskScore += 42
            } else if (res.verdict == ThreatVerdict.SUSPICIOUS) {
                signals.add(ThreatSignal("EMBEDDED_SUSPICIOUS_URL", "لینک مشکوک داخل پیام ($url)", res.summary, 22))
                riskScore += 22
            }
        }

        val genuineBankAlert = Regex("""(برداشت|واریز|مانده|رمز\s*پویا\s*[:：]?\s*\d{5,8})""").containsMatchIn(PiiRedactor.toLatinDigits(text)) &&
            urls.isEmpty() &&
            !text.contains(".apk", ignoreCase = true) &&
            !isPersonalMobile &&
            !Regex("""(مسدود|کلیک|لینک|نصب)""").containsMatchIn(text)

        if (genuineBankAlert) {
            riskScore = min(riskScore, 8)
            signals.clear()
            signals.add(
                ThreatSignal(
                    "GENUINE_BANK_ALERT",
                    "الگوی پیامک اطلاع‌رسانی رسمی بانکی",
                    "بدون لینک، بدون فایل نصبی و بدون درخواست اطلاعات کارت.",
                    0
                )
            )
            impersonated = null
        } else if (urls.isNotEmpty() && maxUrlScore <= 10 && riskScore < 30 && !isPersonalMobile) {
            riskScore = min(riskScore, 12)
            impersonated = null
        }

        if (signals.isEmpty()) {
            signals.add(
                ThreatSignal(
                    "CLEAN_MESSAGE",
                    "نشانه مهندسی اجتماعی یا لینک مخرب یافت نشد",
                    "تحلیل محلی روی گوشی تهدید فعالی تشخیص نداد.",
                    0
                )
            )
        }

        val finalScore = min(100, riskScore)
        val verdict = scoreToVerdict(finalScore)

        return AnalysisResult(
            mode = "sms",
            verdict = verdict,
            riskScore = finalScore,
            headline = when (verdict) {
                ThreatVerdict.DANGEROUS -> "هشدار کلاهبرداری و فیشینگ بانکی!"
                ThreatVerdict.SUSPICIOUS -> "پیام مشکوک — پیش از اقدام بررسی کنید"
                ThreatVerdict.SAFE -> "پیام امن تشخیص داده شد"
            },
            summary = when (verdict) {
                ThreatVerdict.DANGEROUS -> "این پیام با مهندسی اجتماعی برای دسترسی به حساب بانکی شما طراحی شده است."
                ThreatVerdict.SUSPICIOUS -> "نشانه‌های احتیاط در این پیام دیده شد؛ از منبع رسمی استعلام بگیرید."
                ThreatVerdict.SAFE -> "نشانه کلاهبرداری یا لینک مخرب در این پیام یافت نشد."
            },
            impersonatedEntity = if (verdict == ThreatVerdict.SAFE) null else impersonated,
            signals = signals,
            recommendedAction = if (verdict == ThreatVerdict.DANGEROUS) {
                "پیام را حذف کنید، روی لینک نزنید و فایلی نصب نکنید."
            } else {
                "موضوع را فقط از اپلیکیشن رسمی بانک یا سامانه معتبر پیگیری کنید."
            },
            extractedUrls = urls
        )
    }

    fun analyzeApk(
        appName: String,
        packageName: String,
        permissions: List<String>,
        sha256Hex: String? = null
    ): AnalysisResult {
        val unique = permissions.distinct()
        val signals = mutableListOf<ThreatSignal>()
        var riskScore = 0
        var criticalCount = 0

        for (perm in unique) {
            val info = dangerousPermissions[perm] ?: continue
            if (info.third) criticalCount++
            if (info.second >= 10) {
                signals.add(ThreatSignal("PERM_$perm", info.first, "مجوز حساس درخواست‌شده توسط فایل APK.", info.second))
            }
            riskScore += info.second
        }

        val hasReadSms = unique.any { it.endsWith("READ_SMS") || it.endsWith("RECEIVE_SMS") }
        val hasInternet = unique.any { it.endsWith("INTERNET") }
        if (hasReadSms && hasInternet) {
            signals.add(
                ThreatSignal(
                    "OTP_STEALER_COMBO",
                    "الگوی سرقت رمز پویا (خواندن پیامک + اینترنت)",
                    "ترکیب رایج بدافزارهای سرقت رمز دوم بانکی در اندروید.",
                    30
                )
            )
            riskScore += 30
        }

        val hasA11y = unique.any { it.endsWith("BIND_ACCESSIBILITY_SERVICE") }
        val hasOverlay = unique.any { it.endsWith("SYSTEM_ALERT_WINDOW") }
        if (hasA11y && hasOverlay) {
            signals.add(
                ThreatSignal(
                    "REMOTE_TAKEOVER_COMBO",
                    "کنترل کامل صفحه گوشی (دسترسی‌پذیری + نمایش روی برنامه‌ها)",
                    "امکان مشاهده رمزها و انجام تراکنش بدون اطلاع کاربر.",
                    28
                )
            )
            riskScore += 28
        }

        val isBaitName = Regex("""(یارانه|ثنا|ابلاغیه|سهام\s*عدالت|پست|همسر|صیغه|فیلترشکن|کالابرگ)""")
            .containsMatchIn(appName)
        var impersonated: String? = null
        if (isBaitName && criticalCount > 0) {
            impersonated = "اپلیکیشن جعلی با نام خدمات عمومی/دولتی"
            signals.add(
                ThreatSignal(
                    "DISGUISED_BAIT_APK",
                    "تضاد نام برنامه با مجوزهای حساس",
                    "برنامه «$appName» هیچ نیازی به خواندن پیامک یا سرویس دسترسی‌پذیری ندارد.",
                    25
                )
            )
            riskScore += 25
        }

        if (signals.isEmpty()) {
            signals.add(
                ThreatSignal(
                    "SAFE_PERMISSIONS",
                    "مجوزهای درخواستی در محدوده عادی است",
                    "دسترسی خطرناک به پیامک بانکی یا سرویس دسترسی‌پذیری یافت نشد.",
                    0
                )
            )
        }

        val finalScore = min(100, riskScore)
        val verdict = scoreToVerdict(finalScore)

        return AnalysisResult(
            mode = "apk",
            verdict = verdict,
            riskScore = finalScore,
            headline = when (verdict) {
                ThreatVerdict.DANGEROUS -> "هشدار! اپلیکیشن مخرب سرقت بانکی شناسایی شد"
                ThreatVerdict.SUSPICIOUS -> "مجوزهای این برنامه نیاز به بررسی دارد"
                ThreatVerdict.SAFE -> "مجوزهای اپلیکیشن عادی و ایمن است"
            },
            summary = "تحلیل بسته $packageName با ${unique.size} مجوز روی دستگاه انجام شد.",
            impersonatedEntity = impersonated,
            signals = signals,
            recommendedAction = if (verdict == ThreatVerdict.DANGEROUS) {
                "فایل APK را نصب نکنید و فوراً از گوشی پاک نمایید."
            } else {
                "همواره اپلیکیشن‌ها را از کافه‌بازار، مایکت یا گوگل‌پلی دریافت کنید."
            },
            sha256Hex = sha256Hex
        )
    }
}
