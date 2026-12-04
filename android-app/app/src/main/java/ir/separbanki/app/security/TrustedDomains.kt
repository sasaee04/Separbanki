package ir.separbanki.app.security

data class TrustedDomainEntry(
    val domain: String,
    val entity: String,
    val category: String
)

data class BrandKeywordEntry(
    val keyword: String,
    val entity: String,
    val official: String
)

object TrustedDomains {
    val officialDomains: List<TrustedDomainEntry> = listOf(
        // Shaparak & PSPs
        TrustedDomainEntry("shaparak.ir", "شبکه الکترونیکی پرداخت کارت (شاپرک)", "payment"),
        TrustedDomainEntry("pep.co.ir", "پرداخت الکترونیک پاسارگاد", "payment"),
        TrustedDomainEntry("sadadpsp.ir", "پرداخت الکترونیک سداد", "payment"),
        TrustedDomainEntry("behpardakht.com", "به‌پرداخت ملت", "payment"),
        TrustedDomainEntry("sep.ir", "پرداخت الکترونیک سامان کیش", "payment"),
        TrustedDomainEntry("asanpardakht.ir", "آسان‌پرداخت پرشین", "payment"),
        TrustedDomainEntry("pec.ir", "تجارت الکترونیک پارسیان", "payment"),
        TrustedDomainEntry("ikc.ir", "کارت اعتباری ایران کیش", "payment"),
        TrustedDomainEntry("fanavacard.ir", "فناوا کارت", "payment"),
        TrustedDomainEntry("mabnacard.ir", "پرداخت نوین آرین", "payment"),
        TrustedDomainEntry("sayancard.ir", "سایان کارت", "payment"),
        TrustedDomainEntry("sepehrpay.com", "پرداخت الکترونیک سپهر", "payment"),
        TrustedDomainEntry("zarinpal.com", "زرین‌پال", "payment"),

        // Iranian Banks & Neobanks
        TrustedDomainEntry("cbi.ir", "بانک مرکزی ایران", "bank"),
        TrustedDomainEntry("bmi.ir", "بانک ملی ایران", "bank"),
        TrustedDomainEntry("bankmellat.ir", "بانک ملت", "bank"),
        TrustedDomainEntry("bsi.ir", "بانک صادرات ایران", "bank"),
        TrustedDomainEntry("tejaratbank.ir", "بانک تجارت", "bank"),
        TrustedDomainEntry("banksepah.ir", "بانک سپه", "bank"),
        TrustedDomainEntry("refah-bank.ir", "بانک رفاه کارگران", "bank"),
        TrustedDomainEntry("bank-maskan.ir", "بانک مسکن", "bank"),
        TrustedDomainEntry("bki.ir", "بانک کشاورزی", "bank"),
        TrustedDomainEntry("postbank.ir", "پست بانک ایران", "bank"),
        TrustedDomainEntry("bpi.ir", "بانک پاسارگاد", "bank"),
        TrustedDomainEntry("sb24.ir", "بانک سامان", "bank"),
        TrustedDomainEntry("parsian-bank.ir", "بانک پارسیان", "bank"),
        TrustedDomainEntry("enbank.ir", "بانک اقتصاد نوین", "bank"),
        TrustedDomainEntry("sinabank.ir", "بانک سینا", "bank"),
        TrustedDomainEntry("bank-day.ir", "بانک دی", "bank"),
        TrustedDomainEntry("shahr-bank.ir", "بانک شهر", "bank"),
        TrustedDomainEntry("ba24.ir", "بانک آینده", "bank"),
        TrustedDomainEntry("tourismbank.ir", "بانک گردشگری", "bank"),
        TrustedDomainEntry("izbank.ir", "بانک ایران‌زمین", "bank"),
        TrustedDomainEntry("karafarinbank.ir", "بانک کارآفرین", "bank"),
        TrustedDomainEntry("qmb.ir", "بانک قرض‌الحسنه مهر ایران", "bank"),
        TrustedDomainEntry("rqbank.ir", "بانک قرض‌الحسنه رسالت", "bank"),
        TrustedDomainEntry("blubank.com", "بلوبانک (بانک سامان)", "neobank"),
        TrustedDomainEntry("wepod.ir", "ویپاد (بانک پاسارگاد)", "neobank"),
        TrustedDomainEntry("bankino.digital", "بانکینو", "neobank"),
        TrustedDomainEntry("bale.ai", "پیام‌رسان و خدمات بانکی بله", "neobank"),

        // Government & Postal
        TrustedDomainEntry("adliran.ir", "سامانه عدل ایران و ثنا (قوه قضاییه)", "government"),
        TrustedDomainEntry("sana.adliran.ir", "سامانه ابلاغ الکترونیک قضایی (ثنا)", "government"),
        TrustedDomainEntry("my.gov.ir", "پنجره ملی خدمات دولت هوشمند", "government"),
        TrustedDomainEntry("gov.ir", "دامنه رسمی دولت جمهوری اسلامی ایران", "government"),
        TrustedDomainEntry("fata.gov.ir", "پلیس فتا", "government"),
        TrustedDomainEntry("post.ir", "شرکت ملی پست ایران", "government"),
        TrustedDomainEntry("sahamedalat.ir", "سامانه رسمی سهام عدالت", "government"),
        TrustedDomainEntry("samanese.ir", "سپرده‌گذاری مرکزی (سهام عدالت)", "government"),
        TrustedDomainEntry("sejam.ir", "سامانه سجام", "government"),
        TrustedDomainEntry("tax.gov.ir", "سازمان امور مالیاتی", "government"),
        TrustedDomainEntry("tamin.ir", "سازمان تأمین اجتماعی", "government"),

        // Commerce & Stores
        TrustedDomainEntry("digikala.com", "دیجی‌کالا", "commerce"),
        TrustedDomainEntry("digipay.ir", "دیجی‌پی", "commerce"),
        TrustedDomainEntry("snapp.ir", "اسنپ", "commerce"),
        TrustedDomainEntry("divar.ir", "دیوار", "commerce"),
        TrustedDomainEntry("tapsi.ir", "تپسی", "commerce"),
        TrustedDomainEntry("cafebazaar.ir", "کافه‌بازار", "commerce"),
        TrustedDomainEntry("myket.ir", "مایکت", "commerce")
    )

    val brandKeywords: List<BrandKeywordEntry> = listOf(
        BrandKeywordEntry("shaparak", "شبکه شاپرک", "shaparak.ir"),
        BrandKeywordEntry("adliran", "سامانه ثنا (قوه قضاییه)", "adliran.ir"),
        BrandKeywordEntry("sana", "سامانه ثنا (قوه قضاییه)", "sana.adliran.ir"),
        BrandKeywordEntry("eblagh", "سامانه ابلاغ قضایی ثنا", "adliran.ir"),
        BrandKeywordEntry("saham", "سهام عدالت", "sahamedalat.ir"),
        BrandKeywordEntry("yarane", "سامانه یارانه و حمایت معیشتی", "my.gov.ir"),
        BrandKeywordEntry("kalabarg", "کالابرگ الکترونیکی", "my.gov.ir"),
        BrandKeywordEntry("mellat", "بانک ملت", "bankmellat.ir"),
        BrandKeywordEntry("melli", "بانک ملی ایران", "bmi.ir"),
        BrandKeywordEntry("sepah", "بانک سپه", "banksepah.ir"),
        BrandKeywordEntry("saderat", "بانک صادرات", "bsi.ir"),
        BrandKeywordEntry("tejarat", "بانک تجارت", "tejaratbank.ir"),
        BrandKeywordEntry("pasargad", "بانک پاسارگاد", "bpi.ir"),
        BrandKeywordEntry("saman", "بانک سامان", "sb24.ir"),
        BrandKeywordEntry("blubank", "بلوبانک", "blubank.com"),
        BrandKeywordEntry("post-ir", "شرکت ملی پست", "post.ir"),
        BrandKeywordEntry("digikala", "دیجی‌کالا", "digikala.com")
    )

    fun findOfficialEntity(hostname: String): String? {
        val clean = hostname.lowercase().removePrefix("www.")
        return officialDomains.firstOrNull { entry ->
            clean == entry.domain || clean.endsWith(".${entry.domain}")
        }?.entity
    }
}
