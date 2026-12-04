export interface TrustedDomainEntry {
  domain: string;
  entity: string;
  category: 'payment' | 'bank' | 'neobank' | 'government' | 'commerce';
}

export interface BrandKeywordEntry {
  keyword: string;
  entity: string;
  official: string;
}

/**
 * فهرست جامع دامنه‌های رسمی بانکی، پرداختی (شاپرک و PSPها)، دولتی و خدمات معتبر ایران.
 * این فهرست در موتور تحلیل محلی مرورگر بدون نیاز به اینترنت استفاده می‌شود.
 */
export const OFFICIAL_TRUSTED_DOMAINS: ReadonlyArray<TrustedDomainEntry> = [
  // شبکه پرداخت و PSPهای رسمی شاپرک
  { domain: 'shaparak.ir', entity: 'شبکه الکترونیکی پرداخت کارت (شاپرک)', category: 'payment' },
  { domain: 'pep.co.ir', entity: 'پرداخت الکترونیک پاسارگاد', category: 'payment' },
  { domain: 'sadadpsp.ir', entity: 'پرداخت الکترونیک سداد', category: 'payment' },
  { domain: 'behpardakht.com', entity: 'به‌پرداخت ملت', category: 'payment' },
  { domain: 'sep.ir', entity: 'پرداخت الکترونیک سامان کیش', category: 'payment' },
  { domain: 'asanpardakht.ir', entity: 'آسان‌پرداخت پرشین', category: 'payment' },
  { domain: 'pec.ir', entity: 'تجارت الکترونیک پارسیان', category: 'payment' },
  { domain: 'ikc.ir', entity: 'کارت اعتباری ایران کیش', category: 'payment' },
  { domain: 'fanavacard.ir', entity: 'فناوا کارت', category: 'payment' },
  { domain: 'mabnacard.ir', entity: 'پرداخت نوین آرین', category: 'payment' },
  { domain: 'sayancard.ir', entity: 'سایان کارت', category: 'payment' },
  { domain: 'sepehrpay.com', entity: 'پرداخت الکترونیک سپهر', category: 'payment' },
  { domain: 'zarinpal.com', entity: 'زرین‌پال', category: 'payment' },

  // بانک مرکزی و بانک‌های رسمی ایران
  { domain: 'cbi.ir', entity: 'بانک مرکزی جمهوری اسلامی ایران', category: 'bank' },
  { domain: 'bmi.ir', entity: 'بانک ملی ایران', category: 'bank' },
  { domain: 'bankmellat.ir', entity: 'بانک ملت', category: 'bank' },
  { domain: 'bsi.ir', entity: 'بانک صادرات ایران', category: 'bank' },
  { domain: 'tejaratbank.ir', entity: 'بانک تجارت', category: 'bank' },
  { domain: 'banksepah.ir', entity: 'بانک سپه', category: 'bank' },
  { domain: 'refah-bank.ir', entity: 'بانک رفاه کارگران', category: 'bank' },
  { domain: 'bank-maskan.ir', entity: 'بانک مسکن', category: 'bank' },
  { domain: 'bki.ir', entity: 'بانک کشاورزی', category: 'bank' },
  { domain: 'postbank.ir', entity: 'پست بانک ایران', category: 'bank' },
  { domain: 'bpi.ir', entity: 'بانک پاسارگاد', category: 'bank' },
  { domain: 'sb24.ir', entity: 'بانک سامان', category: 'bank' },
  { domain: 'parsian-bank.ir', entity: 'بانک پارسیان', category: 'bank' },
  { domain: 'enbank.ir', entity: 'بانک اقتصاد نوین', category: 'bank' },
  { domain: 'sinabank.ir', entity: 'بانک سینا', category: 'bank' },
  { domain: 'bank-day.ir', entity: 'بانک دی', category: 'bank' },
  { domain: 'shahr-bank.ir', entity: 'بانک شهر', category: 'bank' },
  { domain: 'ba24.ir', entity: 'بانک آینده', category: 'bank' },
  { domain: 'tourismbank.ir', entity: 'بانک گردشگری', category: 'bank' },
  { domain: 'izbank.ir', entity: 'بانک ایران‌زمین', category: 'bank' },
  { domain: 'karafarinbank.ir', entity: 'بانک کارآفرین', category: 'bank' },
  { domain: 'middleeastbank.ir', entity: 'بانک خاورمیانه', category: 'bank' },
  { domain: 'sarmayebank.com', entity: 'بانک سرمایه', category: 'bank' },
  { domain: 'qmb.ir', entity: 'بانک قرض‌الحسنه مهر ایران', category: 'bank' },
  { domain: 'rqbank.ir', entity: 'بانک قرض‌الحسنه رسالت', category: 'bank' },

  // نئوبانک‌ها و همراه بانک‌های رسمی
  { domain: 'blubank.com', entity: 'بلوبانک (بانک سامان)', category: 'neobank' },
  { domain: 'blubank.sb24.ir', entity: 'بلوبانک (بانک سامان)', category: 'neobank' },
  { domain: 'wepod.ir', entity: 'ویپاد (بانک پاسارگاد)', category: 'neobank' },
  { domain: 'bankino.digital', entity: 'بانکینو (بانک خاورمیانه)', category: 'neobank' },
  { domain: 'bale.ai', entity: 'پیام‌رسان و خدمات بانکی بله', category: 'neobank' },

  // سامانه‌های رسمی قضایی، دولتی و پستی ایران
  { domain: 'adliran.ir', entity: 'سامانه عدل ایران و ثنا (قوه قضاییه)', category: 'government' },
  { domain: 'sana.adliran.ir', entity: 'سامانه ابلاغ الکترونیک قضایی (ثنا)', category: 'government' },
  { domain: 'my.gov.ir', entity: 'پنجره ملی خدمات دولت هوشمند', category: 'government' },
  { domain: 'gov.ir', entity: 'دامنه رسمی دولت جمهوری اسلامی ایران', category: 'government' },
  { domain: 'fata.gov.ir', entity: 'پلیس فتا (فضای تولید و تبادل اطلاعات)', category: 'government' },
  { domain: 'post.ir', entity: 'شرکت ملی پست جمهوری اسلامی ایران', category: 'government' },
  { domain: 'tracking.post.ir', entity: 'سامانه رهگیری مرسولات پستی', category: 'government' },
  { domain: 'sahamedalat.ir', entity: 'سامانه رسمی سهام عدالت', category: 'government' },
  { domain: 'samanese.ir', entity: 'سامانه سهام عدالت (سپرده‌گذاری مرکزی)', category: 'government' },
  { domain: 'sejam.ir', entity: 'سامانه سجام (بورس)', category: 'government' },
  { domain: 'hemayat.mcls.gov.ir', entity: 'سامانه حمایت معیشتی و یارانه', category: 'government' },
  { domain: 'tax.gov.ir', entity: 'سازمان امور مالیاتی کشور', category: 'government' },
  { domain: 'tamin.ir', entity: 'سازمان تأمین اجتماعی', category: 'government' },
  { domain: 'sabteahval.ir', entity: 'سازمان ثبت احوال کشور', category: 'government' },
  { domain: 'epolice.ir', entity: 'خدمات الکترونیک انتظامی', category: 'government' },

  // پلتفرم‌های معتبر تجارت الکترونیک و خدمات روزمره ایران
  { domain: 'digikala.com', entity: 'دیجی‌کالا', category: 'commerce' },
  { domain: 'digipay.ir', entity: 'دیجی‌پی', category: 'commerce' },
  { domain: 'snapp.ir', entity: 'اسنپ', category: 'commerce' },
  { domain: 'snapppay.ir', entity: 'اسنپ‌پی', category: 'commerce' },
  { domain: 'divar.ir', entity: 'دیوار', category: 'commerce' },
  { domain: 'tapsi.ir', entity: 'تپسی', category: 'commerce' },
  { domain: 'torob.com', entity: 'ترب', category: 'commerce' },
  { domain: 'basalam.com', entity: 'باسلام', category: 'commerce' },
  { domain: 'cafebazaar.ir', entity: 'کافه‌بازار', category: 'commerce' },
  { domain: 'myket.ir', entity: 'مایکت', category: 'commerce' },
];

/**
 * کلیدواژه‌های پرکاربرد برای تشخیص جعل نام (Typosquatting) در دامنه‌های غیررسمی.
 */
export const BRAND_KEYWORDS: ReadonlyArray<BrandKeywordEntry> = [
  { keyword: 'shaparak', entity: 'شبکه شاپرک', official: 'shaparak.ir' },
  { keyword: 'adliran', entity: 'سامانه ثنا (قوه قضاییه)', official: 'adliran.ir' },
  { keyword: 'sana', entity: 'سامانه ثنا (قوه قضاییه)', official: 'sana.adliran.ir' },
  { keyword: 'eblagh', entity: 'سامانه ابلاغ قضایی ثنا', official: 'adliran.ir' },
  { keyword: 'saham', entity: 'سهام عدالت', official: 'sahamedalat.ir' },
  { keyword: 'yarane', entity: 'سامانه یارانه و حمایت معیشتی', official: 'my.gov.ir' },
  { keyword: 'kalabarg', entity: 'کالابرگ الکترونیکی', official: 'my.gov.ir' },
  { keyword: 'mellat', entity: 'بانک ملت', official: 'bankmellat.ir' },
  { keyword: 'melli', entity: 'بانک ملی ایران', official: 'bmi.ir' },
  { keyword: 'sepah', entity: 'بانک سپه', official: 'banksepah.ir' },
  { keyword: 'saderat', entity: 'بانک صادرات', official: 'bsi.ir' },
  { keyword: 'tejarat', entity: 'بانک تجارت', official: 'tejaratbank.ir' },
  { keyword: 'pasargad', entity: 'بانک پاسارگاد', official: 'bpi.ir' },
  { keyword: 'saman', entity: 'بانک سامان', official: 'sb24.ir' },
  { keyword: 'blubank', entity: 'بلوبانک', official: 'blubank.com' },
  { keyword: 'post-ir', entity: 'شرکت ملی پست', official: 'post.ir' },
  { keyword: 'digikala', entity: 'دیجی‌کالا', official: 'digikala.com' },
  { keyword: 'divar', entity: 'دیوار', official: 'divar.ir' },
];
