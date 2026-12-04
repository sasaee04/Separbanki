import type { ShieldLayerId, ShieldLayerState, ThreatChannel, ThreatVerdict } from '../security/analyzer';

export interface ThreatLogEntry {
  id: string;
  timestamp: string;
  title: string;
  channel: ThreatChannel;
  layerId: ShieldLayerId;
  verdict: ThreatVerdict;
  riskScore: number;
  targetSnippet: string;
  detail: string;
  actionTaken: 'مسدود شد' | 'قرنطینه شد' | 'تأیید کاربر' | 'در انتظار بررسی';
  deviceOwner: string;
}

export interface FamilyMemberDevice {
  id: string;
  name: string;
  relation: string;
  phoneModel: string;
  phoneNumber: string;
  avatarUrl: string | null;
  initials: string;
  os: 'Android' | 'iOS';
  shieldActive: boolean;
  lastChecked: string;
  blockedThisMonth: number;
}

export interface FamilyAlertItem {
  id: string;
  memberId: string;
  memberName: string;
  relation: string;
  deviceModel: string;
  timestamp: string;
  layerId: ShieldLayerId;
  title: string;
  description: string;
  artifact: string;
  verdict: ThreatVerdict;
  status: 'pending' | 'blocked' | 'allowed';
  guardianNote?: string;
}

export interface SmsPreset {
  id: string;
  label: string;
  channel: ThreatChannel;
  sender: string;
  message: string;
}

export interface UrlPreset {
  id: string;
  label: string;
  url: string;
}

export interface ApkPreset {
  id: string;
  label: string;
  appName: string;
  packageName: string;
  permissions: string[];
}

export const INITIAL_SHIELD_LAYERS: ShieldLayerState[] = [
  {
    id: 'sms',
    title: 'تحلیلگر پیامک و پیام‌رسان‌ها',
    subtitle:
      'در نسخه وب: بررسی دستی متن پیامک و پیام‌ها با موتور قوانین محلی در مرورگر. شنود خودکار اعلان‌ها در نسخهٔ آزمایشی اپ اندروید (منتشر نشده) پیاده شده است.',
    androidMechanism: 'NotificationListenerService + قوانین محلی روی دستگاه (اپ اندروید · نسخهٔ آزمایشی؛ مدل TFLite/ONNX هنوز وجود ندارد)',
    availability: 'web-manual',
    availabilityLabel: 'فعال در وب (بررسی دستی) · شنود خودکار: نسخهٔ آزمایشی اندروید',
    enabled: true,
    blockedCount: 0,
  },
  {
    id: 'link',
    title: 'بازرس هوشمند لینک و درگاه پرداخت',
    subtitle:
      'در نسخه وب: بررسی فوری دامنه، تشابه اسمی شاپرک و ثنا در مرورگر. فیلتر خودکار Local VPN/DNS در نسخهٔ آزمایشی اپ اندروید (منتشر نشده) پیاده شده است.',
    androidMechanism: 'Local VPN و فیلتر DNS بدون نیاز به روت (اپ اندروید · نسخهٔ آزمایشی)',
    availability: 'web-manual',
    availabilityLabel: 'فعال در وب (بررسی دستی) · VPN محلی: نسخهٔ آزمایشی اندروید',
    enabled: true,
    blockedCount: 0,
  },
  {
    id: 'apk',
    title: 'اسکنر مجوزها و هش فایل APK',
    subtitle:
      'در نسخه وب: محاسبه هش واقعی SHA-256 فایل بارگذاری‌شده و ارزیابی مجوزها. در نسخه آزمایشی اندروید: هشدار و بازگشت از صفحه نصب مشکوک + بررسی پس‌ازنصب با پیشنهاد حذف (اندروید مسدودسازی خاموش را اجازه نمی‌دهد).',
    androidMechanism: 'AccessibilityService (هشدار/بازگشت) + بررسی پس‌ازنصب PackageManager (اپ اندروید · نسخه آزمایشی)',
    availability: 'web-manual',
    availabilityLabel: 'فعال در وب (بررسی دستی) · نگهبان نصب: نسخه آزمایشی اندروید',
    enabled: true,
    blockedCount: 0,
  },
  {
    id: 'otp',
    title: 'محافظ رمز پویا (OTP Shield)',
    subtitle:
      'نسخه محدود و صادقانه در اپ آزمایشی اندروید (منتشر نشده): هشدار فوری «کد را در اختیار کسی نگذارید»، راهنمای یک‌کلیکی حالت هواپیما و حالت اختیاری ۳۰ ثانیه‌ای فیلتر DNS محلی.',
    androidMechanism: 'شنود اعلان OTP + راهنمای حالت هواپیما + حالت اختیاری ۳۰ ثانیه‌ای Local VPN (اپ اندروید · نسخه آزمایشی)',
    availability: 'coming-soon',
    availabilityLabel: 'نسخه محدود در اپ آزمایشی اندروید (منتشر نشده)',
    enabled: false,
    blockedCount: 0,
  },
];

export const DEMO_THREAT_LOGS: ThreatLogEntry[] = [
  {
    id: 'demo-thr-101',
    timestamp: 'نمونه نمایشی · ۱۰:۴۲',
    title: 'لینک جعلی درگاه شاپرک (تشابه اسمی)',
    channel: 'مرورگر',
    layerId: 'link',
    verdict: 'dangerous',
    riskScore: 96,
    targetSnippet: 'https://shaparak-ir.xyz/pay/confirm',
    detail: 'نمونه آموزشی: دامنه جعلی با پسوند .xyz برای تقلید از شبکه رسمی shaparak.ir.',
    actionTaken: 'مسدود شد',
    deviceOwner: 'نمونه نمایشی',
  },
  {
    id: 'demo-thr-102',
    timestamp: 'نمونه نمایشی · ۰۹:۱۸',
    title: 'پیامک جعلی ابلاغیه قضایی ثنا',
    channel: 'پیامک',
    layerId: 'sms',
    verdict: 'dangerous',
    riskScore: 92,
    targetSnippet: 'ابلاغیه فوری قوه قضاییه از شماره شخصی 0935***4102',
    detail: 'نمونه آموزشی: ارسال ادعای ابلاغیه قضایی از شماره موبایل شخصی همراه با فشار زمانی ۲ ساعته.',
    actionTaken: 'مسدود شد',
    deviceOwner: 'نمونه نمایشی',
  },
  {
    id: 'demo-thr-103',
    timestamp: 'نمونه نمایشی · دیروز',
    title: 'فایل مخرب «استعلام یارانه.apk»',
    channel: 'ایتا',
    layerId: 'apk',
    verdict: 'dangerous',
    riskScore: 98,
    targetSnippet: 'com.yarane.estelam (درخواست READ_SMS + Accessibility)',
    detail: 'نمونه آموزشی: فایل نصبی با درخواست خواندن پیامک و سرویس دسترسی‌پذیری.',
    actionTaken: 'قرنطینه شد',
    deviceOwner: 'نمونه نمایشی',
  },
];

export const DEMO_FAMILY_DEVICES: FamilyMemberDevice[] = [
  {
    id: 'demo-fam-mother',
    name: 'مادر (نمونه نمایشی)',
    relation: 'مادر',
    phoneModel: 'Samsung Galaxy A54',
    phoneNumber: '0912-***-3840',
    avatarUrl: null,
    initials: 'م',
    os: 'Android',
    shieldActive: true,
    lastChecked: 'حالت نمایشی',
    blockedThisMonth: 2,
  },
  {
    id: 'demo-fam-father',
    name: 'پدر (نمونه نمایشی)',
    relation: 'پدر',
    phoneModel: 'Xiaomi Redmi Note 12',
    phoneNumber: '0912-***-9124',
    avatarUrl: null,
    initials: 'پ',
    os: 'Android',
    shieldActive: true,
    lastChecked: 'حالت نمایشی',
    blockedThisMonth: 1,
  },
];

export const DEMO_FAMILY_ALERTS: FamilyAlertItem[] = [
  {
    id: 'demo-fa-201',
    memberId: 'demo-fam-mother',
    memberName: 'مادر (نمونه نمایشی)',
    relation: 'مادر',
    deviceModel: 'Samsung Galaxy A54',
    timestamp: 'نمونه نمایشی',
    layerId: 'link',
    title: 'نمونه هشدار: لینک جعلی «واریز سود سهام عدالت»',
    description:
      'این یک سناریوی نمایشی است که نحوه نمایش هشدار روی گوشی مدیر خانواده در اپلیکیشن بومی را نشان می‌دهد (اتصال واقعی بین گوشی‌ها هنوز پیاده نشده است).',
    artifact: 'https://sahamedalat-gov.online/claim',
    verdict: 'dangerous',
    status: 'pending',
  },
];

export const SMS_PRESETS: SmsPreset[] = [
  {
    id: 'sms-sana',
    label: 'ابلاغیه جعلی ثنا',
    channel: 'پیامک',
    sender: '09381249011',
    message:
      'اخطار فوری قوه قضاییه: علیه شما شکواییه ثبت شده است. جهت جلوگیری از مسدودی حساب بانکی، ظرف ۲ ساعت ابلاغیه ثنا را در لینک زیر ببینید: https://adliran-sana.top/view',
  },
  {
    id: 'sms-post',
    label: 'بسته پستی و پرداخت ۲ هزار تومان',
    channel: 'ایتا',
    sender: '09198821044',
    message:
      'مشترک گرامی مرسوله پستی شما به علت نقص آدرس برگشت می‌خورد. برای ثبت آدرس و پرداخت هزینه ۲۰۰۰ تومان وارد شوید: https://post-ir-pay.xyz/track',
  },
  {
    id: 'sms-saham',
    label: 'فایل APK یارانه و سهام عدالت',
    channel: 'روبیکا',
    sender: 'کانال اخبار یارانه',
    message:
      'فوری: مرحله جدید واریز سهام عدالت و کالابرگ آغاز شد. همین الان فایل استعلام یارانه.apk را نصب کنید تا سهمیه شما حذف نشود.',
  },
  {
    id: 'sms-legit',
    label: 'پیامک واقعی بانک (امن)',
    channel: 'پیامک',
    sender: 'BankMellat',
    message:
      'بانک ملت: رمز پویا: 618492 برای خرید به مبلغ 450,000 ریال. این رمز محرمانه است و آن را در اختیار دیگران قرار ندهید.',
  },
];

export const URL_PRESETS: UrlPreset[] = [
  {
    id: 'url-shaparak-fake',
    label: 'درگاه جعلی شاپرک (.xyz)',
    url: 'https://shaparak-ir.xyz/payment/card',
  },
  {
    id: 'url-sana-fake',
    label: 'سامانه جعلی ثنا (.top)',
    url: 'https://adliran-eblagh.top/sana',
  },
  {
    id: 'url-short',
    label: 'لینک کوتاه‌شده مشکوک',
    url: 'https://b2n.ir/bank-verify-ir',
  },
  {
    id: 'url-shaparak-real',
    label: 'درگاه رسمی شاپرک (امن)',
    url: 'https://sep.shaparak.ir/OnlinePG/OnlinePG',
  },
];

export const APK_PRESETS: ApkPreset[] = [
  {
    id: 'apk-yarane',
    label: 'استعلام یارانه.apk (مخرب)',
    appName: 'استعلام یارانه معیشتی.apk',
    packageName: 'com.fast.yarane.check',
    permissions: [
      'READ_SMS',
      'RECEIVE_SMS',
      'BIND_ACCESSIBILITY_SERVICE',
      'SYSTEM_ALERT_WINDOW',
      'INTERNET',
    ],
  },
  {
    id: 'apk-sana',
    label: 'نسخه جدید ثنا.apk (مخرب)',
    appName: 'نسخه جدید ابلاغیه ثنا.apk',
    packageName: 'ir.sana.eblagh.viewer',
    permissions: ['READ_SMS', 'SEND_SMS', 'READ_CONTACTS', 'INTERNET'],
  },
  {
    id: 'apk-legit',
    label: 'همراه بانک رسمی (امن)',
    appName: 'کیف پول رسمی بانکی',
    packageName: 'ir.official.bankwallet',
    permissions: ['INTERNET', 'CAMERA'],
  },
];
