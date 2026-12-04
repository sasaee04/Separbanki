import { BRAND_KEYWORDS, OFFICIAL_TRUSTED_DOMAINS } from '../data/trustedDomains';
import { computeLocalFingerprint } from './hash';

export type ThreatVerdict = 'safe' | 'suspicious' | 'dangerous';

export type ShieldLayerId = 'sms' | 'link' | 'apk' | 'otp';

export type ThreatChannel = 'پیامک' | 'تلگرام' | 'واتساپ' | 'ایتا' | 'روبیکا' | 'مرورگر' | 'نصب APK';

export interface ThreatSignal {
  code: string;
  label: string;
  detail: string;
  weight: number;
}

export interface LocalAnalysisResult {
  mode: 'sms' | 'url' | 'apk';
  verdict: ThreatVerdict;
  riskScore: number;
  headline: string;
  summary: string;
  impersonatedEntity: string | null;
  signals: ThreatSignal[];
  recommendedAction: string;
  voiceAlertText: string;
  localFingerprint: string;
  extractedUrls: string[];
  latencyMs: number;
}

export interface ShieldLayerState {
  id: ShieldLayerId;
  title: string;
  subtitle: string;
  androidMechanism: string;
  availability: 'web-manual' | 'coming-soon';
  availabilityLabel: string;
  enabled: boolean;
  blockedCount: number;
}

export interface OverallProtectionSummary {
  verdict: ThreatVerdict;
  activeLayers: number;
  totalLayers: number;
  headline: string;
  description: string;
}

const SUSPICIOUS_TLDS = [
  '.xyz',
  '.top',
  '.online',
  '.site',
  '.click',
  '.club',
  '.shop',
  '.buzz',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.gq',
  '.icu',
  '.vip',
  '.work',
];

const SHORTENER_DOMAINS = [
  'bit.ly',
  'tinyurl.com',
  'yun.ir',
  'b2n.ir',
  'cutt.ly',
  't.ly',
  'is.gd',
  'zil.ink',
];

const URGENCY_PATTERNS: Array<{ regex: RegExp; label: string; detail: string; weight: number }> = [
  {
    regex: /(مسدود|تعلیق|بسته\s*خواهد\s*شد|قطع\s*می[\u200c\s]?شود|ابطال\s*کارت|بلوکه)/,
    label: 'ایجاد ترس و تهدید به مسدودی حساب',
    detail:
      'کلاهبرداران با تهدید به مسدود شدن فوری حساب یا کارت بانکی فرصت فکر کردن را از کاربر می‌گیرند.',
    weight: 32,
  },
  {
    regex: /(فوری|ظرف\s*\d+\s*ساعت|تا\s*امشب|آخرین\s*مهلت|اخطار\s*نهایی|همین\s*الان)/,
    label: 'فشار زمانی و فوریت مصنوعی',
    detail: 'استفاده از عبارت‌های عجولانه نشانه کلاسیک مهندسی اجتماعی در پیامک‌های جعلی است.',
    weight: 22,
  },
  {
    regex: /(ابلاغیه|ثنا|شکواییه|احضاریه|قوه\s*قضاییه|دادگاه|پرونده\s*قضایی)/,
    label: 'جعل ابلاغیه قضایی (ثنا)',
    detail:
      'ابلاغیه‌های واقعی ثنا هرگز همراه لینک مستقیم پرداخت یا دانلود فایل APK از شماره شخصی ارسال نمی‌شوند.',
    weight: 30,
  },
  {
    regex: /(سهام\s*عدالت|یارانه|کالابرگ|واریز\s*سود|حمایت\s*معیشتی|بسته\s*پستی|مرسوله\s*پستی)/,
    label: 'طعمه مالی یا بسته پستی',
    detail:
      'وعده دریافت سود سهام عدالت، یارانه جدید یا پیگیری مرسوله پستی رایج‌ترین طعمه سرقت بانکی است.',
    weight: 26,
  },
  {
    regex:
      /(رمز\s*پویا|رمز\s*دوم|cvv2|شماره\s*کارت|اطلاعات\s*کارت|۲۰۰۰\s*تومان|۵۰۰۰\s*تومان|هزینه\s*ثبت)/,
    label: 'درخواست اطلاعات بانکی یا پرداخت خرد جعلی',
    detail:
      'درخواست پرداخت مبلغ ناچیز (مثلاً ۲ یا ۵ هزار تومان) برای کشاندن کاربر به درگاه جعلی شاپرک طراحی می‌شود.',
    weight: 28,
  },
  {
    regex: /(\.apk|نصب\s*برنامه|فایل\s*نصب|اپلیکیشن\s*را\s*نصب)/i,
    label: 'دعوت به نصب فایل APK خارج از فروشگاه رسمی',
    detail:
      'نصب فایل APK از پیام‌رسان‌ها می‌تواند بدافزار سرقت پیامک رمز پویا را فعال کند.',
    weight: 35,
  },
];

export const DANGEROUS_APK_PERMISSIONS: Record<
  string,
  { titleFa: string; riskWeight: number; reason: string; critical: boolean }
> = {
  READ_SMS: {
    titleFa: 'خواندن پیامک‌ها (READ_SMS)',
    riskWeight: 42,
    reason: 'امکان خواندن مخفیانه پیامک‌های رمز پویا (OTP) و تراکنش‌های بانکی.',
    critical: true,
  },
  RECEIVE_SMS: {
    titleFa: 'شنود لحظه‌ای پیامک ورودی (RECEIVE_SMS)',
    riskWeight: 35,
    reason: 'دریافت فوری پیامک بانکی پیش از آنکه کاربر متوجه شود.',
    critical: true,
  },
  SEND_SMS: {
    titleFa: 'ارسال خودکار پیامک (SEND_SMS)',
    riskWeight: 30,
    reason: 'انتشار لینک آلوده به تمام مخاطبین گوشی شما بدون اطلاع.',
    critical: true,
  },
  BIND_ACCESSIBILITY_SERVICE: {
    titleFa: 'سرویس دسترسی‌پذیری (Accessibility)',
    riskWeight: 45,
    reason: 'کنترل کامل صفحه گوشی، خواندن رمزها و کلیک خودکار روی دکمه‌ها بدون دخالت کاربر.',
    critical: true,
  },
  SYSTEM_ALERT_WINDOW: {
    titleFa: 'نمایش روی برنامه‌های دیگر (Overlay)',
    riskWeight: 28,
    reason: 'ساخت صفحه جعلی روی همراه بانک برای سرقت نام کاربری و رمز.',
    critical: true,
  },
  REQUEST_INSTALL_PACKAGES: {
    titleFa: 'نصب برنامه‌های دیگر (Install Packages)',
    riskWeight: 24,
    reason: 'دانلود و نصب پنهانی بدافزارهای ثانویه روی گوشی.',
    critical: false,
  },
  READ_CONTACTS: {
    titleFa: 'دسترسی به مخاطبین (Contacts)',
    riskWeight: 12,
    reason: 'جمع‌آوری شماره اعضای خانواده برای ارسال پیام‌های فیشینگ هدفمند.',
    critical: false,
  },
  INTERNET: {
    titleFa: 'دسترسی به اینترنت (Internet)',
    riskWeight: 4,
    reason: 'دسترسی عادی، اما در کنار خواندن پیامک باعث ارسال رمز پویا به سرور مهاجم می‌شود.',
    critical: false,
  },
  CAMERA: {
    titleFa: 'دوربین (Camera)',
    riskWeight: 3,
    reason: 'دسترسی معمول برای اسکن بارکد یا کارت در اپلیکیشن‌های معتبر.',
    critical: false,
  },
};

export function extractUrlsFromText(text: string): string[] {
  const urlRegex = /(?:https?:\/\/)?(?:www\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:\/[^\s،؛]*)?/gi;
  const matches = text.match(urlRegex) ?? [];
  return Array.from(
    new Set(
      matches
        .map((m) => m.replace(/[.)،؛]+$/, ''))
        .filter((m) => m.includes('.') && !/^\d+\.\d+$/.test(m) && !m.toLowerCase().endsWith('.apk')),
    ),
  );
}

export function normalizeHostname(
  rawUrl: string,
): { hostname: string; protocol: string; fullUrl: string } | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withProto);
    if (!parsed.hostname.includes('.')) return null;
    return {
      hostname: parsed.hostname.toLowerCase().replace(/^www\./, ''),
      protocol: parsed.protocol,
      fullUrl: parsed.href,
    };
  } catch {
    return null;
  }
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function isOfficialTrustedDomain(
  hostname: string,
): { trusted: boolean; entity: string | null } {
  const normalized = hostname.toLowerCase().replace(/^www\./, '');
  for (const item of OFFICIAL_TRUSTED_DOMAINS) {
    if (normalized === item.domain || normalized.endsWith(`.${item.domain}`)) {
      return { trusted: true, entity: item.entity };
    }
  }
  return { trusted: false, entity: null };
}

function scoreToVerdict(score: number): ThreatVerdict {
  if (score >= 60) return 'dangerous';
  if (score >= 28) return 'suspicious';
  return 'safe';
}

export function analyzeUrlLocally(rawUrl: string): LocalAnalysisResult {
  const start = Date.now();
  const normalized = normalizeHostname(rawUrl);
  const signals: ThreatSignal[] = [];
  let impersonatedEntity: string | null = null;

  if (!normalized) {
    return {
      mode: 'url',
      verdict: 'suspicious',
      riskScore: 45,
      headline: 'فرمت آدرس وب معتبر نیست',
      summary: 'آدرس واردشده ساختار استاندارد دامنه اینترنتی ندارد و باید با احتیاط بررسی شود.',
      impersonatedEntity: null,
      signals: [
        {
          code: 'INVALID_URL',
          label: 'ساختار آدرس نامعتبر',
          detail: 'لطفاً آدرس کامل سایت یا درگاه پرداخت را وارد کنید.',
          weight: 45,
        },
      ],
      recommendedAction: 'از باز کردن آدرس‌های ناقص یا نامفهوم خودداری کنید.',
      voiceAlertText: 'هشدار. فرمت این آدرس اینترنتی معتبر نیست. لطفاً آن را باز نکنید.',
      localFingerprint: computeLocalFingerprint(rawUrl),
      extractedUrls: [],
      latencyMs: Math.max(2, Date.now() - start),
    };
  }

  const { hostname, fullUrl } = normalized;
  const trustedCheck = isOfficialTrustedDomain(hostname);

  if (trustedCheck.trusted) {
    const isHttpExplicit = rawUrl.trim().toLowerCase().startsWith('http://');
    if (isHttpExplicit) {
      signals.push({
        code: 'INSECURE_HTTP',
        label: 'پروتکل ناامن HTTP',
        detail: 'دامنه رسمی است اما لینک بدون رمزنگاری HTTPS ارسال شده است.',
        weight: 28,
      });
    } else {
      signals.push({
        code: 'TRUSTED_OFFICIAL',
        label: `دامنه رسمی تأییدشده (${trustedCheck.entity})`,
        detail: `دامنه ${hostname} متعلق به ${trustedCheck.entity} و ثبت‌شده در فهرست دامنه‌های رسمی سپر بانکی است.`,
        weight: 0,
      });
    }

    const score = isHttpExplicit ? 28 : 4;
    return {
      mode: 'url',
      verdict: scoreToVerdict(score),
      riskScore: score,
      headline: isHttpExplicit ? 'دامنه رسمی اما با اتصال ناامن' : 'لینک امن و رسمی تأیید شد',
      summary: isHttpExplicit
        ? `دامنه متعلق به ${trustedCheck.entity} است اما بهتر است آدرس را با https باز کنید.`
        : `دامنه ${hostname} رسمی و متعلق به ${trustedCheck.entity} است و نشانه فیشینگ ندارد.`,
      impersonatedEntity: null,
      signals,
      recommendedAction: isHttpExplicit
        ? 'آدرس را مستقیماً با https:// در مرورگر وارد کنید.'
        : 'باز کردن این آدرس ایمن است؛ همچنان هنگام پرداخت، قفل مرورگر و پسوند shaparak.ir را بررسی کنید.',
      voiceAlertText: isHttpExplicit
        ? 'توجه. دامنه رسمی است اما اتصال آن رمزنگاری نشده است.'
        : 'این لینک بررسی شد و به دامنه رسمی تعلق دارد. ورود به آن ایمن است.',
      localFingerprint: computeLocalFingerprint(hostname),
      extractedUrls: [fullUrl],
      latencyMs: Math.max(2, Date.now() - start),
    };
  }

  let riskScore = 0;

  for (const brand of BRAND_KEYWORDS) {
    if (hostname.includes(brand.keyword)) {
      impersonatedEntity = brand.entity;
      signals.push({
        code: 'TYPOSQUATTING_BRAND',
        label: `جعل نام و تشابه اسمی با ${brand.entity}`,
        detail: `این آدرس از نام «${brand.keyword}» استفاده کرده اما دامنه رسمی ${brand.official} نیست.`,
        weight: 55,
      });
      riskScore += 55;
      break;
    }
  }

  if (!impersonatedEntity) {
    const mainLabel = hostname.split('.')[0] ?? '';
    const coreTargets = [
      { label: 'shaparak', entity: 'شبکه شاپرک', official: 'shaparak.ir' },
      { label: 'adliran', entity: 'سامانه ثنا', official: 'adliran.ir' },
      { label: 'sahamedalat', entity: 'سهام عدالت', official: 'sahamedalat.ir' },
      { label: 'digikala', entity: 'دیجی‌کالا', official: 'digikala.com' },
    ];
    for (const target of coreTargets) {
      const dist = levenshteinDistance(mainLabel, target.label);
      if (dist > 0 && dist <= 2) {
        impersonatedEntity = target.entity;
        signals.push({
          code: 'LEVENSHTEIN_SPOOF',
          label: `تشابه نوشتاری خطرناک با ${target.official}`,
          detail: `تغییر تنها ${dist} حرف در نام دامنه برای فریب چشم کاربر شناسایی شد.`,
          weight: 52,
        });
        riskScore += 52;
        break;
      }
    }
  }

  const matchedTld = SUSPICIOUS_TLDS.find((tld) => hostname.endsWith(tld));
  if (matchedTld) {
    signals.push({
      code: 'HIGH_RISK_TLD',
      label: `پسوند دامنه پرخطر (${matchedTld})`,
      detail: 'بانک‌ها و سامانه‌های دولتی ایران هرگز از پسوندهای ارزان‌قیمت مانند .xyz یا .top استفاده نمی‌کنند.',
      weight: 30,
    });
    riskScore += 30;
  }

  if (SHORTENER_DOMAINS.some((s) => hostname === s || hostname.endsWith(`.${s}`))) {
    signals.push({
      code: 'URL_SHORTENER',
      label: 'لینک کوتاه‌شده برای مخفی کردن مقصد واقعی',
      detail: 'مهاجمان از کوتاه‌کننده‌های لینک برای پنهان کردن آدرس درگاه جعلی استفاده می‌کنند.',
      weight: 32,
    });
    riskScore += 32;
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    signals.push({
      code: 'RAW_IP_URL',
      label: 'استفاده از آدرس IP به جای دامنه رسمی',
      detail: 'باز کردن صفحات پرداخت روی آدرس IP عددی نشانه بسیار قوی فیشینگ است.',
      weight: 48,
    });
    riskScore += 48;
  }

  if (/\.apk(\?|$)/i.test(fullUrl)) {
    signals.push({
      code: 'DIRECT_APK_LINK',
      label: 'لینک دانلود مستقیم فایل APK',
      detail: 'این لینک مستقیماً یک فایل نصب اندروید دانلود می‌کند که احتمال آلودگی بالایی دارد.',
      weight: 45,
    });
    riskScore += 45;
  }

  if (/(pay|bank|card|ir-|gov-|portal|login|verify)/i.test(hostname) && !hostname.endsWith('.ir')) {
    signals.push({
      code: 'SUSPICIOUS_BANK_SLUG',
      label: 'واژگان بانکی در دامنه غیرایرانی',
      detail: 'ترکیب واژه‌های پرداخت یا دولتی در دامنه‌ای خارج از بستر رسمی بانکی کشور.',
      weight: 24,
    });
    riskScore += 24;
  }

  if (signals.length === 0) {
    signals.push({
      code: 'UNKNOWN_DOMAIN',
      label: 'دامنه ناشناس در فهرست محلی',
      detail: 'نشانه قطعی فیشینگ بانکی یافت نشد، اما این دامنه در فهرست سامانه‌های رسمی ثبت نیست.',
      weight: 16,
    });
    riskScore = 16;
  }

  const finalScore = Math.min(100, riskScore);
  const verdict = scoreToVerdict(finalScore);

  return {
    mode: 'url',
    verdict,
    riskScore: finalScore,
    headline:
      verdict === 'dangerous'
        ? 'خطر فیشینگ! لینک جعلی شناسایی شد'
        : verdict === 'suspicious'
          ? 'لینک مشکوک — پیش از باز کردن بررسی کنید'
          : 'تهدید بانکی آشکاری شناسایی نشد',
    summary:
      verdict === 'dangerous'
        ? `این آدرس (${hostname}) با هدف سرقت اطلاعات بانکی طراحی شده و ارتباطی با ${impersonatedEntity || 'نهاد رسمی'} ندارد.`
        : verdict === 'suspicious'
          ? 'این لینک چند نشانه احتیاط دارد و نباید اطلاعات کارت بانکی یا رمز پویا در آن وارد شود.'
          : 'این لینک الگوی جعل درگاه بانکی ندارد، اما همچنان از وارد کردن اطلاعات کارت در سایت‌های ناشناس پرهیز کنید.',
    impersonatedEntity,
    signals,
    recommendedAction:
      verdict === 'dangerous'
        ? 'به‌هیچ‌وجه روی لینک کلیک نکنید و در صورت ورود اطلاعات، فوراً رمز دوم کارت را مسدود کنید.'
        : verdict === 'suspicious'
          ? 'در صورت نیاز می‌توانید با رضایت خود تحلیل ابری اختیاری را اجرا کنید و هیچ اطلاعات بانکی وارد نکنید.'
          : 'در صورت نیاز به پرداخت، همیشه آدرس نهایی درگاه را با پسوند shaparak.ir تطبیق دهید.',
    voiceAlertText:
      verdict === 'dangerous'
        ? 'هشدار فوری سپر بانکی! این لینک جعلی است و برای خالی کردن حساب بانکی شما ساخته شده. لطفاً آن را باز نکنید.'
        : verdict === 'suspicious'
          ? 'احتیاط کنید. این لینک مشکوک است و ممکن است امن نباشد. اطلاعات بانکی خود را وارد نکنید.'
          : 'این لینک بررسی شد و نشانه فیشینگ بانکی در آن دیده نشد.',
    localFingerprint: computeLocalFingerprint(hostname),
    extractedUrls: [fullUrl],
    latencyMs: Math.max(2, Date.now() - start),
  };
}

export function analyzeSmsLocally(message: string, sender = ''): LocalAnalysisResult {
  const start = Date.now();
  const text = message.trim();
  const normalizedSender = sender.trim();
  const signals: ThreatSignal[] = [];
  let riskScore = 0;
  let impersonatedEntity: string | null = null;

  const isPersonalMobile = /^(\+98|0098|0)?9\d{9}$/.test(normalizedSender.replace(/[\s-]/g, ''));
  const hasOfficialClaim = /(ثنا|قوه\s*قضاییه|بانک|شاپرک|پست|سهام\s*عدالت|یارانه|پلیس\s*فتا)/.test(text);

  if (isPersonalMobile && hasOfficialClaim) {
    signals.push({
      code: 'PERSONAL_SENDER_OFFICIAL_CLAIM',
      label: 'ارسال پیام رسمی از شماره موبایل شخصی',
      detail: `شماره ${normalizedSender} یک خط شخصی است؛ نهادهای قضایی و بانکی هرگز از شماره شخصی پیامک ارسال نمی‌کنند.`,
      weight: 38,
    });
    riskScore += 38;
  }

  for (const pattern of URGENCY_PATTERNS) {
    if (pattern.regex.test(text)) {
      signals.push({
        code: `SMS_${signals.length + 1}`,
        label: pattern.label,
        detail: pattern.detail,
        weight: pattern.weight,
      });
      riskScore += pattern.weight;
    }
  }

  if (/(ثنا|ابلاغیه|قوه\s*قضاییه)/.test(text)) impersonatedEntity = 'سامانه ثنا (قوه قضاییه)';
  else if (/(سهام\s*عدالت|یارانه)/.test(text)) impersonatedEntity = 'سامانه یارانه / سهام عدالت';
  else if (/(پست|مرسوله)/.test(text)) impersonatedEntity = 'شرکت ملی پست';
  else if (/(شاپرک|بانک|کارت\s*بانکی)/.test(text)) impersonatedEntity = 'شبکه بانکی / شاپرک';

  const extractedUrls = extractUrlsFromText(text);
  let hasTrustedUrlOnly = false;

  if (extractedUrls.length > 0) {
    let highestUrlScore = 0;
    for (const url of extractedUrls) {
      const urlRes = analyzeUrlLocally(url);
      if (urlRes.riskScore > highestUrlScore) {
        highestUrlScore = urlRes.riskScore;
      }
      if (urlRes.impersonatedEntity && !impersonatedEntity) {
        impersonatedEntity = urlRes.impersonatedEntity;
      }
      if (urlRes.verdict === 'dangerous') {
        signals.push({
          code: 'EMBEDDED_PHISHING_URL',
          label: `لینک فیشینگ داخل پیام (${url})`,
          detail: urlRes.summary,
          weight: 42,
        });
        riskScore += 42;
      } else if (urlRes.verdict === 'suspicious') {
        signals.push({
          code: 'EMBEDDED_SUSPICIOUS_URL',
          label: `لینک مشکوک داخل پیام (${url})`,
          detail: urlRes.summary,
          weight: 22,
        });
        riskScore += 22;
      }
    }
    if (highestUrlScore <= 10) {
      hasTrustedUrlOnly = true;
    }
  }

  const looksLikeGenuineBankAlert =
    /(برداشت|واریز|مانده|رمز\s*پویا\s*[:：]?\s*\d{5,8})/.test(text) &&
    extractedUrls.length === 0 &&
    !/\.apk/i.test(text) &&
    !isPersonalMobile &&
    !/(مسدود|کلیک|لینک|نصب)/.test(text);

  if (looksLikeGenuineBankAlert) {
    riskScore = Math.min(riskScore, 8);
    signals.length = 0;
    signals.push({
      code: 'GENUINE_BANK_ALERT',
      label: 'الگوی پیامک اطلاع‌رسانی رسمی بانکی',
      detail: 'بدون لینک، بدون فایل نصبی و بدون درخواست ورود اطلاعات در سایت خارجی.',
      weight: 0,
    });
    impersonatedEntity = null;
  } else if (hasTrustedUrlOnly && riskScore < 30 && !isPersonalMobile) {
    riskScore = Math.min(riskScore, 12);
    impersonatedEntity = null;
  }

  if (signals.length === 0) {
    signals.push({
      code: 'CLEAN_MESSAGE',
      label: 'نشانه مهندسی اجتماعی یا لینک آلوده یافت نشد',
      detail: 'موتور محلی پیام را در مرورگر شما تحلیل کرد و تهدید فعالی تشخیص نداد.',
      weight: 0,
    });
  }

  const finalScore = Math.min(100, riskScore);
  const verdict = scoreToVerdict(finalScore);

  return {
    mode: 'sms',
    verdict,
    riskScore: finalScore,
    headline:
      verdict === 'dangerous'
        ? 'هشدار کلاهبرداری و فیشینگ بانکی!'
        : verdict === 'suspicious'
          ? 'پیام مشکوک — پیش از اقدام بررسی کنید'
          : 'پیام امن تشخیص داده شد',
    summary:
      verdict === 'dangerous'
        ? 'این پیام با تکنیک مهندسی اجتماعی برای فریب شما و دسترسی به حساب بانکی طراحی شده است.'
        : verdict === 'suspicious'
          ? 'برخی نشانه‌های احتیاط در این پیام دیده شد؛ بهتر است قبل از هر اقدامی از منبع رسمی استعلام بگیرید.'
          : 'این پیام نشانه کلاهبرداری یا لینک مخرب ندارد و از نظر موتور قوانین محلی امن است.',
    impersonatedEntity: verdict === 'safe' ? null : impersonatedEntity,
    signals,
    recommendedAction:
      verdict === 'dangerous'
        ? 'پیام را حذف کنید، روی لینک نزنید، فایلی نصب نکنید و در صورت تماس، کد پیامکی را در اختیار هیچ‌کس نگذارید.'
        : verdict === 'suspicious'
          ? 'بدون کلیک روی لینک، موضوع را از طریق اپلیکیشن رسمی بانک یا سامانه معتبر پیگیری کنید.'
          : 'رمزهای بانکی را همیشه محرمانه نگه دارید و هرگز پیامک رمز پویا را برای دیگران نفرستید.',
    voiceAlertText:
      verdict === 'dangerous'
        ? 'توجه! سپر بانکی این پیام را کلاهبرداری تشخیص داد. به هیچ وجه روی لینک آن نزنید و فایلی نصب نکنید.'
        : verdict === 'suspicious'
          ? 'این پیام مشکوک است. پیش از انجام هر کاری با اعضای خانواده یا بانک خود مشورت کنید.'
          : 'این پیام بررسی شد و امن است.',
    localFingerprint: computeLocalFingerprint(`${normalizedSender}|${text.slice(0, 64)}`),
    extractedUrls,
    latencyMs: Math.max(2, Date.now() - start),
  };
}

export function analyzeApkLocally(
  appName: string,
  packageName: string,
  permissions: string[],
): LocalAnalysisResult {
  const start = Date.now();
  const signals: ThreatSignal[] = [];
  let riskScore = 0;

  const uniquePerms = Array.from(new Set(permissions));
  let criticalCount = 0;

  for (const perm of uniquePerms) {
    const info = DANGEROUS_APK_PERMISSIONS[perm];
    if (info) {
      if (info.critical) criticalCount += 1;
      if (info.riskWeight >= 10) {
        signals.push({
          code: `PERM_${perm}`,
          label: info.titleFa,
          detail: info.reason,
          weight: info.riskWeight,
        });
      }
      riskScore += info.riskWeight;
    }
  }

  const hasSmsTheftCombo =
    (uniquePerms.includes('READ_SMS') || uniquePerms.includes('RECEIVE_SMS')) &&
    uniquePerms.includes('INTERNET');
  if (hasSmsTheftCombo) {
    signals.push({
      code: 'OTP_STEALER_COMBO',
      label: 'الگوی سرقت رمز پویا (خواندن پیامک + ارسال اینترنتی)',
      detail: 'این ترکیب دقیقاً همان الگوی بدافزارهای سرقت رمز دوم بانکی در اندروید است.',
      weight: 30,
    });
    riskScore += 30;
  }

  const hasAccessibilityOverlayCombo =
    uniquePerms.includes('BIND_ACCESSIBILITY_SERVICE') &&
    uniquePerms.includes('SYSTEM_ALERT_WINDOW');
  if (hasAccessibilityOverlayCombo) {
    signals.push({
      code: 'REMOTE_TAKEOVER_COMBO',
      label: 'کنترل کامل صفحه گوشی (دسترسی‌پذیری + نمایش روی برنامه‌ها)',
      detail: 'اپلیکیشن می‌تواند بدون آگاهی کاربر وارد همراه بانک شود و تراکنش انجام دهد.',
      weight: 28,
    });
    riskScore += 28;
  }

  const baitMatch = /(یارانه|ثنا|ابلاغیه|سهام\s*عدالت|پست|همسر|صیغه|فیلترشکن|کالابرگ)/.test(appName);
  let impersonatedEntity: string | null = null;
  if (baitMatch && criticalCount > 0) {
    impersonatedEntity = 'اپلیکیشن جعلی با نام خدمات عمومی/دولتی';
    signals.push({
      code: 'DISGUISED_BAIT_APK',
      label: 'تضاد نام برنامه با مجوزهای حساس درخواستی',
      detail: `یک برنامه ساده با عنوان «${appName}» هیچ نیازی به خواندن پیامک یا دسترسی‌پذیری ندارد.`,
      weight: 25,
    });
    riskScore += 25;
  }

  if (signals.length === 0) {
    signals.push({
      code: 'SAFE_PERMISSIONS',
      label: 'مجوزهای درخواستی در محدوده عادی است',
      detail: 'دسترسی خطرناک به پیامک بانکی یا سرویس دسترسی‌پذیری اندروید در این بسته دیده نشد.',
      weight: 0,
    });
  }

  const finalScore = Math.min(100, riskScore);
  const verdict = scoreToVerdict(finalScore);

  return {
    mode: 'apk',
    verdict,
    riskScore: finalScore,
    headline:
      verdict === 'dangerous'
        ? 'هشدار! اپلیکیشن مخرب سرقت بانکی شناسایی شد'
        : verdict === 'suspicious'
          ? 'مجوزهای این برنامه نیاز به بررسی دارد'
          : 'مجوزهای اپلیکیشن عادی و ایمن است',
    summary:
      verdict === 'dangerous'
        ? `فایل «${appName || 'ناشناس'}» دسترسی‌های خطرناکی می‌خواهد که می‌تواند پیامک رمز پویا و کنترل گوشی شما را بدزدد.`
        : verdict === 'suspicious'
          ? `فایل «${appName || 'ناشناس'}» مجوزهای حساسی درخواست کرده است؛ تنها در صورت اطمینان از منبع رسمی نصب کنید.`
          : `فایل «${appName || 'ناشناس'}» مجوز مخربی برای سرقت پیامک یا کنترل گوشی درخواست نکرده است.`,
    impersonatedEntity,
    signals,
    recommendedAction:
      verdict === 'dangerous'
        ? 'فایل APK را نصب نکنید و فوراً پاک کنید؛ هیچ اپلیکیشنی را از لینک پیامکی یا کانال‌های تلگرام و ایتا نصب نکنید.'
        : verdict === 'suspicious'
          ? 'نسخه اصلی برنامه را فقط از کافه‌بازار، مایکت یا گوگل‌پلی دریافت کنید.'
          : 'همچنان نصب برنامه‌ها از فروشگاه‌های معتبر رسمی توصیه می‌شود.',
    voiceAlertText:
      verdict === 'dangerous'
        ? 'هشدار مهم! این فایل نصبی مخرب است و می‌خواهد پیامک‌های بانکی شما را بخواند. لطفاً آن را نصب نکنید.'
        : verdict === 'suspicious'
          ? 'این برنامه مجوزهای حساسی می‌خواهد. لطفاً پیش از نصب مطمئن شوید از منبع رسمی است.'
          : 'مجوزهای این برنامه بررسی شد و خطر بانکی شناسایی نشد.',
    localFingerprint: computeLocalFingerprint(
      `${appName}|${packageName}|${uniquePerms.sort().join(',')}`,
    ),
    extractedUrls: [],
    latencyMs: Math.max(2, Date.now() - start),
  };
}

export function calculateOverallProtection(
  layers: ShieldLayerState[],
  pendingFamilyAlerts: number,
): OverallProtectionSummary {
  const totalLayers = layers.length;
  const activeLayers = layers.filter((l) => l.enabled).length;

  if (activeLayers <= 1) {
    return {
      verdict: 'dangerous',
      activeLayers,
      totalLayers,
      headline: 'محافظت در وضعیت محدود است',
      description:
        'در نسخه پیش‌نمایش وب، بررسی پیامک، لینک و مشخصات APK به‌صورت دستی در مرورگر انجام می‌شود؛ محافظت خودکار پس‌زمینه در نسخهٔ آزمایشی اپ اندروید (منتشر نشده) وجود دارد.',
    };
  }

  if (pendingFamilyAlerts > 0 || activeLayers < totalLayers) {
    const reasons: string[] = [];
    if (activeLayers < totalLayers) {
      reasons.push(`${totalLayers - activeLayers} لایه در حالت نمایشی خاموش است`);
    }
    if (pendingFamilyAlerts > 0) {
      reasons.push(`${pendingFamilyAlerts} هشدار ثبت‌شده در انتظار بررسی است`);
    }
    return {
      verdict: 'suspicious',
      activeLayers,
      totalLayers,
      headline: 'نیاز به بررسی موارد باز',
      description: `${reasons.join(' و ')}. توجه: محافظت خودکار روی دستگاه فقط در اپ‌های بومی آزمایشی (منتشر نشده) وجود دارد و این نسخه وب آن را اجرا نمی‌کند.`,
    };
  }

  return {
    verdict: 'safe',
    activeLayers,
    totalLayers,
    headline: 'تحلیلگر محلی وب آماده بررسی است',
    description:
      'در نسخه پیش‌نمایش وب می‌توانید پیامک‌ها، لینک‌ها و فایل‌های APK را به‌صورت محلی در مرورگر تحلیل کنید. محافظت خودکار روی گوشی فقط در اپ‌های بومی آزمایشی (منتشر نشده) وجود دارد.',
  };
}
