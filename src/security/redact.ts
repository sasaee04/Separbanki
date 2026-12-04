export interface RedactionSummary {
  cards: number;
  ibans: number;
  phones: number;
  nationalCodes: number;
  otps: number;
  amounts: number;
  names: number;
  totalRedactions: number;
}

export interface RedactionResult {
  redactedText: string;
  redactedSender: string;
  summary: RedactionSummary;
}

const PERSIAN_DIGIT_MAP: Record<string, string> = {
  '۰': '0',
  '۱': '1',
  '۲': '2',
  '۳': '3',
  '۴': '4',
  '۵': '5',
  '۶': '6',
  '۷': '7',
  '۸': '8',
  '۹': '9',
  '٠': '0',
  '١': '1',
  '٢': '2',
  '٣': '3',
  '٤': '4',
  '٥': '5',
  '٦': '6',
  '٧': '7',
  '٨': '8',
  '٩': '9',
};

export function toLatinDigits(input: string): string {
  return input.replace(/[۰-۹٠-٩]/g, (d) => PERSIAN_DIGIT_MAP[d] ?? d);
}

/**
 * بررسی الگوریتم صحت کد ملی ۱۰ رقمی ایران برای جلوگیری از خطای مثبت روی اعداد بی‌ربط.
 */
export function isValidIranianNationalCode(raw: string): boolean {
  const digits = toLatinDigits(raw).replace(/\D/g, '');
  if (digits.length !== 10) return false;
  if (/^(\d)\1{9}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(digits[i]) * (10 - i);
  }
  const rem = sum % 11;
  const check = Number(digits[9]);
  return rem < 2 ? check === rem : check === 11 - rem;
}

const URL_PROTECT_REGEX =
  /(?:https?:\/\/[^\s،؛<>()]+|(?:www\.)?[a-zA-Z0-9-]+\.(?:ir|com|net|org|xyz|top|online|site|click|club|shop|buzz|tk|ml|ga|cf|gq|icu|vip|work|io|co|ly|ink)(?:\/[^\s،؛<>()]*)?)/gi;

/**
 * سانسور سمت کاربر (Client-Side PII Redaction) پیش از ارسال اختیاری به تحلیل ابری.
 * لینک‌ها و دامنه‌ها بدون تغییر حفظ می‌شوند تا تحلیل دامنه دقیق بماند.
 */
export function redactPersonalData(text: string, sender = ''): RedactionResult {
  const summary: RedactionSummary = {
    cards: 0,
    ibans: 0,
    phones: 0,
    nationalCodes: 0,
    otps: 0,
    amounts: 0,
    names: 0,
    totalRedactions: 0,
  };

  // 1. Protect URLs / domains so numbers inside URLs are never redacted
  const preservedUrls: string[] = [];
  let working = text.replace(URL_PROTECT_REGEX, (match) => {
    const idx = preservedUrls.push(match) - 1;
    return `__URL_KEEP_${idx}__`;
  });

  // Normalize Persian/Arabic digits to Latin for consistent pattern detection
  working = toLatinDigits(working);

  // 2. IBAN / Sheba (IR + 24 digits, optional spaces/hyphens)
  working = working.replace(/\bIR(?:[\s-]?\d){24}\b/gi, () => {
    summary.ibans += 1;
    return '[شبا-حذف-شد]';
  });

  // 3. 16-digit bank card numbers (with optional spaces or hyphens in groups of 4)
  working = working.replace(/(?<!\d)(?:\d{4}[\s-]?){3}\d{4}(?!\d)/g, () => {
    summary.cards += 1;
    return '[شماره-کارت-حذف-شد]';
  });

  // 4. Iranian mobile & landline phone numbers (+98, 0098, 09..., 021-...)
  working = working.replace(
    /(?<!\d)(?:\+98|0098|0)[\s-]?9\d{2}[\s-]?\d{3}[\s-]?\d{4}(?!\d)/g,
    () => {
      summary.phones += 1;
      return '[شماره-تلفن-حذف-شد]';
    },
  );
  working = working.replace(
    /(?<!\d)0(?:[1-8]\d)[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
    () => {
      summary.phones += 1;
      return '[شماره-تلفن-حذف-شد]';
    },
  );

  // 5. OTP / verification codes near Persian/English OTP keywords
  working = working.replace(
    /((?:رمز\s*(?:پویا|دوم|یکبار\s*مصرف|یک‌بارمصرف|تأیید|تایید|عبور)?|کد\s*(?:تأیید|تایید|امنیتی|ورود|پیگیری)?|otp|code|pin)\s*[:：\-]?\s*)(\d{4,8})\b/gi,
    (_m, prefix: string) => {
      summary.otps += 1;
      return `${prefix}[کد-تأیید-حذف-شد]`;
    },
  );

  // 6. National codes (explicitly labeled 10 digits OR valid Iranian 10-digit check-digit)
  working = working.replace(
    /((?:کد\s*ملی|شماره\s*ملی)\s*[:：\-]?\s*)(\d{3}[\s-]?\d{6}[\s-]?\d|\d{10})(?!\d)/g,
    (_m, prefix: string) => {
      summary.nationalCodes += 1;
      return `${prefix}[کد-ملی-حذف-شد]`;
    },
  );
  working = working.replace(/(?<!\d)(\d{10})(?!\d)/g, (match) => {
    if (isValidIranianNationalCode(match)) {
      summary.nationalCodes += 1;
      return '[کد-ملی-حذف-شد]';
    }
    return match;
  });

  // 7. Monetary amounts (numbers followed by ریال / تومان / میلیون تومان / هزار تومان)
  working = working.replace(
    /(?<!\d)\d[\d,،.]*\s*(?:میلیارد|میلیون|هزار)?\s*(?:ریال|تومان|تومن)/g,
    () => {
      summary.amounts += 1;
      return '[مبلغ-حذف-شد]';
    },
  );

  // 8. Detectable personal names following common Persian honorifics / account-holder labels
  working = working.replace(
    /((?:جناب\s*آقای|سرکار\s*خانم|آقای|خانم|به‌نام|به\s*نام|صاحب\s*حساب|مشتری\s*گرامی)\s+)([\u0600-\u06FF]{2,18}(?:\s+[\u0600-\u06FF]{2,20})?)/g,
    (_m, prefix: string, candidate: string) => {
      // Avoid redacting generic non-name phrases like "گرامی" or "محترم" alone
      if (/^(?:گرامی|محترم|عزیز|مشترک)$/.test(candidate.trim())) {
        return `${prefix}${candidate}`;
      }
      summary.names += 1;
      return `${prefix}[نام-حذف-شد]`;
    },
  );

  // Restore protected URLs intact
  working = working.replace(/__URL_KEEP_(\d+)__/g, (_m, idxStr: string) => {
    return preservedUrls[Number(idxStr)] ?? '';
  });

  // Redact personal mobile number in sender field while preserving shortcodes / brand names
  let redactedSender = sender.trim();
  if (redactedSender) {
    const normalizedSender = toLatinDigits(redactedSender).replace(/[\s-]/g, '');
    if (/^(?:\+98|0098|0)?9\d{9}$/.test(normalizedSender)) {
      summary.phones += 1;
      redactedSender = '[شماره-موبایل-شخصی]';
    }
  }

  summary.totalRedactions =
    summary.cards +
    summary.ibans +
    summary.phones +
    summary.nationalCodes +
    summary.otps +
    summary.amounts +
    summary.names;

  return {
    redactedText: working,
    redactedSender,
    summary,
  };
}
