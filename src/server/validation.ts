import { z } from 'zod';

export const analyzeThreatSchema = z
  .object({
    mode: z.enum(['sms', 'url', 'apk']),
    content: z.string().trim().max(2000, 'متن ارسالی بیش از سقف ۲٬۰۰۰ کاراکتر است.').optional().default(''),
    sender: z.string().trim().max(120, 'طول فیلد فرستنده بیش از حد مجاز است.').optional().default(''),
    channel: z
      .enum(['پیامک', 'تلگرام', 'واتساپ', 'ایتا', 'روبیکا', 'مرورگر', 'نصب APK'])
      .optional()
      .default('پیامک'),
    apkName: z.string().trim().max(140, 'نام فایل APK بیش از حد مجاز است.').optional().default(''),
    packageName: z
      .string()
      .trim()
      .max(180, 'شناسه بسته APK بیش از حد مجاز است.')
      .optional()
      .default(''),
    permissions: z
      .array(z.string().trim().min(1).max(80))
      .max(25, 'تعداد مجوزهای ارسالی بیش از ۲۵ مورد مجاز نیست.')
      .optional()
      .default([]),
    sha256: z
      .string()
      .trim()
      .regex(/^[a-fA-F0-9]{64}$/, 'فرمت هش SHA-256 نامعتبر است.')
      .optional(),
    consentConfirmed: z.literal(true, {
      error: 'تأیید رضایت کاربر برای ارسال به تحلیل ابری الزامی است.',
    }),
  })
  .strict()
  .superRefine((data, ctx) => {
    if ((data.mode === 'sms' || data.mode === 'url') && !data.content) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['content'],
        message:
          data.mode === 'sms'
            ? 'متن پیام برای تحلیل ابری وارد نشده است.'
            : 'آدرس لینک برای تحلیل ابری وارد نشده است.',
      });
    }
    if (data.mode === 'url' && data.content.length > 512) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['content'],
        message: 'طول آدرس لینک بیش از ۵۱۲ کاراکتر مجاز نیست.',
      });
    }
    if (data.mode === 'apk' && !data.apkName && data.permissions.length === 0 && !data.sha256) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['apkName'],
        message: 'نام فایل APK، هش SHA-256 یا حداقل یک مجوز را مشخص کنید.',
      });
    }
  });

export type AnalyzeThreatInput = z.infer<typeof analyzeThreatSchema>;

const IRAN_PHONE_REGEX = /^(?:\+98|0098|0)?9\d{9}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const contactFieldSchema = z
  .string()
  .trim()
  .min(5, 'لطفاً ایمیل یا شماره موبایل معتبر وارد کنید.')
  .max(160, 'مقدار واردشده بیش از حد طولانی است.')
  .refine((val) => {
    const cleanedPhone = val.replace(/[\s-]/g, '');
    return EMAIL_REGEX.test(val) || IRAN_PHONE_REGEX.test(cleanedPhone);
  }, 'لطفاً یک نشانی ایمیل معتبر یا شماره موبایل ایرانی (مثلاً 09123456789) وارد کنید.');

export const waitlistSchema = z
  .object({
    plan: z.enum(['free', 'family', 'enterprise']),
    contact: contactFieldSchema,
  })
  .strict();

export type WaitlistInput = z.infer<typeof waitlistSchema>;

export const waitlistDeleteSchema = z
  .object({
    contact: contactFieldSchema,
    confirmDelete: z.literal(true, {
      error: 'برای حذف اطلاعات از لیست انتظار، تأیید صریح الزامی است.',
    }),
  })
  .strict();

export type WaitlistDeleteInput = z.infer<typeof waitlistDeleteSchema>;

export const sessionRequestSchema = z
  .object({
    clientType: z.enum(['web', 'android', 'ios']).optional().default('web'),
    powChallenge: z.string().trim().max(128).optional(),
    powNonce: z.string().trim().max(64).optional(),
  })
  .strict();

export const cloudAnalysisOutputSchema = z.object({
  verdict: z.enum(['safe', 'suspicious', 'dangerous']),
  riskScore: z.number().min(0).max(100),
  headline: z.string().trim().min(1).max(160),
  summary: z.string().trim().min(1).max(600),
  impersonatedEntity: z.string().trim().max(120).optional().default('ندارد'),
  redFlags: z.array(z.string().trim().min(1).max(240)).max(6).optional().default([]),
  recommendedAction: z.string().trim().min(1).max(400),
});

export interface NormalizedCloudAnalysis {
  source: 'cloud-ai';
  verdict: 'safe' | 'suspicious' | 'dangerous';
  riskScore: number;
  headline: string;
  summary: string;
  impersonatedEntity: string;
  redFlags: string[];
  recommendedAction: string;
  parseFallback: boolean;
}

export function normalizeContactForHashing(contact: string): string {
  const trimmed = contact.trim().toLowerCase();
  const compactPhone = trimmed.replace(/[\s-]/g, '');
  if (IRAN_PHONE_REGEX.test(compactPhone)) {
    const digits = compactPhone.replace(/^(?:\+98|0098|0)/, '');
    return `+98${digits}`;
  }
  return trimmed;
}

export function parseGeminiAnalysisResponse(rawText: string): NormalizedCloudAnalysis {
  const trimmed = rawText.trim();
  const fallback: NormalizedCloudAnalysis = {
    source: 'cloud-ai',
    verdict: 'suspicious',
    riskScore: 55,
    headline: 'پاسخ تحلیل ابری با احتیاط ارزیابی شد',
    summary:
      'خروجی ساختاریافته تحلیل ابری کامل نبود؛ لطفاً به نتیجه موتور محلی توجه کنید و از کلیک روی لینک ناشناس خودداری نمایید.',
    impersonatedEntity: 'ندارد',
    redFlags: ['عدم امکان دریافت ساختار کامل از تحلیل ابری'],
    recommendedAction:
      'روی لینک‌های ناشناس کلیک نکنید و در صورت تردید از طریق درگاه رسمی بانک بررسی کنید.',
    parseFallback: true,
  };

  if (!trimmed) {
    return fallback;
  }

  try {
    const cleaned = trimmed.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '');
    const jsonValue: unknown = JSON.parse(cleaned);
    const parsed = cloudAnalysisOutputSchema.safeParse(jsonValue);
    if (!parsed.success) {
      return fallback;
    }
    return {
      source: 'cloud-ai',
      verdict: parsed.data.verdict,
      riskScore: Math.max(0, Math.min(100, Math.round(parsed.data.riskScore))),
      headline: parsed.data.headline,
      summary: parsed.data.summary,
      impersonatedEntity: parsed.data.impersonatedEntity || 'ندارد',
      redFlags: parsed.data.redFlags.slice(0, 5),
      recommendedAction: parsed.data.recommendedAction,
      parseFallback: false,
    };
  } catch {
    return fallback;
  }
}
