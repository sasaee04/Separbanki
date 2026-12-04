import { describe, expect, it } from 'vitest';
import {
  analyzeThreatSchema,
  parseGeminiAnalysisResponse,
  waitlistSchema,
} from './validation';

describe('Server request & Gemini response validation (validation.ts)', () => {
  it('accepts valid SMS, URL, and APK payloads with consentConfirmed: true', () => {
    const sms = analyzeThreatSchema.safeParse({
      mode: 'sms',
      content: 'ابلاغیه جعلی ثنا: https://adliran-sana.top',
      sender: '[شماره-موبایل-شخصی]',
      channel: 'پیامک',
      consentConfirmed: true,
    });
    expect(sms.success).toBe(true);

    const url = analyzeThreatSchema.safeParse({
      mode: 'url',
      content: 'https://shaparak-ir.xyz/pay',
      consentConfirmed: true,
    });
    expect(url.success).toBe(true);

    const apk = analyzeThreatSchema.safeParse({
      mode: 'apk',
      apkName: 'yarane.apk',
      packageName: 'com.fake.yarane',
      permissions: ['READ_SMS', 'INTERNET'],
      sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      consentConfirmed: true,
    });
    expect(apk.success).toBe(true);
  });

  it('rejects missing consentConfirmed, unknown fields, oversized content, excess permissions, and invalid sha256', () => {
    expect(
      analyzeThreatSchema.safeParse({
        mode: 'url',
        content: 'https://example.com',
        consentConfirmed: false,
      }).success,
    ).toBe(false);

    expect(
      analyzeThreatSchema.safeParse({
        mode: 'url',
        content: 'https://example.com',
        consentConfirmed: true,
        unexpectedField: 'hack',
      }).success,
    ).toBe(false);

    expect(
      analyzeThreatSchema.safeParse({
        mode: 'sms',
        content: 'a'.repeat(2005),
        consentConfirmed: true,
      }).success,
    ).toBe(false);

    expect(
      analyzeThreatSchema.safeParse({
        mode: 'apk',
        apkName: 'app.apk',
        permissions: Array.from({ length: 26 }, (_, i) => `PERM_${i}`),
        consentConfirmed: true,
      }).success,
    ).toBe(false);

    expect(
      analyzeThreatSchema.safeParse({
        mode: 'apk',
        apkName: 'app.apk',
        sha256: 'not-a-valid-sha256',
        consentConfirmed: true,
      }).success,
    ).toBe(false);
  });

  it('validates waitlist email or Iranian mobile phone strictly', () => {
    expect(waitlistSchema.safeParse({ plan: 'family', contact: 'user@example.com' }).success).toBe(
      true,
    );
    expect(waitlistSchema.safeParse({ plan: 'free', contact: '09123456789' }).success).toBe(true);
    expect(waitlistSchema.safeParse({ plan: 'enterprise', contact: '+989123456789' }).success).toBe(
      true,
    );
    expect(waitlistSchema.safeParse({ plan: 'family', contact: 'not-a-contact' }).success).toBe(
      false,
    );
    expect(waitlistSchema.safeParse({ plan: 'unknown', contact: 'user@example.com' }).success).toBe(
      false,
    );
  });

  it('parses valid Gemini JSON (including fenced blocks) and safely falls back on malformed JSON', () => {
    const validRaw = `\`\`\`json
    {
      "verdict": "dangerous",
      "riskScore": 94.6,
      "headline": "لینک جعلی شاپرک",
      "summary": "دامنه با پسوند .xyz تقلید از شاپرک است.",
      "impersonatedEntity": "شاپرک",
      "redFlags": ["پسوند غیرایرانی .xyz", "تشابه اسمی"],
      "recommendedAction": "صفحه را ببندید و اطلاعات کارت وارد نکنید."
    }
    \`\`\``;

    const ok = parseGeminiAnalysisResponse(validRaw);
    expect(ok.parseFallback).toBe(false);
    expect(ok.verdict).toBe('dangerous');
    expect(ok.riskScore).toBe(95);
    expect(ok.redFlags).toHaveLength(2);

    const malformed = parseGeminiAnalysisResponse('not valid json {');
    expect(malformed.parseFallback).toBe(true);
    expect(malformed.verdict).toBe('suspicious');
    expect(malformed.recommendedAction.length).toBeGreaterThan(5);
  });
});
