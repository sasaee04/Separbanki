import { describe, expect, it } from 'vitest';
import {
  analyzeApkLocally,
  analyzeSmsLocally,
  analyzeUrlLocally,
  calculateOverallProtection,
  extractUrlsFromText,
  levenshteinDistance,
  type ShieldLayerState,
} from './analyzer';

describe('Separ Banki local rules engine (analyzer.ts)', () => {
  it('detects fake Shaparak typosquatting URL as dangerous', () => {
    const result = analyzeUrlLocally('https://shaparak-ir.xyz/pay/verify');
    expect(result.verdict).toBe('dangerous');
    expect(result.riskScore).toBeGreaterThanOrEqual(80);
    expect(result.impersonatedEntity).toContain('شاپرک');
    expect(result.localFingerprint.startsWith('local-id:')).toBe(true);
    expect(result.localFingerprint.startsWith('sha256:')).toBe(false);
  });

  it('recognizes official Shaparak, government, bank, and commerce domains as safe', () => {
    expect(analyzeUrlLocally('https://sep.shaparak.ir/OnlinePG/OnlinePG').verdict).toBe('safe');
    expect(analyzeUrlLocally('https://sana.adliran.ir/Sana/Index').verdict).toBe('safe');
    expect(analyzeUrlLocally('https://my.gov.ir/').verdict).toBe('safe');
    expect(analyzeUrlLocally('https://banksepah.ir/').verdict).toBe('safe');
    expect(analyzeUrlLocally('https://www.digikala.com/').verdict).toBe('safe');
  });

  it('detects Levenshtein 1-char typo in shaparak domain', () => {
    expect(levenshteinDistance('shaparok', 'shaparak')).toBe(1);
    const result = analyzeUrlLocally('https://shaparok.top/pay');
    expect(result.verdict).toBe('dangerous');
  });

  it('detects Sana phishing SMS from personal mobile number as dangerous', () => {
    const sms =
      'ابلاغیه قضایی فوری: علیه شما شکواییه ثبت شده است. جهت مشاهده ابلاغیه ثنا ظرف ۲ ساعت وارد لینک شوید: https://adliran-sana.top/view';
    const result = analyzeSmsLocally(sms, '09123456789');
    expect(result.verdict).toBe('dangerous');
    expect(result.riskScore).toBeGreaterThanOrEqual(85);
    expect(result.signals.some((s) => s.code === 'PERSONAL_SENDER_OFFICIAL_CLAIM')).toBe(true);
    expect(result.extractedUrls).toHaveLength(1);
  });

  it('recognizes legitimate bank OTP SMS without links as safe', () => {
    const sms =
      'بانک ملت: رمز پویا: 482915 مبلغ 250,000 ریال. این رمز را در اختیار دیگران قرار ندهید.';
    const result = analyzeSmsLocally(sms, 'BankMellat');
    expect(result.verdict).toBe('safe');
    expect(result.riskScore).toBeLessThanOrEqual(10);
  });

  it('detects disguised Yaraneh APK requesting READ_SMS + INTERNET as dangerous', () => {
    const result = analyzeApkLocally('استعلام یارانه معیشتی.apk', 'com.yarane.helper.fast', [
      'READ_SMS',
      'RECEIVE_SMS',
      'INTERNET',
      'BIND_ACCESSIBILITY_SERVICE',
    ]);
    expect(result.verdict).toBe('dangerous');
    expect(result.riskScore).toBeGreaterThanOrEqual(90);
    expect(result.signals.some((s) => s.code === 'OTP_STEALER_COMBO')).toBe(true);
  });

  it('recognizes clean APK with only camera and internet as safe', () => {
    const result = analyzeApkLocally('کیف پول رسمی', 'ir.official.wallet', ['CAMERA', 'INTERNET']);
    expect(result.verdict).toBe('safe');
    expect(result.riskScore).toBeLessThan(20);
  });

  it('extractUrlsFromText extracts domain links and ignores apk filename', () => {
    const urls = extractUrlsFromText(
      'لطفاً فایل sana.apk را از https://adliran-pay.xyz/a دانلود کنید',
    );
    expect(urls).toEqual(['https://adliran-pay.xyz/a']);
  });

  it('calculateOverallProtection reflects active layers and pending family alerts', () => {
    const baseLayers: ShieldLayerState[] = [
      {
        id: 'sms',
        title: 'پیامک',
        subtitle: '',
        androidMechanism: '',
        availability: 'web-manual',
        availabilityLabel: 'فعال در وب',
        enabled: true,
        blockedCount: 0,
      },
      {
        id: 'link',
        title: 'لینک',
        subtitle: '',
        androidMechanism: '',
        availability: 'web-manual',
        availabilityLabel: 'فعال در وب',
        enabled: true,
        blockedCount: 0,
      },
      {
        id: 'apk',
        title: 'APK',
        subtitle: '',
        androidMechanism: '',
        availability: 'web-manual',
        availabilityLabel: 'فعال در وب',
        enabled: true,
        blockedCount: 0,
      },
      {
        id: 'otp',
        title: 'رمز پویا',
        subtitle: '',
        androidMechanism: '',
        availability: 'coming-soon',
        availabilityLabel: 'به‌زودی',
        enabled: true,
        blockedCount: 0,
      },
    ];

    expect(calculateOverallProtection(baseLayers, 0).verdict).toBe('safe');
    expect(calculateOverallProtection(baseLayers, 1).verdict).toBe('suspicious');

    const threeActive = baseLayers.map((l, i) => (i === 0 ? { ...l, enabled: false } : l));
    expect(calculateOverallProtection(threeActive, 0).verdict).toBe('suspicious');

    const oneActive = baseLayers.map((l, i) => (i > 0 ? { ...l, enabled: false } : l));
    expect(calculateOverallProtection(oneActive, 0).verdict).toBe('dangerous');
  });
});
