import { describe, expect, it } from 'vitest';
import { isValidIranianNationalCode, redactPersonalData, toLatinDigits } from './redact';

describe('Client-side PII redaction (redact.ts)', () => {
  it('normalizes Persian and Arabic digits to Latin digits', () => {
    expect(toLatinDigits('۰۹۱۲۳۴۵۶۷۸۹')).toBe('09123456789');
    expect(toLatinDigits('١٢٣٤٥٦')).toBe('123456');
  });

  it('validates Iranian national codes accurately', () => {
    // 0079028748 -> valid checksum example
    expect(isValidIranianNationalCode('0079028748')).toBe(true);
    expect(isValidIranianNationalCode('1111111111')).toBe(false);
    expect(isValidIranianNationalCode('1234567890')).toBe(false);
  });

  it('redacts 16-digit card numbers, IBAN/Sheba, phones, national codes, OTPs, amounts, and names while keeping URLs intact', () => {
    const raw =
      'جناب آقای علی رضایی، کارت ۶۰۳۷-۹۹۱۸-۱۲۳۴-۵۶۷۸ و شبا IR062960000000100324200001 با کد ملی 0079028748 و تلفن 09123456789. رمز پویا: 482915 مبلغ 2,500,000 ریال. بررسی در https://shaparak-ir.xyz/pay/12345678';

    const result = redactPersonalData(raw, '09381249011');

    expect(result.redactedText).not.toContain('علی رضایی');
    expect(result.redactedText).not.toContain('6037');
    expect(result.redactedText).not.toContain('IR062960000000100324200001');
    expect(result.redactedText).not.toContain('0079028748');
    expect(result.redactedText).not.toContain('09123456789');
    expect(result.redactedText).not.toContain('482915');
    expect(result.redactedText).not.toContain('2,500,000');

    // Links/domains MUST remain intact for phishing inspection
    expect(result.redactedText).toContain('https://shaparak-ir.xyz/pay/12345678');

    // Personal mobile sender is redacted
    expect(result.redactedSender).toBe('[شماره-موبایل-شخصی]');

    expect(result.summary.cards).toBe(1);
    expect(result.summary.ibans).toBe(1);
    expect(result.summary.nationalCodes).toBe(1);
    expect(result.summary.otps).toBe(1);
    expect(result.summary.amounts).toBe(1);
    expect(result.summary.names).toBe(1);
    expect(result.summary.phones).toBeGreaterThanOrEqual(2);
    expect(result.summary.totalRedactions).toBeGreaterThanOrEqual(8);
  });

  it('preserves bank shortcodes and brand names in sender field', () => {
    const result = redactPersonalData('پیامک اطلاع‌رسانی بدون اطلاعات حساس', 'BankMellat');
    expect(result.redactedSender).toBe('BankMellat');
    expect(result.summary.totalRedactions).toBe(0);
  });

  it('redacts landline phones and Persian-digit amounts in Toman', () => {
    const result = redactPersonalData(
      'برای پرداخت ۲,۰۰۰ تومان هزینه پست با شماره ۰۲۱۸۸۷۷۶۶۵۵ تماس نگیرید و به https://post-ir-pay.xyz بروید.',
      '',
    );
    expect(result.redactedText).toContain('[مبلغ-حذف-شد]');
    expect(result.redactedText).toContain('[شماره-تلفن-حذف-شد]');
    expect(result.redactedText).toContain('https://post-ir-pay.xyz');
  });
});
