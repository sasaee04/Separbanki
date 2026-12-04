import {
  BUNDLED_RULES,
  getActiveRules,
  type BrandKeywordRule,
  type TrustedDomainRule,
} from '../security/rulesLoader';

export type TrustedDomainEntry = TrustedDomainRule;
export type BrandKeywordEntry = BrandKeywordRule;

/**
 * فهرست دامنه‌های رسمی و کلیدواژه‌های برند از فایل مشترک shared/rules/rules.v1.json بارگذاری می‌شود
 * تا هر سه پلتفرم وب، اندروید و iOS از یک منبع واحد تغذیه شوند.
 */
export const OFFICIAL_TRUSTED_DOMAINS: ReadonlyArray<TrustedDomainEntry> =
  BUNDLED_RULES.trustedDomains;

export const BRAND_KEYWORDS: ReadonlyArray<BrandKeywordEntry> = BUNDLED_RULES.brandKeywords;

export function getOfficialTrustedDomains(): ReadonlyArray<TrustedDomainEntry> {
  return getActiveRules().bundle.trustedDomains;
}

export function getBrandKeywords(): ReadonlyArray<BrandKeywordEntry> {
  return getActiveRules().bundle.brandKeywords;
}
