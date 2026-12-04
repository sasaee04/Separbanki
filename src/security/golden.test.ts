import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import goldenCasesData from '../../shared/rules/golden-cases.json';
import { analyzeApkLocally, analyzeSmsLocally, analyzeUrlLocally } from './analyzer';
import {
  applyVerifiedRulesBundle,
  BUNDLED_RULES,
  getActiveRules,
  resetActiveRulesToBundled,
  validateRulesBundle,
  verifyRulesSignatureWeb,
} from './rulesLoader';

interface GoldenCase {
  id: string;
  mode: 'url' | 'sms' | 'apk';
  url?: string;
  sender?: string;
  message?: string;
  appName?: string;
  packageName?: string;
  permissions?: string[];
  expectedVerdicts: string[];
  minScore: number;
  maxScore: number;
}

describe('Cross-platform golden cases (shared/rules/golden-cases.json)', () => {
  const cases = goldenCasesData.cases as GoldenCase[];

  it('validates the bundled rules.v1.json bundle and detached Ed25519 signature', async () => {
    expect(validateRulesBundle(BUNDLED_RULES)).toBe(true);
    const rulesPath = path.resolve(process.cwd(), 'shared/rules/rules.v1.json');
    const sigPath = path.resolve(process.cwd(), 'shared/rules/rules.v1.sig');
    const rawRules = fs.readFileSync(rulesPath, 'utf-8');
    const sig = fs.readFileSync(sigPath, 'utf-8').trim();
    const ok = await verifyRulesSignatureWeb(rawRules, sig);
    expect(ok).toBe(true);

    const tampered = await verifyRulesSignatureWeb(`${rawRules} `, sig);
    expect(tampered).toBe(false);
  });

  it('enforces monotonically increasing rule versions', () => {
    resetActiveRulesToBundled();
    const sameVersionApplied = applyVerifiedRulesBundle({
      ...BUNDLED_RULES,
      version: BUNDLED_RULES.version,
    });
    expect(sameVersionApplied).toBe(false);

    const newerApplied = applyVerifiedRulesBundle({
      ...BUNDLED_RULES,
      version: BUNDLED_RULES.version + 1,
    });
    expect(newerApplied).toBe(true);
    expect(getActiveRules().bundle.version).toBe(BUNDLED_RULES.version + 1);

    const downgradeApplied = applyVerifiedRulesBundle({
      ...BUNDLED_RULES,
      version: BUNDLED_RULES.version,
    });
    expect(downgradeApplied).toBe(false);
    resetActiveRulesToBundled();
  });

  for (const tc of cases) {
    it(`golden case [${tc.id}] matches expected verdict and score range`, () => {
      const result =
        tc.mode === 'url'
          ? analyzeUrlLocally(tc.url ?? '')
          : tc.mode === 'sms'
            ? analyzeSmsLocally(tc.message ?? '', tc.sender ?? '')
            : analyzeApkLocally(tc.appName ?? '', tc.packageName ?? '', tc.permissions ?? []);

      expect(tc.expectedVerdicts).toContain(result.verdict);
      expect(result.riskScore).toBeGreaterThanOrEqual(tc.minScore);
      expect(result.riskScore).toBeLessThanOrEqual(tc.maxScore);
    });
  }
});
