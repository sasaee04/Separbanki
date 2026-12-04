import bundledRulesJson from '../../shared/rules/rules.v1.json';
import bundledPublicKeyPem from '../../shared/rules/rules.pub.pem?raw';

export interface TrustedDomainRule {
  domain: string;
  entity: string;
  category: 'payment' | 'bank' | 'neobank' | 'government' | 'commerce';
}

export interface BrandKeywordRule {
  keyword: string;
  entity: string;
  official: string;
}

export interface CoreTypoTargetRule {
  label: string;
  entity: string;
  official: string;
}

export interface UrgencyPatternRule {
  id: string;
  pattern: string;
  caseInsensitive: boolean;
  label: string;
  detail: string;
  weight: number;
}

export interface ApkPermissionWeightRule {
  titleFa: string;
  riskWeight: number;
  reason: string;
  critical: boolean;
}

export interface ThreatRulesBundle {
  schemaVersion: 1;
  version: number;
  updatedAt: string;
  trustedDomains: TrustedDomainRule[];
  brandKeywords: BrandKeywordRule[];
  coreTypoTargets: CoreTypoTargetRule[];
  suspiciousTlds: string[];
  shorteners: string[];
  urgencyPatterns: UrgencyPatternRule[];
  apkPermissionWeights: Record<string, ApkPermissionWeightRule>;
  apkBaitRegex: string;
}

export interface CompiledThreatRules {
  bundle: ThreatRulesBundle;
  urgencyRegexes: Array<UrgencyPatternRule & { regex: RegExp }>;
  apkBaitRegex: RegExp;
}

const RULES_STORAGE_KEY = 'separ_banki_signed_rules_v1';
const RULES_ETAG_KEY = 'separ_banki_rules_etag_v1';
const RULES_LAST_FETCH_KEY = 'separ_banki_rules_last_fetch_v1';

export function validateRulesBundle(candidate: unknown): candidate is ThreatRulesBundle {
  if (!candidate || typeof candidate !== 'object') return false;
  const obj = candidate as Record<string, unknown>;
  if (obj.schemaVersion !== 1) return false;
  if (typeof obj.version !== 'number' || !Number.isInteger(obj.version) || obj.version < 1) {
    return false;
  }
  if (typeof obj.updatedAt !== 'string' || !obj.updatedAt) return false;
  if (!Array.isArray(obj.trustedDomains) || obj.trustedDomains.length === 0) return false;
  if (!Array.isArray(obj.brandKeywords) || obj.brandKeywords.length === 0) return false;
  if (!Array.isArray(obj.coreTypoTargets) || obj.coreTypoTargets.length === 0) return false;
  if (!Array.isArray(obj.suspiciousTlds) || obj.suspiciousTlds.length === 0) return false;
  if (!Array.isArray(obj.shorteners) || obj.shorteners.length === 0) return false;
  if (!Array.isArray(obj.urgencyPatterns) || obj.urgencyPatterns.length === 0) return false;
  if (typeof obj.apkBaitRegex !== 'string' || !obj.apkBaitRegex) return false;
  if (!obj.apkPermissionWeights || typeof obj.apkPermissionWeights !== 'object') return false;

  // Ensure every regex compiles cleanly so untrusted updates cannot break runtime
  try {
    new RegExp(obj.apkBaitRegex);
    for (const p of obj.urgencyPatterns) {
      if (!p || typeof p !== 'object') return false;
      const item = p as Record<string, unknown>;
      if (
        typeof item.id !== 'string' ||
        typeof item.pattern !== 'string' ||
        typeof item.label !== 'string' ||
        typeof item.detail !== 'string' ||
        typeof item.weight !== 'number'
      ) {
        return false;
      }
      new RegExp(item.pattern, item.caseInsensitive ? 'i' : undefined);
    }
  } catch {
    return false;
  }

  return true;
}

export function compileRulesBundle(bundle: ThreatRulesBundle): CompiledThreatRules {
  return {
    bundle,
    urgencyRegexes: bundle.urgencyPatterns.map((p) => ({
      ...p,
      regex: new RegExp(p.pattern, p.caseInsensitive ? 'i' : undefined),
    })),
    apkBaitRegex: new RegExp(bundle.apkBaitRegex),
  };
}

export const BUNDLED_RULES: ThreatRulesBundle = bundledRulesJson as ThreatRulesBundle;
export const BUNDLED_RULES_PUBLIC_KEY_PEM: string = bundledPublicKeyPem;

let activeCompiledRules: CompiledThreatRules = compileRulesBundle(BUNDLED_RULES);

export function getActiveRules(): CompiledThreatRules {
  return activeCompiledRules;
}

export function resetActiveRulesToBundled(): void {
  activeCompiledRules = compileRulesBundle(BUNDLED_RULES);
}

/**
 * Applies an already-verified rules bundle only if it passes validation
 * and has a strictly newer (or equal when explicitly allowed) version.
 */
export function applyVerifiedRulesBundle(
  candidate: unknown,
  options?: { allowSameVersion?: boolean },
): boolean {
  if (!validateRulesBundle(candidate)) return false;
  const currentVersion = activeCompiledRules.bundle.version;
  const isNewer = options?.allowSameVersion
    ? candidate.version >= currentVersion
    : candidate.version > currentVersion;
  if (!isNewer) return false;
  activeCompiledRules = compileRulesBundle(candidate);
  return true;
}

function pemToSpkiBytes(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.trim();
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Verifies a detached Ed25519 signature over the exact raw UTF-8 JSON bytes of rules.v1.json.
 * Fails closed (returns false) if Web Crypto Ed25519 is unavailable or signature is invalid.
 */
export async function verifyRulesSignatureWeb(
  rawRulesText: string,
  signatureBase64: string,
  publicKeyPem: string = BUNDLED_RULES_PUBLIC_KEY_PEM,
): Promise<boolean> {
  try {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return false;
    const spki = pemToSpkiBytes(publicKeyPem);
    const sigBytes = base64ToBytes(signatureBase64);
    const dataBytes = new TextEncoder().encode(rawRulesText);
    const key = await subtle.importKey(
      'spki',
      spki.buffer as ArrayBuffer,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    return await subtle.verify(
      { name: 'Ed25519' },
      key,
      sigBytes.buffer as ArrayBuffer,
      dataBytes.buffer as ArrayBuffer,
    );
  } catch {
    return false;
  }
}

export interface RulesRefreshStatus {
  updated: boolean;
  version: number;
  source: 'bundled' | 'cached' | 'remote';
  reason?: string;
}

/**
 * Non-blocking background rule update from GET /api/rules.
 * Verifies Ed25519 signature and monotonic version; falls back cleanly to bundled rules on any error.
 */
export async function refreshRulesInBackground(options?: {
  minIntervalMs?: number;
  force?: boolean;
  endpoint?: string;
}): Promise<RulesRefreshStatus> {
  const minIntervalMs = options?.minIntervalMs ?? 6 * 60 * 60 * 1000; // 6 hours default
  const endpoint = options?.endpoint ?? '/api/rules';
  const storage = typeof window !== 'undefined' ? window.localStorage : null;

  // Hydrate cached signed rules first if newer than bundled
  if (storage) {
    try {
      const cachedRaw = storage.getItem(RULES_STORAGE_KEY);
      if (cachedRaw) {
        const cached = JSON.parse(cachedRaw) as { rawText?: string; signature?: string };
        if (cached.rawText && cached.signature) {
          const valid = await verifyRulesSignatureWeb(cached.rawText, cached.signature);
          if (valid) {
            applyVerifiedRulesBundle(JSON.parse(cached.rawText));
          }
        }
      }
    } catch {
      // Ignore corrupt cache and stay on bundled rules
    }
  }

  if (!options?.force && storage) {
    const lastFetch = Number(storage.getItem(RULES_LAST_FETCH_KEY) || '0');
    if (Date.now() - lastFetch < minIntervalMs) {
      return {
        updated: false,
        version: activeCompiledRules.bundle.version,
        source: activeCompiledRules.bundle.version > BUNDLED_RULES.version ? 'cached' : 'bundled',
        reason: 'throttled',
      };
    }
  }

  try {
    const headers: Record<string, string> = {};
    const savedEtag = storage?.getItem(RULES_ETAG_KEY);
    if (savedEtag) {
      headers['If-None-Match'] = savedEtag;
    }

    const res = await fetch(endpoint, { method: 'GET', headers });
    storage?.setItem(RULES_LAST_FETCH_KEY, String(Date.now()));

    if (res.status === 304) {
      return {
        updated: false,
        version: activeCompiledRules.bundle.version,
        source: activeCompiledRules.bundle.version > BUNDLED_RULES.version ? 'cached' : 'bundled',
        reason: 'not-modified',
      };
    }

    if (!res.ok) {
      return {
        updated: false,
        version: activeCompiledRules.bundle.version,
        source: 'bundled',
        reason: `http-${res.status}`,
      };
    }

    const signature = res.headers.get('X-Separ-Rules-Signature')?.trim() || '';
    const rawText = await res.text();
    if (!signature || !rawText) {
      return {
        updated: false,
        version: activeCompiledRules.bundle.version,
        source: 'bundled',
        reason: 'missing-signature',
      };
    }

    const verified = await verifyRulesSignatureWeb(rawText, signature);
    if (!verified) {
      return {
        updated: false,
        version: activeCompiledRules.bundle.version,
        source: 'bundled',
        reason: 'invalid-signature',
      };
    }

    const parsed: unknown = JSON.parse(rawText);
    const applied = applyVerifiedRulesBundle(parsed);
    const etag = res.headers.get('ETag');
    if (applied && storage) {
      storage.setItem(RULES_STORAGE_KEY, JSON.stringify({ rawText, signature }));
    }
    if (etag && storage) {
      storage.setItem(RULES_ETAG_KEY, etag);
    }

    return {
      updated: applied,
      version: activeCompiledRules.bundle.version,
      source: applied ? 'remote' : 'bundled',
      reason: applied ? 'updated' : 'not-newer',
    };
  } catch {
    return {
      updated: false,
      version: activeCompiledRules.bundle.version,
      source: 'bundled',
      reason: 'network-error',
    };
  }
}
