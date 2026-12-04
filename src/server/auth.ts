import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export const CLIENT_TOKEN_HEADER = 'x-separ-client';
export const MOBILE_APP_KEY_HEADER = 'x-separ-app-key';

export interface ClientTokenPayload {
  /** Unique token ID used for per-token rate limiting */
  jti: string;
  /** Client platform */
  client: 'web' | 'android' | 'ios';
  /** Issued at (unix seconds) */
  iat: number;
  /** Expiry (unix seconds) */
  exp: number;
}

export interface ClientAuthConfig {
  signingSecret: Buffer;
  tokenTtlSeconds: number;
  /**
   * Optional shared app key for native mobile builds.
   * NOTE: A secret bundled inside an APK/IPA is NOT a true cryptographic secret —
   * it can be extracted by reverse engineering and serves only as a lightweight speed bump.
   */
  mobileAppSecret?: string;
  /** Optional leading-zero-bit count for lightweight SHA-256 Proof-of-Work on POST /api/session (0 = disabled). */
  powDifficultyBits: number;
}

export function resolveClientAuthConfig(env: NodeJS.ProcessEnv = process.env): ClientAuthConfig {
  const configuredSecret = env.SESSION_SIGNING_SECRET?.trim();
  const signingSecret = configuredSecret
    ? crypto.createHash('sha256').update(configuredSecret, 'utf-8').digest()
    : crypto.randomBytes(32);

  const ttl = Math.max(60, Math.min(86400, Number(env.SESSION_TOKEN_TTL_SECONDS) || 900));
  const powBits = Math.max(0, Math.min(20, Number(env.SESSION_POW_DIFFICULTY) || 0));

  return {
    signingSecret,
    tokenTtlSeconds: ttl,
    mobileAppSecret: env.MOBILE_APP_SECRET?.trim() || undefined,
    powDifficultyBits: powBits,
  };
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64url');
}

function base64UrlDecode(str: string): Buffer | null {
  try {
    return Buffer.from(str, 'base64url');
  } catch {
    return null;
  }
}

export function mintClientToken(
  config: ClientAuthConfig,
  client: 'web' | 'android' | 'ios' = 'web',
  nowMs: number = Date.now(),
): { token: string; expiresAt: string; ttlSeconds: number; payload: ClientTokenPayload } {
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + config.tokenTtlSeconds;
  const payload: ClientTokenPayload = {
    jti: crypto.randomBytes(12).toString('base64url'),
    client,
    iat,
    exp,
  };

  const encodedPayload = base64UrlEncode(Buffer.from(JSON.stringify(payload), 'utf-8'));
  const mac = crypto
    .createHmac('sha256', config.signingSecret)
    .update(encodedPayload)
    .digest();
  const token = `v1.${encodedPayload}.${base64UrlEncode(mac)}`;

  return {
    token,
    expiresAt: new Date(exp * 1000).toISOString(),
    ttlSeconds: config.tokenTtlSeconds,
    payload,
  };
}

export type TokenVerifyResult =
  | { valid: true; payload: ClientTokenPayload }
  | { valid: false; reason: 'missing' | 'malformed' | 'invalid_signature' | 'expired' };

export function verifyClientToken(
  token: string | undefined,
  config: ClientAuthConfig,
  nowMs: number = Date.now(),
): TokenVerifyResult {
  if (!token || !token.trim()) {
    return { valid: false, reason: 'missing' };
  }

  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    return { valid: false, reason: 'malformed' };
  }

  const [, encodedPayload, encodedSig] = parts;
  const providedSig = base64UrlDecode(encodedSig);
  if (!providedSig || providedSig.length !== 32) {
    return { valid: false, reason: 'malformed' };
  }

  const expectedSig = crypto
    .createHmac('sha256', config.signingSecret)
    .update(encodedPayload)
    .digest();

  if (!crypto.timingSafeEqual(providedSig, expectedSig)) {
    return { valid: false, reason: 'invalid_signature' };
  }

  const payloadBuf = base64UrlDecode(encodedPayload);
  if (!payloadBuf) {
    return { valid: false, reason: 'malformed' };
  }

  try {
    const parsed = JSON.parse(payloadBuf.toString('utf-8')) as Partial<ClientTokenPayload>;
    if (
      typeof parsed.jti !== 'string' ||
      !parsed.jti ||
      (parsed.client !== 'web' && parsed.client !== 'android' && parsed.client !== 'ios') ||
      typeof parsed.iat !== 'number' ||
      typeof parsed.exp !== 'number'
    ) {
      return { valid: false, reason: 'malformed' };
    }

    const nowSec = Math.floor(nowMs / 1000);
    if (nowSec >= parsed.exp) {
      return { valid: false, reason: 'expired' };
    }

    return {
      valid: true,
      payload: {
        jti: parsed.jti,
        client: parsed.client,
        iat: parsed.iat,
        exp: parsed.exp,
      },
    };
  } catch {
    return { valid: false, reason: 'malformed' };
  }
}

export function countLeadingZeroBits(buf: Buffer): number {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(byte) - 24;
      break;
    }
  }
  return bits;
}

export function verifyPowSolution(
  challenge: string | undefined,
  nonce: string | undefined,
  difficultyBits: number,
): boolean {
  if (difficultyBits <= 0) return true;
  if (!challenge || !nonce) return false;
  const hash = crypto.createHash('sha256').update(`${challenge}:${nonce}`, 'utf-8').digest();
  return countLeadingZeroBits(hash) >= difficultyBits;
}

export function verifyOptionalMobileSecret(
  providedKey: string | undefined,
  configuredSecret: string | undefined,
): boolean {
  if (!configuredSecret) return true;
  if (!providedKey) return false;
  const a = crypto.createHash('sha256').update(providedKey, 'utf-8').digest();
  const b = crypto.createHash('sha256').update(configuredSecret, 'utf-8').digest();
  return crypto.timingSafeEqual(a, b);
}

export interface AuthenticatedRequest extends Request {
  separClient?: ClientTokenPayload;
}

export function createClientTokenMiddleware(
  config: ClientAuthConfig,
  nowProvider: () => number = () => Date.now(),
) {
  return function requireClientToken(req: Request, res: Response, next: NextFunction): void {
    const headerVal = req.header(CLIENT_TOKEN_HEADER);
    const result = verifyClientToken(headerVal, config, nowProvider());
    if (!result.valid) {
      const message =
        result.reason === 'expired'
          ? 'نشست تحلیل ابری منقضی شده است. لطفاً درخواست را دوباره ارسال کنید.'
          : 'توکن احراز هویت کلاینت نامعتبر یا ناموجود است. ابتدا از /api/session نشست دریافت کنید.';
      res.status(401).json({ error: message, code: `AUTH_${result.reason.toUpperCase()}` });
      return;
    }

    (req as AuthenticatedRequest).separClient = result.payload;
    next();
  };
}
