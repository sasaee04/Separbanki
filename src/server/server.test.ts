import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp, type CreateAppOptions } from './app';
import { mintClientToken, type ClientAuthConfig } from './auth';
import { loadSignedRulesArtifact, verifyDetachedEd25519Signature } from './rulesService';
import { escapeCsvCell, formatWaitlistCsv, ServerStore } from './storage';

interface TestServerHandle {
  baseUrl: string;
  store: ServerStore;
  close: () => Promise<void>;
}

const activeHandles: TestServerHandle[] = [];

async function startTestServer(
  opts: Partial<Omit<CreateAppOptions, 'store'>> & {
    dbPath?: string;
    encryptionKeyRaw?: string;
    globalDailyCloudLimit?: number;
    globalMonthlyCloudLimit?: number;
    retentionDays?: number;
  } = {},
): Promise<TestServerHandle> {
  const store = new ServerStore({
    dbPath: opts.dbPath ?? ':memory:',
    encryptionKeyRaw: opts.encryptionKeyRaw ?? 'test-waitlist-encryption-key-32-bytes!',
    isProduction: false,
    retentionDays: opts.retentionDays ?? 180,
    globalDailyCloudLimit: opts.globalDailyCloudLimit ?? 100,
    globalMonthlyCloudLimit: opts.globalMonthlyCloudLimit ?? 1000,
  });

  const app = createApp({
    store,
    isProduction: opts.isProduction ?? false,
    previewEmbed: opts.previewEmbed ?? false,
    hstsEnabled: opts.hstsEnabled ?? true,
    healthDetails: opts.healthDetails ?? false,
    authConfig: opts.authConfig ?? {
      signingSecret: crypto.createHash('sha256').update('test-signing-secret').digest(),
      tokenTtlSeconds: 600,
      powDifficultyBits: 0,
    },
    rateLimitPerMin: opts.rateLimitPerMin ?? 50,
    tokenLimitPerMin: opts.tokenLimitPerMin ?? 50,
    dailyCloudLimit: opts.dailyCloudLimit ?? 100,
    nowProvider: opts.nowProvider,
    cloudAnalyzer:
      opts.cloudAnalyzer ??
      (async () => ({
        source: 'cloud-ai',
        verdict: 'dangerous',
        riskScore: 92,
        headline: 'لینک جعلی شاپرک',
        summary: 'نشانه فیشینگ شناسایی شد.',
        impersonatedEntity: 'شاپرک',
        redFlags: ['پسوند .xyz'],
        recommendedAction: 'روی لینک کلیک نکنید.',
        parseFallback: false,
      })),
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as AddressInfo;
  const handle: TestServerHandle = {
    baseUrl: `http://127.0.0.1:${address.port}`,
    store,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
    },
  };
  activeHandles.push(handle);
  return handle;
}

afterEach(async () => {
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) await handle.close();
  }
});

describe('API session authentication, per-token limits, and global cost caps', () => {
  it('rejects missing, forged, and expired X-Separ-Client tokens and accepts valid tokens', async () => {
    let nowMs = Date.UTC(2026, 11, 4, 10, 0, 0);
    const authConfig: ClientAuthConfig = {
      signingSecret: crypto.createHash('sha256').update('fixed-secret').digest(),
      tokenTtlSeconds: 300,
      powDifficultyBits: 0,
    };

    const srv = await startTestServer({
      authConfig,
      nowProvider: () => nowMs,
    });

    const validBody = {
      mode: 'url',
      content: 'https://shaparak-ir.xyz/pay',
      consentConfirmed: true,
    };

    // Missing token -> 401
    const noTokenRes = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(validBody),
    });
    expect(noTokenRes.status).toBe(401);

    // Forged token -> 401
    const forgedRes = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Separ-Client': 'v1.eyJqdGkiOiJmb3JnZWQifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      },
      body: JSON.stringify(validBody),
    });
    expect(forgedRes.status).toBe(401);

    // Mint valid session via /api/session -> 200
    const sessionRes = await fetch(`${srv.baseUrl}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clientType: 'web' }),
    });
    expect(sessionRes.status).toBe(200);
    const sessionData = (await sessionRes.json()) as { token: string };
    expect(sessionData.token.startsWith('v1.')).toBe(true);

    // Valid token -> 200
    const okRes = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Separ-Client': sessionData.token,
      },
      body: JSON.stringify(validBody),
    });
    expect(okRes.status).toBe(200);

    // Advance clock past TTL -> expired token -> 401
    nowMs += 301 * 1000;
    const expiredRes = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Separ-Client': sessionData.token,
      },
      body: JSON.stringify(validBody),
    });
    expect(expiredRes.status).toBe(401);
    const expiredBody = (await expiredRes.json()) as { code?: string };
    expect(expiredBody.code).toBe('AUTH_EXPIRED');
  });

  it('enforces per-token rate limit and global daily & monthly cost caps', async () => {
    let nowMs = Date.UTC(2026, 11, 4, 12, 0, 0);
    const authConfig: ClientAuthConfig = {
      signingSecret: crypto.createHash('sha256').update('cap-secret').digest(),
      tokenTtlSeconds: 3600,
      powDifficultyBits: 0,
    };

    const srv = await startTestServer({
      authConfig,
      tokenLimitPerMin: 2,
      globalDailyCloudLimit: 2,
      globalMonthlyCloudLimit: 3,
      nowProvider: () => nowMs,
    });

    const token1 = mintClientToken(authConfig, 'web', nowMs).token;
    const body = JSON.stringify({
      mode: 'url',
      content: 'https://shaparak-ir.xyz/pay',
      consentConfirmed: true,
    });

    // Call 1 & 2 succeed
    const r1 = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Separ-Client': token1 },
      body,
    });
    expect(r1.status).toBe(200);

    const r2 = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Separ-Client': token1 },
      body,
    });
    expect(r2.status).toBe(200);

    // Call 3 on same token hits per-token limit (429)
    const r3SameToken = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Separ-Client': token1 },
      body,
    });
    expect(r3SameToken.status).toBe(429);

    // Call 3 on fresh token hits GLOBAL_DAILY_CAP (429)
    const token2 = mintClientToken(authConfig, 'web', nowMs).token;
    const r3FreshToken = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Separ-Client': token2 },
      body,
    });
    expect(r3FreshToken.status).toBe(429);
    const dailyErr = (await r3FreshToken.json()) as { code?: string; error?: string };
    expect(dailyErr.code).toBe('GLOBAL_DAILY_CAP');
    expect(dailyErr.error).toContain('تحلیل محلی');

    // Next day: 1 call allowed, then 4th call in month hits GLOBAL_MONTHLY_CAP
    nowMs += 24 * 60 * 60 * 1000;
    const token3 = mintClientToken(authConfig, 'web', nowMs).token;
    const nextDayOk = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Separ-Client': token3 },
      body,
    });
    expect(nextDayOk.status).toBe(200);

    const monthlyCapRes = await fetch(`${srv.baseUrl}/api/analyze-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Separ-Client': token3 },
      body,
    });
    expect(monthlyCapRes.status).toBe(429);
    const monthlyErr = (await monthlyCapRes.json()) as { code?: string };
    expect(monthlyErr.code).toBe('GLOBAL_MONTHLY_CAP');
  });
});

describe('Encrypted SQLite waitlist, retention, deletion, and CSV export', () => {
  it('fails closed in production if WAITLIST_ENC_KEY is missing', () => {
    expect(
      () =>
        new ServerStore({
          dbPath: ':memory:',
          encryptionKeyRaw: '',
          isProduction: true,
          retentionDays: 180,
          globalDailyCloudLimit: 100,
          globalMonthlyCloudLimit: 1000,
        }),
    ).toThrow(/WAITLIST_ENC_KEY_REQUIRED_IN_PRODUCTION/);
  });

  it('encrypts contacts at rest, deduplicates by salted hash, and supports delete-my-data', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'separ-wl-'));
    const dbPath = path.join(tmpDir, 'test.sqlite');

    try {
      const srv = await startTestServer({
        dbPath,
        encryptionKeyRaw: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      });

      const register1 = await fetch(`${srv.baseUrl}/api/waitlist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: 'family', contact: '09123456789' }),
      });
      expect(register1.status).toBe(201);

      // Register equivalent +98 format -> deduplicated, count stays 1
      const register2 = await fetch(`${srv.baseUrl}/api/waitlist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: 'enterprise', contact: '+989123456789' }),
      });
      expect(register2.status).toBe(201);
      const reg2Body = (await register2.json()) as { deduplicated?: boolean };
      expect(reg2Body.deduplicated).toBe(true);
      expect(srv.store.getWaitlistCount()).toBe(1);

      // Inspect raw SQLite bytes to ensure plaintext phone is NEVER stored
      const rawDb = new DatabaseSync(dbPath, { readOnly: true });
      const rawRow = rawDb
        .prepare('SELECT contact_ciphertext, contact_hash, plan FROM waitlist_entries')
        .get() as { contact_ciphertext: string; contact_hash: string; plan: string };
      rawDb.close();
      expect(rawRow.contact_ciphertext.startsWith('v1:')).toBe(true);
      expect(rawRow.contact_ciphertext).not.toContain('9123456789');
      expect(rawRow.contact_hash).not.toContain('9123456789');
      expect(rawRow.plan).toBe('enterprise');

      // Export decrypts properly and escapes CSV formula characters
      const exported = srv.store.exportWaitlistEntries();
      expect(exported).toHaveLength(1);
      expect(exported[0].contact).toBe('+989123456789');
      expect(escapeCsvCell('=SUM(A1)')).toBe("'=SUM(A1)");
      expect(formatWaitlistCsv(exported)).toContain("'+989123456789");

      // Delete without confirmDelete -> 400
      const badDelete = await fetch(`${srv.baseUrl}/api/waitlist/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contact: '09123456789', confirmDelete: false }),
      });
      expect(badDelete.status).toBe(400);

      // Delete with confirmDelete: true -> 200 & removed
      const okDelete = await fetch(`${srv.baseUrl}/api/waitlist/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contact: '09123456789', confirmDelete: true }),
      });
      expect(okDelete.status).toBe(200);
      const delBody = (await okDelete.json()) as { deleted?: boolean };
      expect(delBody.deleted).toBe(true);
      expect(srv.store.getWaitlistCount()).toBe(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('Production security headers, /api/rules Ed25519 signature, and /api/health', () => {
  it('enforces strict CSP, DENY frameguard, Permissions-Policy, Referrer-Policy, and HSTS in production', async () => {
    const srv = await startTestServer({
      isProduction: true,
      previewEmbed: false,
      hstsEnabled: true,
    });

    const res = await fetch(`${srv.baseUrl}/api/health`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    expect(res.status).toBe(200);

    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
    expect(res.headers.get('permissions-policy')).toContain('camera=()');
    expect(res.headers.get('strict-transport-security')).toContain('max-age=31536000');

    const csp = res.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'self'");
    expect(csp).toContain('upgrade-insecure-requests');
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/);

    // Health details hidden by default
    const body = (await res.json()) as { details?: unknown };
    expect(body.details).toBeUndefined();
  });

  it('allows framing when PREVIEW_EMBED=true and exposes non-sensitive counters only when HEALTH_DETAILS=true', async () => {
    const srv = await startTestServer({
      isProduction: true,
      previewEmbed: true,
      healthDetails: true,
    });

    const res = await fetch(`${srv.baseUrl}/api/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get('x-frame-options')).toBeNull();
    const body = (await res.json()) as {
      details?: { cloudUsage?: { dayLimit?: number }; waitlistCount?: number };
    };
    expect(body.details?.cloudUsage?.dayLimit).toBe(100);
    expect(body.details?.waitlistCount).toBe(0);
  });

  it('serves signed /api/rules with ETag, Cache-Control, Ed25519 verification, and 304 Not Modified', async () => {
    const srv = await startTestServer();
    const artifact = loadSignedRulesArtifact();

    const res1 = await fetch(`${srv.baseUrl}/api/rules`);
    expect(res1.status).toBe(200);
    const etag = res1.headers.get('etag');
    const sig = res1.headers.get('x-separ-rules-signature') ?? '';
    const cacheControl = res1.headers.get('cache-control') ?? '';
    expect(etag).toBeTruthy();
    expect(cacheControl).toContain('max-age=');
    expect(sig.length).toBeGreaterThan(20);

    const rawText = await res1.text();
    expect(verifyDetachedEd25519Signature(rawText, sig, artifact.publicKeyPem)).toBe(true);

    const res304 = await fetch(`${srv.baseUrl}/api/rules`, {
      headers: { 'If-None-Match': etag ?? '' },
    });
    expect(res304.status).toBe(304);
  });
});
