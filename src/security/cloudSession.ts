/**
 * In-memory short-lived HMAC session token client for /api/analyze-threat.
 * Held exclusively in JS memory (never written to localStorage or sessionStorage).
 */
interface CachedSession {
  token: string;
  expiresAtMs: number;
}

let cachedSession: CachedSession | null = null;

export function clearCachedClientSession(): void {
  cachedSession = null;
}

export async function getClientSessionToken(forceRefresh = false): Promise<string> {
  const now = Date.now();
  if (!forceRefresh && cachedSession && cachedSession.expiresAtMs - now > 15_000) {
    return cachedSession.token;
  }

  const res = await fetch('/api/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ clientType: 'web' }),
  });

  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(data.error || 'امکان دریافت نشست موقت تحلیل ابری فراهم نشد.');
  }

  const data = (await res.json()) as { token?: string; expiresAt?: string; ttlSeconds?: number };
  if (!data.token) {
    throw new Error('پاسخ نشست سرور نامعتبر است.');
  }

  const expiresAtMs = data.expiresAt
    ? Date.parse(data.expiresAt)
    : now + (data.ttlSeconds ?? 900) * 1000;

  cachedSession = {
    token: data.token,
    expiresAtMs: Number.isFinite(expiresAtMs) ? expiresAtMs : now + 600_000,
  };

  return cachedSession.token;
}

export async function postAuthenticatedCloudAnalysis(payload: unknown): Promise<Response> {
  const token = await getClientSessionToken(false);
  const firstRes = await fetch('/api/analyze-threat', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Separ-Client': token,
    },
    body: JSON.stringify(payload),
  });

  if (firstRes.status === 401) {
    // Token expired or rotated — refresh once automatically
    const freshToken = await getClientSessionToken(true);
    return fetch('/api/analyze-threat', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Separ-Client': freshToken,
      },
      body: JSON.stringify(payload),
    });
  }

  return firstRes;
}
