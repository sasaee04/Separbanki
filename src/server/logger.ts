/**
 * Structured non-PII server logger.
 * Strictly allowlists safe operational fields so message text, URLs, or contact info can never be logged.
 */
export interface SafeLogFields {
  event: string;
  level?: 'info' | 'warn' | 'error';
  mode?: 'sms' | 'url' | 'apk';
  clientType?: 'web' | 'android' | 'ios';
  plan?: 'free' | 'family' | 'enterprise';
  status?: number;
  code?: string;
  durationMs?: number;
  rulesVersion?: number;
  deleted?: boolean;
}

export function logSafeEvent(fields: SafeLogFields): void {
  const entry = {
    ts: new Date().toISOString(),
    level: fields.level ?? 'info',
    event: fields.event,
    ...(fields.mode ? { mode: fields.mode } : {}),
    ...(fields.clientType ? { clientType: fields.clientType } : {}),
    ...(fields.plan ? { plan: fields.plan } : {}),
    ...(typeof fields.status === 'number' ? { status: fields.status } : {}),
    ...(fields.code ? { code: fields.code.slice(0, 64) } : {}),
    ...(typeof fields.durationMs === 'number' ? { durationMs: Math.round(fields.durationMs) } : {}),
    ...(typeof fields.rulesVersion === 'number' ? { rulesVersion: fields.rulesVersion } : {}),
    ...(typeof fields.deleted === 'boolean' ? { deleted: fields.deleted } : {}),
  };

  const serialized = JSON.stringify(entry);
  if (entry.level === 'error') {
    console.error(serialized);
  } else if (entry.level === 'warn') {
    console.warn(serialized);
  } else {
    console.log(serialized);
  }
}
