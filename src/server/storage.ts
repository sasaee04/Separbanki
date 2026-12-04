import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { normalizeContactForHashing } from './validation.ts';

export interface ServerStorageOptions {
  dbPath: string;
  encryptionKeyRaw?: string;
  isProduction: boolean;
  retentionDays: number;
  globalDailyCloudLimit: number;
  globalMonthlyCloudLimit: number;
}

export interface CloudUsageSnapshot {
  dayKey: string;
  dayCount: number;
  dayLimit: number;
  monthKey: string;
  monthCount: number;
  monthLimit: number;
}

export interface ExportedWaitlistRow {
  id: string;
  plan: string;
  contact: string;
  createdAt: string;
  expiresAt: string;
}

function deriveAes256Key(rawKey: string): Buffer {
  const trimmed = rawKey.trim();
  if (/^[a-fA-F0-9]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  try {
    const b64 = Buffer.from(trimmed, 'base64');
    if (b64.length === 32 && b64.toString('base64') === trimmed) {
      return b64;
    }
  } catch {
    // Fall through to SHA-256 key derivation
  }
  return crypto.createHash('sha256').update(trimmed, 'utf-8').digest();
}

export class ServerStore {
  private readonly db: DatabaseSync;
  private readonly encKey: Buffer;
  private readonly dedupSaltKey: Buffer;
  private readonly retentionDays: number;
  private readonly globalDailyCloudLimit: number;
  private readonly globalMonthlyCloudLimit: number;

  constructor(options: ServerStorageOptions) {
    if (options.dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(options.dbPath));
      fs.mkdirSync(dir, { recursive: true });
    }

    const rawEncKey = options.encryptionKeyRaw?.trim();
    if (!rawEncKey) {
      if (options.isProduction) {
        throw new Error(
          'WAITLIST_ENC_KEY_REQUIRED_IN_PRODUCTION: WAITLIST_ENC_KEY must be configured in production.',
        );
      }
      // Ephemeral in-memory key for local development / unit tests only
      this.encKey = crypto.randomBytes(32);
    } else {
      this.encKey = deriveAes256Key(rawEncKey);
    }

    // Separate domain-separated key for salted contact deduplication hashes
    this.dedupSaltKey = crypto
      .createHmac('sha256', this.encKey)
      .update('separ-banki-waitlist-dedup-v1')
      .digest();

    this.retentionDays = Math.max(1, Math.min(3650, Math.floor(options.retentionDays || 180)));
    this.globalDailyCloudLimit = Math.max(1, Math.floor(options.globalDailyCloudLimit || 500));
    this.globalMonthlyCloudLimit = Math.max(
      this.globalDailyCloudLimit,
      Math.floor(options.globalMonthlyCloudLimit || 10000),
    );

    this.db = new DatabaseSync(options.dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      CREATE TABLE IF NOT EXISTS waitlist_entries (
        id TEXT PRIMARY KEY,
        plan TEXT NOT NULL,
        contact_hash TEXT NOT NULL UNIQUE,
        contact_ciphertext TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_waitlist_expires_at ON waitlist_entries(expires_at);
      CREATE TABLE IF NOT EXISTS cloud_usage_counters (
        period_key TEXT PRIMARY KEY,
        count INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  private hashContact(contact: string): string {
    const normalized = normalizeContactForHashing(contact);
    return crypto.createHmac('sha256', this.dedupSaltKey).update(normalized, 'utf-8').digest('hex');
  }

  private encryptContact(contact: string): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encKey, iv);
    const ciphertext = Buffer.concat([cipher.update(contact.trim(), 'utf-8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `v1:${iv.toString('base64')}:${authTag.toString('base64')}:${ciphertext.toString('base64')}`;
  }

  private decryptContact(encoded: string): string {
    const parts = encoded.split(':');
    if (parts.length !== 4 || parts[0] !== 'v1') {
      throw new Error('INVALID_CIPHERTEXT_FORMAT');
    }
    const iv = Buffer.from(parts[1], 'base64');
    const authTag = Buffer.from(parts[2], 'base64');
    const ciphertext = Buffer.from(parts[3], 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.encKey, iv);
    decipher.setAuthTag(authTag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plain.toString('utf-8');
  }

  pruneExpiredWaitlist(now: Date = new Date()): number {
    const stmt = this.db.prepare('DELETE FROM waitlist_entries WHERE expires_at <= ?');
    const info = stmt.run(now.toISOString());
    return Number(info.changes ?? 0);
  }

  upsertWaitlistEntry(
    plan: 'free' | 'family' | 'enterprise',
    contact: string,
    now: Date = new Date(),
  ): { id: string; deduplicated: boolean; expiresAt: string } {
    this.pruneExpiredWaitlist(now);
    const contactHash = this.hashContact(contact);
    const ciphertext = this.encryptContact(contact);
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + this.retentionDays * 24 * 60 * 60 * 1000).toISOString();

    const existing = this.db
      .prepare('SELECT id FROM waitlist_entries WHERE contact_hash = ?')
      .get(contactHash) as { id: string } | undefined;

    if (existing) {
      this.db
        .prepare(
          'UPDATE waitlist_entries SET plan = ?, contact_ciphertext = ?, expires_at = ? WHERE id = ?',
        )
        .run(plan, ciphertext, expiresAt, existing.id);
      return { id: existing.id, deduplicated: true, expiresAt };
    }

    const id = `wl-${crypto.randomBytes(8).toString('hex')}`;
    this.db
      .prepare(
        'INSERT INTO waitlist_entries (id, plan, contact_hash, contact_ciphertext, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      )
      .run(id, plan, contactHash, ciphertext, createdAt, expiresAt);

    return { id, deduplicated: false, expiresAt };
  }

  deleteWaitlistEntry(contact: string, now: Date = new Date()): { deleted: boolean } {
    this.pruneExpiredWaitlist(now);
    const contactHash = this.hashContact(contact);
    const info = this.db
      .prepare('DELETE FROM waitlist_entries WHERE contact_hash = ?')
      .run(contactHash);
    return { deleted: Number(info.changes ?? 0) > 0 };
  }

  getWaitlistCount(now: Date = new Date()): number {
    this.pruneExpiredWaitlist(now);
    const row = this.db.prepare('SELECT COUNT(*) AS total FROM waitlist_entries').get() as
      | { total: number }
      | undefined;
    return Number(row?.total ?? 0);
  }

  /** Admin CLI only — never expose over HTTP. */
  exportWaitlistEntries(now: Date = new Date()): ExportedWaitlistRow[] {
    this.pruneExpiredWaitlist(now);
    const rows = this.db
      .prepare(
        'SELECT id, plan, contact_ciphertext, created_at, expires_at FROM waitlist_entries ORDER BY created_at ASC',
      )
      .all() as Array<{
      id: string;
      plan: string;
      contact_ciphertext: string;
      created_at: string;
      expires_at: string;
    }>;

    return rows.map((row) => ({
      id: row.id,
      plan: row.plan,
      contact: this.decryptContact(row.contact_ciphertext),
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    }));
  }

  private getPeriodKeys(now: Date = new Date()): { dayKey: string; monthKey: string } {
    const iso = now.toISOString();
    return {
      dayKey: `day:${iso.slice(0, 10)}`,
      monthKey: `month:${iso.slice(0, 7)}`,
    };
  }

  getCloudUsage(now: Date = new Date()): CloudUsageSnapshot {
    const { dayKey, monthKey } = this.getPeriodKeys(now);
    const getCount = this.db.prepare('SELECT count FROM cloud_usage_counters WHERE period_key = ?');
    const dayRow = getCount.get(dayKey) as { count: number } | undefined;
    const monthRow = getCount.get(monthKey) as { count: number } | undefined;
    return {
      dayKey,
      dayCount: Number(dayRow?.count ?? 0),
      dayLimit: this.globalDailyCloudLimit,
      monthKey,
      monthCount: Number(monthRow?.count ?? 0),
      monthLimit: this.globalMonthlyCloudLimit,
    };
  }

  checkGlobalCloudCap(
    now: Date = new Date(),
  ): { allowed: true } | { allowed: false; period: 'daily' | 'monthly'; usage: CloudUsageSnapshot } {
    const usage = this.getCloudUsage(now);
    if (usage.dayCount >= usage.dayLimit) {
      return { allowed: false, period: 'daily', usage };
    }
    if (usage.monthCount >= usage.monthLimit) {
      return { allowed: false, period: 'monthly', usage };
    }
    return { allowed: true };
  }

  recordSuccessfulCloudCall(now: Date = new Date()): CloudUsageSnapshot {
    const { dayKey, monthKey } = this.getPeriodKeys(now);
    const updatedAt = now.toISOString();
    const upsert = this.db.prepare(`
      INSERT INTO cloud_usage_counters (period_key, count, updated_at)
      VALUES (?, 1, ?)
      ON CONFLICT(period_key) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at
    `);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      upsert.run(dayKey, updatedAt);
      upsert.run(monthKey, updatedAt);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.getCloudUsage(now);
  }
}

/** Escapes CSV fields safely against spreadsheet formula injection (=, +, -, @, tab, CR). */
export function escapeCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function formatWaitlistCsv(rows: ExportedWaitlistRow[]): string {
  const header = 'id,plan,contact,created_at,expires_at';
  const lines = rows.map((r) =>
    [r.id, r.plan, r.contact, r.createdAt, r.expiresAt].map(escapeCsvCell).join(','),
  );
  return [header, ...lines].join('\n');
}
