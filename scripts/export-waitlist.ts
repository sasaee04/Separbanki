import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { formatWaitlistCsv, ServerStore } from '../src/server/storage.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.resolve(DATA_DIR, 'separ-banki.sqlite');

if (!fs.existsSync(DB_PATH)) {
  console.error(`Waitlist database not found at ${DB_PATH}`);
  process.exit(1);
}

const encKey = process.env.WAITLIST_ENC_KEY?.trim();
if (!encKey) {
  console.error('ERROR: WAITLIST_ENC_KEY must be set in environment to decrypt waitlist entries.');
  process.exit(1);
}

const store = new ServerStore({
  dbPath: DB_PATH,
  encryptionKeyRaw: encKey,
  isProduction: true,
  retentionDays: Number(process.env.WAITLIST_RETENTION_DAYS) || 180,
  globalDailyCloudLimit: Number(process.env.GLOBAL_DAILY_CLOUD_LIMIT) || 500,
  globalMonthlyCloudLimit: Number(process.env.GLOBAL_MONTHLY_CLOUD_LIMIT) || 10000,
});

try {
  const rows = store.exportWaitlistEntries();
  const csv = formatWaitlistCsv(rows);
  const outArgIndex = process.argv.indexOf('--out');
  if (outArgIndex !== -1 && process.argv[outArgIndex + 1]) {
    const outPath = path.resolve(process.cwd(), process.argv[outArgIndex + 1]);
    fs.writeFileSync(outPath, `${csv}\n`, { encoding: 'utf-8', mode: 0o600 });
    console.error(`Exported ${rows.length} waitlist entries to ${outPath}`);
  } else {
    process.stdout.write(`${csv}\n`);
  }
} finally {
  store.close();
}
