import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './src/server/app.ts';
import { resolveBuiltIndexHtmlPath } from './src/server/securityHeaders.ts';
import { ServerStore } from './src/server/storage.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

function resolveDistDir(): string {
  const candidates = [
    path.resolve(__dirname, '../dist'),
    path.resolve(__dirname, 'dist'),
    path.resolve(process.cwd(), 'dist'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }
  return path.resolve(process.cwd(), 'dist');
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.resolve(DATA_DIR, 'separ-banki.sqlite');
if (!DB_PATH.startsWith(DATA_DIR + path.sep)) {
  throw new Error('INVALID_SQLITE_DB_PATH');
}

const store = new ServerStore({
  dbPath: DB_PATH,
  encryptionKeyRaw: process.env.WAITLIST_ENC_KEY,
  isProduction,
  retentionDays: Number(process.env.WAITLIST_RETENTION_DAYS) || 180,
  globalDailyCloudLimit: Number(process.env.GLOBAL_DAILY_CLOUD_LIMIT) || 500,
  globalMonthlyCloudLimit: Number(process.env.GLOBAL_MONTHLY_CLOUD_LIMIT) || 10000,
});

const distDir = resolveDistDir();
const app = createApp({
  port: PORT,
  isProduction,
  builtIndexHtmlPath: resolveBuiltIndexHtmlPath(distDir),
  store,
});

async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('/{*path}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Separ Banki server running on http://0.0.0.0:${PORT}`);
  });

  const shutdown = () => {
    server.close(() => {
      store.close();
      process.exit(0);
    });
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

startServer();
