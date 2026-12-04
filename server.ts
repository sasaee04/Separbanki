import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import {
  analyzeThreatSchema,
  parseGeminiAnalysisResponse,
  waitlistSchema,
} from './src/server/validation.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const RATE_LIMIT_PER_MIN = Math.max(1, Number(process.env.RATE_LIMIT_PER_MIN) || 10);
const DAILY_CLOUD_LIMIT = Math.max(1, Number(process.env.DAILY_CLOUD_LIMIT) || 50);
const GEMINI_TIMEOUT_MS = Math.max(3000, Number(process.env.GEMINI_TIMEOUT_MS) || 15000);
// Gemini model is configurable; default verified valid on 2026-12-04 (gemini-2.5-flash is deprecated and auto-routed).
const GEMINI_MODEL = process.env.GEMINI_MODEL?.trim() || 'gemini-4-hydrogen';
const startedAt = Date.now();

const app = express();
app.set('trust proxy', 1);

// Security headers via helmet (configured cleanly for SPA + Google Fonts + preview framing)
app.use(
  helmet({
    frameguard: false,
    crossOriginEmbedderPolicy: false,
    contentSecurityPolicy: isProduction
      ? {
          directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "'unsafe-inline'"],
            styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
            fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
            imgSrc: ["'self'", 'data:', 'blob:'],
            connectSrc: ["'self'"],
            workerSrc: ["'self'"],
            manifestSrc: ["'self'"],
            objectSrc: ["'none'"],
            baseUri: ["'self'"],
          },
        }
      : false,
  }),
);

// Strict CORS configuration driven by APP_ORIGIN env var
const allowedOrigins = (process.env.APP_ORIGIN ?? '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

const defaultDevOrigins = new Set([
  `http://localhost:${PORT}`,
  `http://127.0.0.1:${PORT}`,
]);

app.use(
  cors({
    origin(origin, callback) {
      // Allow same-origin / server-to-server / curl requests without Origin header
      if (!origin) {
        callback(null, true);
        return;
      }
      if (allowedOrigins.length > 0) {
        if (allowedOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(new Error('CORS_ORIGIN_NOT_ALLOWED'));
        return;
      }
      // If APP_ORIGIN is not explicitly configured: allow local dev origins or APP_URL if set
      const appUrl = process.env.APP_URL?.trim();
      if (defaultDevOrigins.has(origin) || (appUrl && origin === appUrl)) {
        callback(null, true);
        return;
      }
      if (!isProduction) {
        callback(null, true);
        return;
      }
      callback(new Error('CORS_ORIGIN_NOT_ALLOWED'));
    },
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type'],
    credentials: false,
    maxAge: 600,
  }),
);

app.use(express.json({ limit: '64kb' }));

// Rate limiters for cloud threat analysis (per-minute + daily cap)
const analyzePerMinuteLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: RATE_LIMIT_PER_MIN,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    error: 'تعداد درخواست‌های تحلیل ابری شما در دقیقه به سقف مجاز رسید. لطفاً یک دقیقه بعد دوباره تلاش کنید.',
  },
});

const analyzeDailyLimiter = rateLimit({
  windowMs: 24 * 60 * 60 * 1000,
  limit: DAILY_CLOUD_LIMIT,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    error: 'سقف روزانه تحلیل ابری شما تکمیل شده است. تحلیل محلی روی مرورگر بدون محدودیت همچنان فعال است.',
  },
});

const waitlistLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    error: 'تعداد درخواست‌های ثبت‌نام بیش از حد مجاز است. لطفاً کمی بعد دوباره تلاش کنید.',
  },
});

function hasConfiguredGeminiKey(): boolean {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  return Boolean(apiKey && apiKey !== 'MY_GEMINI_API_KEY');
}

function createGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error('GEMINI_REQUEST_TIMEOUT')), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Health check endpoint (used by Docker HEALTHCHECK and monitoring)
app.get('/api/health', (_req, res) => {
  res.status(200).json({
    status: 'ok',
    service: 'separ-banki',
    version: '1.0.0',
    uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
    cloudAnalysisConfigured: hasConfiguredGeminiKey(),
    timestamp: new Date().toISOString(),
  });
});

// Cloud threat analysis endpoint (opt-in, redacted client-side, never logs message contents)
app.post(
  '/api/analyze-threat',
  analyzePerMinuteLimiter,
  analyzeDailyLimiter,
  async (req, res) => {
    const validation = analyzeThreatSchema.safeParse(req.body);
    if (!validation.success) {
      const firstIssue = validation.error.issues[0];
      res.status(400).json({
        error: firstIssue?.message || 'ورودی درخواست تحلیل نامعتبر است.',
      });
      return;
    }

    const input = validation.data;
    const ai = createGeminiClient();
    if (!ai) {
      res.status(503).json({
        error: 'سرویس تحلیل عمیق ابری در حال حاضر روی این سرور فعال نیست. تحلیل محلی در مرورگر همچنان فعال است.',
      });
      return;
    }

    const promptPayload =
      input.mode === 'sms'
        ? `نوع ورودی: پیامک / پیام پیام‌رسان (${input.channel})\nفرستنده (سانسور‌شده در صورت شخصی بودن): ${input.sender || 'نامشخص'}\nمتن پیام (اطلاعات شخصی توسط کاربر سانسور شده است):\n${input.content}`
        : input.mode === 'url'
          ? `نوع ورودی: لینک وب / درگاه پرداخت\nآدرس:\n${input.content}`
          : `نوع ورودی: مشخصات فایل نصب اندروید (APK)\nنام برنامه: ${input.apkName || 'نامشخص'}\nشناسه بسته: ${input.packageName || 'نامشخص'}\nهش SHA-256 فایل: ${input.sha256 || 'ارائه نشده'}\nمجوزهای درخواستی: ${input.permissions.join(', ') || 'ندارد'}`;

    try {
      const response = await withTimeout(
        ai.models.generateContent({
          model: GEMINI_MODEL,
          contents: `این مورد امنیتی موبایل در ایران را تحلیل کن و نتیجه را دقیقاً مطابق ساختار JSON فارسی برگردان:\n\n${promptPayload}`,
          config: {
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            systemInstruction:
              'تو کارشناس ارشد امنیت سایبری و ضد فیشینگ بانکی ایران در سامانه «سپر بانکی» هستی. تخصص تو تشخیص مهندسی اجتماعی فارسی (ابلاغیه جعلی ثنا، سهام عدالت، یارانه، بسته پستی، مسدودی حساب)، جعل دامنه شاپرک و بانک‌ها (Typosquatting)، بدافزارهای اندرویدی APK با دسترسی خواندن پیامک رمز پویا (READ_SMS) و دسترسی‌پذیری (Accessibility) و همچنین تشخیص پیام‌های سالم بدون خطای مثبت است. تمام خروجی را به زبان فارسی روان، ساده و قابل فهم برای عموم و سالمندان بنویس.',
            responseMimeType: 'application/json',
            responseSchema: {
              type: Type.OBJECT,
              properties: {
                verdict: {
                  type: Type.STRING,
                  description: 'یکی از سه مقدار دقیق: safe یا suspicious یا dangerous',
                },
                riskScore: {
                  type: Type.INTEGER,
                  description: 'امتیاز ریسک عددی بین 0 تا 100',
                },
                headline: {
                  type: Type.STRING,
                  description: 'تیتر کوتاه و شفاف فارسی درباره نتیجه تحلیل (حداکثر ۸ کلمه)',
                },
                summary: {
                  type: Type.STRING,
                  description: 'توضیح ساده و روشن برای کاربر عادی در ۱ تا ۲ جمله',
                },
                impersonatedEntity: {
                  type: Type.STRING,
                  description: 'نام نهاد یا برند جعل‌شده (مثلاً شاپرک، سامانه ثنا، پست، یا «ندارد»)',
                },
                redFlags: {
                  type: Type.ARRAY,
                  items: { type: Type.STRING },
                  description: 'فهرست ۲ تا ۴ نشانه دقیق خطر یا دلیل امن بودن',
                },
                recommendedAction: {
                  type: Type.STRING,
                  description: 'اقدام عملی و ساده که کاربر همین الان باید انجام دهد',
                },
              },
              required: [
                'verdict',
                'riskScore',
                'headline',
                'summary',
                'impersonatedEntity',
                'redFlags',
                'recommendedAction',
              ],
            },
          },
        }),
        GEMINI_TIMEOUT_MS,
      );

      const normalized = parseGeminiAnalysisResponse(response.text ?? '');
      res.json(normalized);
    } catch (err) {
      // Log only error code/type server-side — NEVER log user message contents
      const errTag = err instanceof Error ? err.message.slice(0, 120) : 'UNKNOWN_ERROR';
      console.error(`[analyze-threat] cloud request failed (mode=${input.mode}):`, errTag);
      res.status(502).json({
        error:
          'امکان دریافت تحلیل عمیق ابری در این لحظه وجود نداشت. تحلیل محلی در مرورگر همچنان فعال است.',
      });
    }
  },
);

// Waitlist endpoint (replaces fake payment/selection flows)
const DATA_DIR = path.resolve(process.cwd(), 'data');
const WAITLIST_FILE = path.resolve(DATA_DIR, 'waitlist.json');

async function appendWaitlistEntry(plan: string, contact: string): Promise<void> {
  // Verify confined file path inside DATA_DIR
  if (!WAITLIST_FILE.startsWith(DATA_DIR + path.sep)) {
    throw new Error('INVALID_WAITLIST_PATH');
  }
  await fsp.mkdir(DATA_DIR, { recursive: true });
  let existing: Array<{ id: string; plan: string; contact: string; createdAt: string }> = [];
  try {
    const raw = await fsp.readFile(WAITLIST_FILE, 'utf-8');
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      existing = parsed;
    }
  } catch {
    existing = [];
  }
  existing.push({
    id: `wl-${Date.now()}`,
    plan,
    contact,
    createdAt: new Date().toISOString(),
  });
  await fsp.writeFile(WAITLIST_FILE, JSON.stringify(existing, null, 2), 'utf-8');
}

app.post('/api/waitlist', waitlistLimiter, async (req, res) => {
  const validation = waitlistSchema.safeParse(req.body);
  if (!validation.success) {
    const firstIssue = validation.error.issues[0];
    res.status(400).json({
      error: firstIssue?.message || 'اطلاعات ثبت‌نام در لیست انتظار معتبر نیست.',
    });
    return;
  }

  const { plan, contact } = validation.data;
  try {
    await appendWaitlistEntry(plan, contact);
    res.status(201).json({
      ok: true,
      message: 'درخواست شما در لیست انتظار ثبت شد. هنگام انتشار نسخه اندروید به شما اطلاع می‌دهیم.',
    });
  } catch (err) {
    const errTag = err instanceof Error ? err.message.slice(0, 80) : 'WRITE_ERROR';
    console.error(`[waitlist] failed to persist entry (plan=${plan}):`, errTag);
    res.status(500).json({
      error: 'امکان ثبت درخواست در این لحظه وجود نداشت. لطفاً کمی بعد دوباره تلاش کنید.',
    });
  }
});

// Centralized error handler (handles CORS rejection and JSON parse errors without leaking stack traces)
app.use(
  (
    err: unknown,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction,
  ) => {
    if (err instanceof Error && err.message === 'CORS_ORIGIN_NOT_ALLOWED') {
      res.status(403).json({ error: 'دسترسی از این مبدا مجاز نیست.' });
      return;
    }
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'فرمت JSON درخواست نامعتبر است.' });
      return;
    }
    console.error('[server] unhandled error');
    res.status(500).json({ error: 'خطای داخلی سرور رخ داد.' });
  },
);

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

async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = resolveDistDir();
    app.use(express.static(distDir));
    app.get('/{*path}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Separ Banki server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
