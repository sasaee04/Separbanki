import express from 'express';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import {
  CLIENT_TOKEN_HEADER,
  createClientTokenMiddleware,
  mintClientToken,
  MOBILE_APP_KEY_HEADER,
  resolveClientAuthConfig,
  verifyOptionalMobileSecret,
  verifyPowSolution,
  type AuthenticatedRequest,
  type ClientAuthConfig,
} from './auth.ts';
import { logSafeEvent } from './logger.ts';
import { loadSignedRulesArtifact, type SignedRulesArtifact } from './rulesService.ts';
import { createSecurityHeadersMiddleware } from './securityHeaders.ts';
import { ServerStore } from './storage.ts';
import {
  analyzeThreatSchema,
  parseGeminiAnalysisResponse,
  sessionRequestSchema,
  waitlistDeleteSchema,
  waitlistSchema,
  type AnalyzeThreatInput,
  type NormalizedCloudAnalysis,
} from './validation.ts';

export interface CreateAppOptions {
  port?: number;
  isProduction?: boolean;
  previewEmbed?: boolean;
  hstsEnabled?: boolean;
  healthDetails?: boolean;
  builtIndexHtmlPath?: string;
  rateLimitPerMin?: number;
  tokenLimitPerMin?: number;
  dailyCloudLimit?: number;
  sessionRateLimitPerMin?: number;
  geminiTimeoutMs?: number;
  geminiModel?: string;
  geminiMaxOutputTokens?: number;
  allowedOrigins?: string[];
  appUrl?: string;
  authConfig?: ClientAuthConfig;
  store: ServerStore;
  rulesArtifact?: SignedRulesArtifact;
  nowProvider?: () => number;
  /** Optional override for Gemini calls in tests */
  cloudAnalyzer?: (input: AnalyzeThreatInput) => Promise<NormalizedCloudAnalysis>;
}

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

export function createApp(options: CreateAppOptions) {
  const port = options.port ?? (Number(process.env.PORT) || 3000);
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  const previewEmbed = options.previewEmbed ?? process.env.PREVIEW_EMBED === 'true';
  const hstsEnabled = options.hstsEnabled ?? process.env.HSTS_ENABLED !== 'false';
  const healthDetails = options.healthDetails ?? process.env.HEALTH_DETAILS === 'true';
  const rateLimitPerMin = Math.max(
    1,
    options.rateLimitPerMin ?? (Number(process.env.RATE_LIMIT_PER_MIN) || 10),
  );
  const tokenLimitPerMin = Math.max(
    1,
    options.tokenLimitPerMin ?? (Number(process.env.TOKEN_RATE_LIMIT_PER_MIN) || 8),
  );
  const dailyCloudLimit = Math.max(
    1,
    options.dailyCloudLimit ?? (Number(process.env.DAILY_CLOUD_LIMIT) || 50),
  );
  const sessionRateLimitPerMin = Math.max(
    1,
    options.sessionRateLimitPerMin ?? (Number(process.env.SESSION_RATE_LIMIT_PER_MIN) || 20),
  );
  const geminiTimeoutMs = Math.max(
    3000,
    options.geminiTimeoutMs ?? (Number(process.env.GEMINI_TIMEOUT_MS) || 15000),
  );
  const geminiModel =
    options.geminiModel ?? (process.env.GEMINI_MODEL?.trim() || 'gemini-4-hydrogen');
  const geminiMaxOutputTokens = Math.max(
    128,
    Math.min(2048, options.geminiMaxOutputTokens ?? (Number(process.env.GEMINI_MAX_OUTPUT_TOKENS) || 768)),
  );
  const authConfig = options.authConfig ?? resolveClientAuthConfig();
  const rulesArtifact = options.rulesArtifact ?? loadSignedRulesArtifact();
  const nowProvider = options.nowProvider ?? (() => Date.now());
  const startedAt = nowProvider();

  const app = express();
  app.set('trust proxy', 1);

  app.use(
    createSecurityHeadersMiddleware({
      isProduction,
      previewEmbed,
      hstsEnabled,
      builtIndexHtmlPath: options.builtIndexHtmlPath,
    }),
  );

  const allowedOrigins =
    options.allowedOrigins ??
    (process.env.APP_ORIGIN ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean);

  const defaultDevOrigins = new Set([`http://localhost:${port}`, `http://127.0.0.1:${port}`]);

  app.use(
    cors({
      origin(origin, callback) {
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
        const appUrl = options.appUrl ?? process.env.APP_URL?.trim();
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
      allowedHeaders: ['Content-Type', 'X-Separ-Client', 'X-Separ-App-Key', 'If-None-Match'],
      exposedHeaders: ['ETag', 'X-Separ-Rules-Signature', 'X-Separ-Rules-Version'],
      credentials: false,
      maxAge: 600,
    }),
  );

  app.use(express.json({ limit: '32kb' }));

  const sessionLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: sessionRateLimitPerMin,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: {
      error: 'تعداد درخواست‌های دریافت نشست بیش از حد مجاز است. لطفاً یک دقیقه بعد تلاش کنید.',
    },
  });

  const analyzePerIpMinuteLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: rateLimitPerMin,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: {
      error:
        'تعداد درخواست‌های تحلیل ابری شما در دقیقه به سقف مجاز رسید. لطفاً یک دقیقه بعد دوباره تلاش کنید.',
    },
  });

  const analyzePerTokenMinuteLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: tokenLimitPerMin,
    keyGenerator: (req) => {
      const authReq = req as AuthenticatedRequest;
      return `tok:${authReq.separClient?.jti ?? 'anonymous'}`;
    },
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: {
      error:
        'سقف درخواست تحلیل ابری برای نشست فعلی تکمیل شد. تحلیل محلی در مرورگر همچنان بدون محدودیت فعال است.',
    },
  });

  const analyzePerIpDailyLimiter = rateLimit({
    windowMs: 24 * 60 * 60 * 1000,
    limit: dailyCloudLimit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: {
      error:
        'سقف روزانه تحلیل ابری شما تکمیل شده است. تحلیل محلی روی مرورگر بدون محدودیت همچنان فعال است.',
    },
  });

  const waitlistLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: {
      error: 'تعداد درخواست‌های لیست انتظار بیش از حد مجاز است. لطفاً کمی بعد دوباره تلاش کنید.',
    },
  });

  const requireClientToken = createClientTokenMiddleware(authConfig, nowProvider);

  // Health check endpoint (non-sensitive counters exposed ONLY if HEALTH_DETAILS=true)
  app.get('/api/health', (_req, res) => {
    const base: Record<string, unknown> = {
      status: 'ok',
      service: 'separ-banki',
      version: '1.1.0',
      uptimeSeconds: Math.floor((nowProvider() - startedAt) / 1000),
      cloudAnalysisConfigured: Boolean(options.cloudAnalyzer) || hasConfiguredGeminiKey(),
      rulesVersion: rulesArtifact.version,
      timestamp: new Date(nowProvider()).toISOString(),
    };

    if (healthDetails) {
      const usage = options.store.getCloudUsage(new Date(nowProvider()));
      base.details = {
        cloudUsage: {
          dayCount: usage.dayCount,
          dayLimit: usage.dayLimit,
          monthCount: usage.monthCount,
          monthLimit: usage.monthLimit,
        },
        waitlistCount: options.store.getWaitlistCount(new Date(nowProvider())),
      };
    }

    res.status(200).json(base);
  });

  // Signed shared threat rules feed with ETag + Cache-Control + If-None-Match
  app.get('/api/rules', (req, res) => {
    res.setHeader('ETag', rulesArtifact.etag);
    res.setHeader('Cache-Control', 'public, max-age=300, stale-while-revalidate=3600');
    res.setHeader('X-Separ-Rules-Version', String(rulesArtifact.version));
    if (rulesArtifact.signatureBase64) {
      res.setHeader('X-Separ-Rules-Signature', rulesArtifact.signatureBase64);
    }

    const ifNoneMatch = req.header('if-none-match')?.trim();
    if (ifNoneMatch && ifNoneMatch === rulesArtifact.etag) {
      res.status(304).end();
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.status(200).send(rulesArtifact.rawJson);
  });

  // Short-lived HMAC session token minter (rate-limited, optional PoW / optional mobile speed-bump key)
  app.post('/api/session', sessionLimiter, (req, res) => {
    const parsed = sessionRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'درخواست دریافت نشست نامعتبر است.' });
      return;
    }

    const { clientType, powChallenge, powNonce } = parsed.data;

    if (clientType === 'android' || clientType === 'ios') {
      const appKey = req.header(MOBILE_APP_KEY_HEADER);
      if (!verifyOptionalMobileSecret(appKey, authConfig.mobileAppSecret)) {
        logSafeEvent({
          event: 'session_rejected',
          level: 'warn',
          clientType,
          status: 403,
          code: 'INVALID_MOBILE_APP_KEY',
        });
        res.status(403).json({ error: 'کلید کلاینت موبایل نامعتبر است.' });
        return;
      }
    } else if (authConfig.powDifficultyBits > 0) {
      if (!verifyPowSolution(powChallenge, powNonce, authConfig.powDifficultyBits)) {
        res.status(400).json({
          error: 'پاسخ بررسی ضد ربات (Proof-of-Work) معتبر نیست.',
          powDifficultyBits: authConfig.powDifficultyBits,
        });
        return;
      }
    }

    const minted = mintClientToken(authConfig, clientType, nowProvider());
    logSafeEvent({
      event: 'session_minted',
      clientType,
      status: 200,
    });
    res.status(200).json({
      token: minted.token,
      header: 'X-Separ-Client',
      expiresAt: minted.expiresAt,
      ttlSeconds: minted.ttlSeconds,
    });
  });

  // Cloud threat analysis endpoint (authenticated via X-Separ-Client, capped globally & per-token/IP)
  app.post(
    '/api/analyze-threat',
    analyzePerIpMinuteLimiter,
    analyzePerIpDailyLimiter,
    requireClientToken,
    analyzePerTokenMinuteLimiter,
    async (req, res) => {
      const startMs = nowProvider();
      const validation = analyzeThreatSchema.safeParse(req.body);
      if (!validation.success) {
        const firstIssue = validation.error.issues[0];
        res.status(400).json({
          error: firstIssue?.message || 'ورودی درخواست تحلیل نامعتبر است.',
        });
        return;
      }

      const input = validation.data;
      const nowDate = new Date(nowProvider());

      // Global daily & monthly cost cap check (local analysis remains unaffected)
      const capCheck = options.store.checkGlobalCloudCap(nowDate);
      if (!capCheck.allowed) {
        logSafeEvent({
          event: 'cloud_cap_reached',
          level: 'warn',
          mode: input.mode,
          status: 429,
          code: capCheck.period === 'daily' ? 'GLOBAL_DAILY_CAP' : 'GLOBAL_MONTHLY_CAP',
        });
        res.status(429).json({
          error:
            capCheck.period === 'daily'
              ? 'سقف روزانه سراسری سرویس تحلیل ابری تکمیل شده است. تحلیل محلی روی مرورگر یا گوشی شما همچنان بدون محدودیت فعال است.'
              : 'سقف ماهانه سراسری سرویس تحلیل ابری تکمیل شده است. تحلیل محلی روی مرورگر یا گوشی شما همچنان بدون محدودیت فعال است.',
          code: capCheck.period === 'daily' ? 'GLOBAL_DAILY_CAP' : 'GLOBAL_MONTHLY_CAP',
        });
        return;
      }

      try {
        let normalized: NormalizedCloudAnalysis;

        if (options.cloudAnalyzer) {
          normalized = await options.cloudAnalyzer(input);
        } else {
          const ai = createGeminiClient();
          if (!ai) {
            res.status(503).json({
              error:
                'سرویس تحلیل عمیق ابری در حال حاضر روی این سرور فعال نیست. تحلیل محلی در مرورگر همچنان فعال است.',
            });
            return;
          }

          const promptPayload =
            input.mode === 'sms'
              ? `نوع ورودی: پیامک / پیام پیام‌رسان (${input.channel})\nفرستنده (سانسور‌شده در صورت شخصی بودن): ${input.sender || 'نامشخص'}\nمتن پیام (اطلاعات شخصی توسط کاربر سانسور شده است):\n${input.content}`
              : input.mode === 'url'
                ? `نوع ورودی: لینک وب / درگاه پرداخت\nآدرس:\n${input.content}`
                : `نوع ورودی: مشخصات فایل نصب اندروید (APK)\nنام برنامه: ${input.apkName || 'نامشخص'}\nشناسه بسته: ${input.packageName || 'نامشخص'}\nهش SHA-256 فایل: ${input.sha256 || 'ارائه نشده'}\nمجوزهای درخواستی: ${input.permissions.join(', ') || 'ندارد'}`;

          const response = await withTimeout(
            ai.models.generateContent({
              model: geminiModel,
              contents: `این مورد امنیتی موبایل در ایران را تحلیل کن و نتیجه را دقیقاً مطابق ساختار JSON فارسی برگردان:\n\n${promptPayload}`,
              config: {
                maxOutputTokens: geminiMaxOutputTokens,
                thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
                systemInstruction:
                  'تو کارشناس ارشد امنیت سایبری و ضد فیشینگ بانکی ایران در سامانه «سپر بانکی» هستی. تخصص تو تشخیص مهندسی اجتماعی فارسی (ابلاغیه جعلی ثنا، سهام عدالت، یارانه، بسته پستی، مسدودی حساب)، جعل دامنه شاپرک و بانک‌ها (Typosquatting)، بدافزارهای اندرویدی APK با دسترسی خواندن پیامک رمز پویا (READ_SMS) و دسترسی‌پذیری (Accessibility) و همچنین تشخیص پیام‌های سالم بدون خطای مثبت است. تمام خروجی را به زبان فارسی روان، کوتاه و قابل فهم برای عموم و سالمندان بنویس.',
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
            geminiTimeoutMs,
          );

          normalized = parseGeminiAnalysisResponse(response.text ?? '');
        }

        options.store.recordSuccessfulCloudCall(nowDate);
        logSafeEvent({
          event: 'cloud_analyze_ok',
          mode: input.mode,
          status: 200,
          durationMs: nowProvider() - startMs,
        });
        res.json(normalized);
      } catch (err) {
        const errCode = err instanceof Error ? err.message.slice(0, 48).replace(/\s+/g, '_') : 'UNKNOWN_ERROR';
        logSafeEvent({
          event: 'cloud_analyze_error',
          level: 'error',
          mode: input.mode,
          status: 502,
          code: errCode,
          durationMs: nowProvider() - startMs,
        });
        res.status(502).json({
          error:
            'امکان دریافت تحلیل عمیق ابری در این لحظه وجود نداشت. تحلیل محلی در مرورگر همچنان فعال است.',
        });
      }
    },
  );

  // Encrypted SQLite waitlist registration
  app.post('/api/waitlist', waitlistLimiter, (req, res) => {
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
      const result = options.store.upsertWaitlistEntry(plan, contact, new Date(nowProvider()));
      logSafeEvent({
        event: 'waitlist_registered',
        plan,
        status: 201,
      });
      res.status(201).json({
        ok: true,
        deduplicated: result.deduplicated,
        message: result.deduplicated
          ? 'درخواست شما قبلاً در لیست انتظار ثبت شده بود و طرح انتخابی به‌روزرسانی شد.'
          : 'درخواست شما به‌صورت رمزنگاری‌شده در لیست انتظار ثبت شد. هنگام انتشار نسخه‌های موبایل به شما اطلاع می‌دهیم.',
      });
    } catch {
      logSafeEvent({
        event: 'waitlist_persist_error',
        level: 'error',
        plan,
        status: 500,
        code: 'STORE_WRITE_FAILED',
      });
      res.status(500).json({
        error: 'امکان ثبت درخواست در این لحظه وجود نداشت. لطفاً کمی بعد دوباره تلاش کنید.',
      });
    }
  });

  // Unsubscribe / delete-my-data endpoint for waitlist
  app.post('/api/waitlist/delete', waitlistLimiter, (req, res) => {
    const validation = waitlistDeleteSchema.safeParse(req.body);
    if (!validation.success) {
      const firstIssue = validation.error.issues[0];
      res.status(400).json({
        error: firstIssue?.message || 'ورودی درخواست حذف از لیست انتظار معتبر نیست.',
      });
      return;
    }

    try {
      const { deleted } = options.store.deleteWaitlistEntry(
        validation.data.contact,
        new Date(nowProvider()),
      );
      logSafeEvent({
        event: 'waitlist_delete_requested',
        status: 200,
        deleted,
      });
      res.status(200).json({
        ok: true,
        deleted,
        message: deleted
          ? 'اطلاعات تماس شما به‌صورت کامل از پایگاه داده لیست انتظار حذف شد.'
          : 'درخواستی با این ایمیل یا شماره موبایل در لیست انتظار یافت نشد (یا قبلاً حذف شده است).',
      });
    } catch {
      logSafeEvent({
        event: 'waitlist_delete_error',
        level: 'error',
        status: 500,
        code: 'STORE_DELETE_FAILED',
      });
      res.status(500).json({
        error: 'امکان پردازش درخواست حذف در این لحظه وجود نداشت. لطفاً دوباره تلاش کنید.',
      });
    }
  });

  // Centralized error handler (never leaks stack traces or raw request bodies)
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
      logSafeEvent({ event: 'unhandled_server_error', level: 'error', status: 500 });
      res.status(500).json({ error: 'خطای داخلی سرور رخ داد.' });
    },
  );

  return app;
}
