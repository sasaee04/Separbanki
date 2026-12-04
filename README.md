# سپر بانکی (Separ Banki) — نسخه وب (PWA) + اپ‌های موبایل آزمایشی

محافظ ضد فیشینگ بانکی برای کاربران ایرانی (رابط فارسی RTL، موتور قوانین مشترک روی هر سه پلتفرم، تحلیل ۱۰۰٪ محلی و تحلیل ابری اختیاری با سانسور سمت کاربر).

این مخزن چهار بخش دارد:

| بخش | پوشه | وضعیت |
| --- | --- | --- |
| قوانین مشترک ضد فیشینگ + امضای Ed25519 | `shared/rules/` | **منبع واحد حقیقت** — همگام‌سازی خودکار برای وب، اندروید و iOS |
| وب‌اپ (PWA) + سرور Express سخت‌کاری‌شده | ریشه (`src/`, `server.ts`) | **نسخه پیش‌نمایش** — آماده استقرار |
| اپ بومی اندروید (Kotlin / Compose) | `android-app/` | **نسخه آزمایشی** — منتشرنشده، نیازمند JDK 17 / Android SDK برای بیلد |
| اپ بومی iOS (SwiftUI + افزونه فیلتر پیامک) | `ios-app/` | **نسخه آزمایشی** — منتشرنشده، نیازمند macOS / Xcode برای بیلد |

> ⚠️ **دامنه نمونه و نشانی تماس:** پیش از انتشار عمومی، دامنه نمونه `https://separbanki.ir` را در `public/robots.txt`، `public/sitemap.xml`، `index.html`، `android-app/app/build.gradle.kts` و `ios-app/project.yml` و همچنین ایمیل نمونه `privacy@separbanki.ir` را با مقادیر واقعی خود جایگزین کنید.

---

## شفافیت: وب، اندروید و iOS چه کاری واقعاً انجام می‌دهند؟

| قابلیت | وب (PWA) | اندروید (آزمایشی) | iOS (آزمایشی) |
| --- | --- | --- | --- |
| بررسی دستی پیامک/لینک با قوانین مشترک (`rules.v1.json`) | ✅ در مرورگر | ✅ در اپ | ✅ در اپ |
| SHA-256 واقعی فایل APK + ارزیابی مجوزها | ✅ | ✅ | — |
| تحلیل ابری اختیاری با رضایت صریح + سانسور PII + توکن نشست | ✅ | ✅ | ✅ (پیامک/لینک) |
| شنود خودکار اعلان پیامک و پیام‌رسان‌ها (بدون مجوز SMS) | ❌ | ✅ `NotificationListenerService` | ❌ |
| فیلتر DNS محلی (IPv4 + IPv6، سرور بالادستی قابل انتخاب، TCP fallback) | ❌ | ✅ `VpnService` (با محدودیت Private DNS / DoH) | ❌ |
| محافظت نصب APK (هشدار تمام‌صفحه + بازگشت + ممیزی مجوز پس از نصب + دکمه حذف) | ❌ | ⚠️ هشدار پیش از نصب + ممیزی پس از نصب (اندروید اجازه مسدودسازی پنهان نمی‌دهد) | ❌ |
| یادآور محدود و صادقانه رمز پویا (OTP) | ❌ | ⚠️ هشدار «هرگز کد را ندهید» + میانبر حالت هواپیما + توقف اختیاری ۳۰ ثانیه‌ای DNS | ❌ |
| فیلتر پیامک آفلاین (Junk) | ❌ | ❌ | ✅ فقط SMS/MMS از **فرستندگان ناشناس** |
| افزونه Safari / Network Extension | ❌ | — | ❌ در این نسخه ساخته نشده |
| «محافظ خانواده» واقعی بین گوشی‌ها | ❌ فقط پیش‌نمایش UI | ❌ | ❌ |
| پرداخت / حساب کاربری / مدل TFLite | ❌ | ❌ | ❌ |

---

## معماری امنیتی سرور (Round 2)

- **احراز هویت نشست (`POST /api/session` + `X-Separ-Client`):** درخواست‌های `POST /api/analyze-threat` فقط با توکن کوتاه‌مدت امضاشده با `HMAC-SHA256` پذیرفته می‌شوند (نگهداری فقط در حافظه RAM، بدون ذخیره در `localStorage`). کلید اختیاری `MOBILE_APP_SECRET` صادقانه صرفاً یک مانع سرعت (speed bump) است.
- **سقف هزینه جهانی و محدودیت نرخ:** شمارشگرهای پایدار SQLite برای `GLOBAL_DAILY_CLOUD_LIMIT` و `GLOBAL_MONTHLY_CLOUD_LIMIT` به‌علاوه سقف دقیقه‌ای/روزانه بر اساس IP و توکن، محدودیت طول فیلدها، `maxOutputTokens` روی Gemini و لاگ ساخت‌یافته بدون PII.
- **ذخیره‌سازی رمزنگاری‌شده لیست انتظار (SQLite + AES-256-GCM):** جایگزین فایل متنی `waitlist.json`. اطلاعات تماس با کلید `WAITLIST_ENC_KEY` رمزنگاری می‌شوند (در پروداکشن بدون کلید به‌صورت fail-closed مسدود می‌شود)، پاک‌سازی خودکار بر اساس `WAITLIST_RETENTION_DAYS` انجام می‌گیرد، خروجی CSV فقط از خط فرمان (`npm run waitlist:export`) مجاز است و مسیر حذف اطلاعات توسط کاربر (`POST /api/waitlist/delete`) فعال است.
- **سیاست امنیتی CSP و ضد Clickjacking در پروداکشن:** در پروداکشن `frameguard: deny`، `frame-ancestors 'none'`، `script-src 'self'` (بدون `'unsafe-inline'`)، `form-action 'self'`، `upgrade-insecure-requests`، `Referrer-Policy`، `Permissions-Policy` و HSTS اختیاری فعال است. پرچم `PREVIEW_EMBED=true` فقط برای محیط پیش‌نمایش تعبیه‌شده است.
- **قوانین مشترک امضاشده (`GET /api/rules`):** ارائه `shared/rules/rules.v1.json` با `ETag`، `Cache-Control`، پشتیبانی `If-None-Match (304)` و امضای `Ed25519` (`X-Separ-Rules-Signature`).

---

## متغیرهای محیطی (`.env.example`)

فهرست کامل و مستند در [`.env.example`](./.env.example) قرار دارد. مهم‌ترین متغیرها برای پروداکشن:

| متغیر | پیش‌فرض | توضیح |
| --- | --- | --- |
| `APP_ORIGIN` | خالی | originهای مجاز CORS (در پروداکشن اجباری) |
| `WAITLIST_ENC_KEY` | خالی | کلید ۶۴ کاراکتری hex برای AES-256-GCM (`openssl rand -hex 32`) — در پروداکشن اجباری |
| `SESSION_SIGNING_SECRET` | تصادفی در اجرا | کلید امضای HMAC توکن‌های `X-Separ-Client` |
| `GEMINI_API_KEY` | خالی | کلید سمت سرور Gemini (در صورت نبودن، تحلیل محلی کامل کار می‌کند و ابری ۵۰۳ برمی‌گرداند) |
| `GLOBAL_DAILY_CLOUD_LIMIT` / `GLOBAL_MONTHLY_CLOUD_LIMIT` | `1000` / `20000` | سقف جهانی فراخوانی‌های موفق Gemini |
| `WAITLIST_RETENTION_DAYS` | `180` | نگهداری خودکار رکوردهای لیست انتظار (روز) |
| `PREVIEW_EMBED` | `false` | فقط برای محیط پیش‌نمایش iframe روی `true` بگذارید |
| `HEALTH_DETAILS` | `false` | در صورت `true` شمارشگرهای غیرحساس روی `/api/health` نمایش داده می‌شوند |

---

## اجرای محلی و اسکریپت‌ها

پیش‌نیاز: Node.js ≥ 22 و npm ≥ 10.

```bash
npm install
cp .env.example .env
npm run dev                  # http://localhost:3000
```

```bash
npm run lint                 # tsc --noEmit
npm test                     # vitest run (شامل تست‌های سرور، CSP، قوانین مشترک و ۱۳ تست طلایی)
npm run rules:sync           # همگام‌سازی shared/rules به android-app و ios-app
npm run rules:sign           # امضای Ed25519 روی rules.v1.json با RULES_SIGNING_PRIVATE_KEY
npm run waitlist:export      # خروجی امن CSV از SQLite رمزنگاری‌شده (فقط CLI ادمین)
npm run build                # همگام‌سازی قوانین + ساخت dist/ و dist-server/server.js
npm start                    # NODE_ENV=production node dist-server/server.js
```

نقاط پایانی API: `GET /api/health`، `GET /api/rules`، `POST /api/session`، `POST /api/analyze-threat`، `POST /api/waitlist`، `POST /api/waitlist/delete`.

---

## استقرار با Docker

```bash
cp .env.example .env
# تنظیم APP_ORIGIN، WAITLIST_ENC_KEY، SESSION_SIGNING_SECRET و در صورت نیاز GEMINI_API_KEY
docker compose up -d --build
curl http://localhost:3000/api/health
```

دیتابیس SQLite در `/app/data/separ-banki.sqlite` (ولوم `separ_banki_data`) ذخیره می‌شود. سرور را پشت reverse proxy با HTTPS (مانند nginx/Caddy) و `HSTS_ENABLED=true` اجرا کنید.

---

## ساخت اپ‌های بومی موبایل

- **اندروید (`android-app/`):** راهنمای کامل، دستورات `./gradlew testDebugUnitTest` و `./gradlew assembleDebug` و تنظیم امضای `keystore.properties` در [`android-app/README.md`](./android-app/README.md) و اظهارنامه‌های گوگل‌پلی در [`docs/play-console-declarations.md`](./docs/play-console-declarations.md).
- **iOS (`ios-app/`):** راهنمای تولید پروژه با `xcodegen generate`، اجرا روی macOS و گردش‌کار CI (`.github/workflows/ios-ci.yml`) در [`ios-app/README.md`](./ios-app/README.md).

---

## License

Proprietary — All Rights Reserved. See [LICENSE](./LICENSE).