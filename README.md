# سپر بانکی (Separ Banki) — نسخه پیش‌نمایش وب + اپ‌های موبایل آزمایشی

محافظ ضد فیشینگ بانکی برای کاربران ایرانی (رابط فارسی RTL، تحلیل محلی در مرورگر/گوشی، تحلیل ابری اختیاری با سانسور سمت کاربر).

این مخزن سه بخش دارد:

| بخش | پوشه | وضعیت |
| --- | --- | --- |
| وب‌اپ (PWA) + سرور Express | ریشه (`src/`, `server.ts`) | **نسخه پیش‌نمایش** — قابل استقرار |
| اپ بومی اندروید (Kotlin / Compose) | `android-app/` | **نسخه آزمایشی** — هنوز منتشر نشده، روی دستگاه واقعی تست نشده |
| اپ بومی iOS (SwiftUI + افزونه فیلتر پیامک) | `ios-app/` | **نسخه آزمایشی** — هنوز منتشر نشده، فقط روی Mac قابل ساخت |

> ⚠️ **دامنه نمونه:** در `public/robots.txt`، `public/sitemap.xml` و `index.html` (تگ `canonical`) دامنه نمونه **`https://separbanki.ir`** گذاشته شده است. پیش از انتشار عمومی آن را با دامنه واقعی خود جایگزین کنید و مقدار `APP_ORIGIN` (در `.env`) را هم به همان دامنه تنظیم کنید.

---

## شفافیت: وب، اندروید و iOS چه کاری واقعاً انجام می‌دهند؟

| قابلیت | وب | اندروید (آزمایشی) | iOS (آزمایشی) |
| --- | --- | --- | --- |
| بررسی دستی پیامک/لینک با موتور قوانین محلی | ✅ در مرورگر | ✅ در اپ | ✅ در اپ |
| SHA-256 واقعی فایل APK + ارزیابی مجوزها | ✅ | ✅ | — |
| تحلیل ابری اختیاری با رضایت صریح + سانسور محلی | ✅ | ✅ | ✅ (فقط پیامک/لینک) |
| شنود خودکار اعلان پیامک و پیام‌رسان‌ها | ❌ | ✅ `NotificationListenerService` | ❌ |
| فیلتر DNS محلی (مسدودسازی دامنه فیشینگ) | ❌ | ✅ `VpnService` (فقط IPv4/UDP) | ❌ |
| هشدار روی صفحه نصب APK مشکوک | ❌ | ⚠️ فقط **هشدار** (نصب را مسدود نمی‌کند) | ❌ |
| فیلتر پیامک (Junk) | ❌ | ❌ | ✅ فقط فرستندگان **ناشناس** |
| محافظ رمز پویا (OTP Shield) | ❌ | ❌ هنوز پیاده نشده | ❌ |
| افزونه Safari / Network Extension | ❌ | — | ❌ هنوز ساخته نشده |
| «محافظ خانواده» واقعی بین گوشی‌ها | ❌ فقط پیش‌نمایش UI | ❌ | ❌ |
| پرداخت / حساب کاربری | ❌ | ❌ | ❌ |
| مدل TFLite/ONNX روی دستگاه، SDK بانکی | ❌ | ❌ | ❌ |

---

## متغیرهای محیطی (`.env.example`)

| متغیر | پیش‌فرض در کد | توضیح |
| --- | --- | --- |
| `GEMINI_API_KEY` | — | کلید Gemini فقط سمت سرور. بدون آن تحلیل ابری با خطای ۵۰۳ غیرفعال می‌ماند |
| `GEMINI_MODEL` | `gemini-4-hydrogen` | نام مدل Gemini. (`gemini-2.5-flash` منسوخ است و خودکار به مدل دیگری هدایت می‌شود؛ نام مدل‌ها را از مستندات رسمی Gemini API بررسی کنید) |
| `GEMINI_TIMEOUT_MS` | `15000` | مهلت درخواست Gemini (حداقل ۳۰۰۰) |
| `PORT` | `3000` | پورت سرور |
| `APP_ORIGIN` | خالی | فهرست origin های مجاز CORS، با ویرگول جدا شود (مثلاً `https://separbanki.ir`). در پروداکشن حتماً تنظیم شود |
| `APP_URL` | خالی | آدرس عمومی برنامه (اختیاری) |
| `RATE_LIMIT_PER_MIN` | `10` | سقف درخواست `/api/analyze-threat` در دقیقه برای هر IP |
| `DAILY_CLOUD_LIMIT` | `50` | سقف روزانه (۲۴ ساعت) `/api/analyze-threat` برای هر IP |
| `HOST_PORT` | `3000` | فقط برای `docker compose`: پورت منتشرشده روی میزبان |

---

## اجرای محلی

پیش‌نیاز: Node.js ≥ 22 (به‌خاطر نیاز `@google/genai` و `vitest`) و npm ≥ 10.

```bash
npm install
cp .env.example .env        # در ویندوز: copy .env.example .env
# GEMINI_API_KEY را فقط اگر تحلیل ابری می‌خواهید تنظیم کنید
npm run dev                 # http://localhost:3000
```

### اسکریپت‌ها

```bash
npm run lint     # tsc --noEmit
npm test         # vitest run (فایل‌های src/**/*.test.ts)
npm run build    # ساخت dist/ (وب) و dist-server/server.js (سرور)
npm start        # NODE_ENV=production node dist-server/server.js
npm run clean    # حذف dist و dist-server
```

نقاط پایانی: `GET /api/health`، `POST /api/analyze-threat`، `POST /api/waitlist`.

---

## استقرار با Docker

`Dockerfile` چندمرحله‌ای است (`node:22-alpine`، چون وابستگی‌ها Node 22 می‌خواهند؛ `npm ci` → `npm run build` → اجرای نهایی فقط با وابستگی‌های production + `dist` + `dist-server`، کاربر غیر root، `EXPOSE 3000` و `HEALTHCHECK` روی `/api/health`).

### با docker compose

```bash
cp .env.example .env
# مقادیر GEMINI_API_KEY و APP_ORIGIN را در .env تنظیم کنید
docker compose up -d --build
curl http://localhost:3000/api/health
```

### با docker run

```bash
docker build -t separ-banki:1.0.0 .
docker run -d --name separ-banki -p 3000:3000 \
  --env-file .env -e PORT=3000 \
  -v separ_banki_data:/app/data \
  separ-banki:1.0.0
```

نکات:
- داده لیست انتظار در `/app/data/waitlist.json` (ولوم `separ_banki_data`) ذخیره می‌شود؛ پشتیبان‌گیری و محافظت از آن با شماست (فعلاً متن ساده است).
- پشت reverse proxy (nginx/Caddy) با HTTPS اجرا کنید؛ سرور `trust proxy` را روی ۱ تنظیم کرده است.
- پوشه‌های `android-app`، `ios-app`، `_archive`، `docs` و فایل‌های zip عمداً از ایمیج docker حذف شده‌اند (`.dockerignore`).

---

## `android-app/` — اپ بومی اندروید (نسخه آزمایشی)

**فناوری:** Kotlin + Jetpack Compose (Material3)، `minSdk 26`، `targetSdk 35`، شناسه `ir.separbanki.app`، نسخه `1.0.0 (1)`.

**چه چیزی را واقعاً محافظت می‌کند:**
- `SeparNotificationListenerService` — اعلان پیامک، ایتا، روبیکا، بله، تلگرام و واتساپ را محلی تحلیل و هشدار می‌دهد (نیاز به فعال‌سازی «دسترسی به اعلان‌ها» توسط کاربر).
- `SeparLocalVpnService` — فقط ترافیک DNS را از یک VPN محلی عبور می‌دهد و دامنه‌های پرخطر را `NXDOMAIN` می‌کند؛ بقیه به `1.1.1.1` ارسال می‌شود. محدودیت‌ها: فقط IPv4/UDP؛ با Private DNS / DoH مرورگر دور زده می‌شود.
- `SeparApkGuardAccessibilityService` — فقط روی صفحه‌های نصب‌کننده بسته فعال است و در صورت دیدن عنوان‌های فریبنده (یارانه، ثنا، …) **هشدار می‌دهد**؛ نصب را **مسدود نمی‌کند**.
- اسکن دستی APK (SHA-256 + مجوزها) و تحلیل ابری اختیاری با رضایت و سانسور.
- OTP Shield و مسدودسازی واقعی نصب **پیاده نشده‌اند**.

**ساخت (نیاز به Android Studio و JDK 17):**
1. پوشه `android-app/` را در Android Studio باز کنید.
2. `gradlew` در ریپو نیست: Android Studio هنگام sync آن را پیشنهاد می‌دهد، یا با Gradle نصب‌شده (≥ 8.9) دستور `gradle wrapper` را در `android-app/` بزنید.
3. آدرس سرور (برای تحلیل ابری) را در `android-app/gradle.properties` تنظیم کنید: `SEPAR_API_BASE_URL=https://your-domain` (پیش‌فرض یک placeholder است).
4. تست واحد: `./gradlew testDebugUnitTest`؛ APK آزمایشی: `Build → Build APK(s)`.
5. آیکن لانچر فعلاً آیکن سیستمی است و **امضای release تنظیم نشده** است؛ پیش از انتشار باید keystore بسازید (هرگز آن را در ریپو نگذارید).

**انتشار:** Google Play برای VPN، سرویس دسترسی‌پذیری و `FOREGROUND_SERVICE_SPECIAL_USE` فرم‌های اظهار و افشای برجسته می‌خواهد و سرویس دسترسی‌پذیری ریسک رد شدن بالایی دارد. کافه‌بازار و مایکت قوانین خودشان را دارند؛ پیش از ارسال شرایط فعلی‌شان را بررسی کنید.

---

## `ios-app/` — اپ بومی iOS (نسخه آزمایشی)

**فناوری:** SwiftUI (iOS 16+) + افزونه `SeparBankiSMSFilter` (`ILMessageFilterExtension`)؛ پروژه با XcodeGen تولید می‌شود (فایل `.xcodeproj` در ریپو نیست).

**چه چیزی را واقعاً محافظت می‌کند:**
- افزونه فیلتر پیامک پیامک‌های پرخطر را آفلاین به **Junk** می‌فرستد.
- ⚠️ **محدودیت اپل:** این فیلتر فقط برای پیامک‌های **فرستندگان ناشناس** (خارج از مخاطبین) و فقط **SMS/MMS** کار می‌کند؛ iMessage و پیام‌رسان‌ها (ایتا، تلگرام، واتساپ، …) را پوشش نمی‌دهد. کاربر باید آن را در تنظیمات فعال کند: `Settings → Messages → Unknown & Spam → Filter Unknown Senders`.
- اپ ابزار دستی تحلیل پیامک/لینک، آموزش و تحلیل ابری اختیاری (با رضایت و سانسور) دارد.
- Safari content blocker، Network Extension و فیلتر لینک **ساخته نشده‌اند**.

**ساخت (فقط روی Mac، نیاز به Xcode و حساب Apple Developer):**
```bash
brew install xcodegen
cd ios-app
xcodegen generate
open SeparBanki.xcodeproj
```
سپس `SEPAR_API_BASE_URL` را در Build Settings و تیم امضا را برای هر دو target (`SeparBanki` و `SeparBankiSMSFilter`) تنظیم کنید. آیکن (Assets)، entitlements و `PrivacyInfo.xcprivacy` هنوز در پروژه نیستند و پیش از ارسال به App Store لازم‌اند.

---

## English summary

**Separ Banki** is a Persian-first anti-phishing project: a React 19 + Vite + Tailwind web preview (PWA) served by a hardened Express backend (`server.ts`, helmet, CORS via `APP_ORIGIN`, per-minute and daily rate limits, zod validation, Gemini timeout, `/api/health`), plus *experimental, unpublished* native apps in `android-app/` (Kotlin/Compose: notification listener, local DNS VPN, installer warning) and `ios-app/` (SwiftUI + SMS Filter Extension, unknown senders only).

- Env vars: `GEMINI_API_KEY`, `GEMINI_MODEL` (default `gemini-4-hydrogen`), `GEMINI_TIMEOUT_MS` (15000), `PORT` (3000), `APP_ORIGIN`, `APP_URL`, `RATE_LIMIT_PER_MIN` (10), `DAILY_CLOUD_LIMIT` (50), `HOST_PORT` (compose only).
- Docker: `docker compose up -d --build` (see above). Health check: `GET /api/health`.
- Replace the placeholder domain `https://separbanki.ir` in `public/robots.txt`, `public/sitemap.xml` and the canonical link in `index.html` before going live.

## License

Proprietary — All Rights Reserved. See [LICENSE](./LICENSE).