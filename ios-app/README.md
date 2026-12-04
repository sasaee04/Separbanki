# سپر بانکی — اپلیکیشن بومی iOS (SwiftUI + ILMessageFilterExtension)

این پوشه کد منبع اپلیکیشن بومی iOS **سپر بانکی** (`ir.separbanki.ios`) همراه با افزونه آفلاین فیلتر پیامک (`ir.separbanki.ios.smsfilter`) است که هنوز در App Store منتشر نشده و برای ساخت روی macOS/Xcode آماده شده است.

## قابلیت‌ها و محدودیت‌های صادقانه iOS

- **افزونه آفلاین فیلتر پیامک (`ILMessageFilterExtension`):**
  - طبق معماری امنیتی اپل، این افزونه **فقط پیامک‌های SMS و MMS دریافتی از فرستنده‌های ناشناس (خارج از لیست مخاطبین)** را بررسی می‌کند و پیام‌های پرخطر را به پوشه **Junk** می‌فرستد.
  - به **iMessage**، مخاطبین ذخیره‌شده و پیام‌رسان‌هایی مانند تلگرام، ایتا، واتساپ و روبیکا دسترسی ندارد.
  - ۱۰۰٪ آفلاین است و هیچ دسترسی شبکه‌ای ندارد؛ متن پیامک هرگز از آیفون خارج نمی‌شود.
- **موتور قوانین مشترک (`shared/rules/rules.v1.json`):**
  - از طریق `RulesRepository.swift` قوانین مشترک را از Bundle (و کش App Group `group.ir.separbanki.shared`) می‌خواند.
  - اپلیکیشن اصلی می‌تواند قوانین امضاشده (`Ed25519` با `CryptoKit`) را در پس‌زمینه از `GET /api/rules` دریافت کند؛ افزونه پیامک کاملاً آفلاین می‌ماند.
- **تحلیل عمیق ابری اختیاری (`CloudAnalyzerClient.swift`):**
  - با دریافت توکن کوتاه‌مدت `X-Separ-Client` از `POST /api/session` (فقط در RAM) و پس از سانسور محلی PII و تأیید دستی کاربر.
- **مواردی که در این نسخه وجود ندارند (صداقت کامل):**
  - Safari Web Extension و Network Extension (VPN/DNS) در این نسخه پیاده‌سازی نشده‌اند.
- **آمادگی App Store:**
  - `Assets.xcassets` شامل `AppIcon` (۱۰۲۴×۱۰۲۴) و `AccentColor`.
  - فایل‌های `entitlements` (App Group `group.ir.separbanki.shared`) و دو فایل `PrivacyInfo.xcprivacy` برای هر دو Target (`SeparBanki` و `SeparBankiSMSFilter`).

---

## ساخت و اجرای تست‌ها روی macOS

```bash
# ۱. همگام‌سازی قوانین مشترک از ریشه مخزن
npm run rules:sync

# ۲. نصب XcodeGen (یک‌بار)
brew install xcodegen

# ۳. تولید فایل پروژه Xcode
cd ios-app
xcodegen generate

# ۴. اجرای تست‌های واحد (شامل ۱۳ تست طلایی مشترک + تأیید امضای Ed25519) بدون نیاز به گواهی امضا
xcodebuild test \
  -project SeparBanki.xcodeproj \
  -scheme SeparBanki \
  -destination 'platform=iOS Simulator,name=iPhone 16' \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO
```

همچنین یک گردش‌کار خودکار GitHub Actions روی macOS در `.github/workflows/ios-ci.yml` تعریف شده است.
