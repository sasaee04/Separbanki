# سپر بانکی — اپلیکیشن بومی اندروید (Kotlin / Jetpack Compose)

این پوشه پروژه کامل و آماده بیلد اندروید (Android Studio) برای **سپر بانکی** است که لایه‌های محافظت واقعی روی گوشی را پیاده‌سازی می‌کند:

## قابلیت‌های پیاده‌سازی‌شده روی اندروید
1. **موتور تحلیل محلی فارسی (`ThreatAnalyzer.kt`):** تشخیص پیامک‌های جعلی (ثنا، یارانه، سهام عدالت، بسته پستی)، تشابه اسمی دامنه‌های شاپرک و بانک‌های ایران، و اسکن واقعی مجوزها و هش **SHA-256** فایل‌های APK (با `PackageManager` و `MessageDigest`).
2. **سپر اعلان‌ها (`SeparNotificationListenerService.kt`):** بررسی ۱۰۰٪ محلی اعلان‌های پیامک، ایتا، روبیکا، بله، تلگرام و واتساپ روی گوشی بدون خروج متن از دستگاه.
3. **فیلتر محلی DNS بدون روت (`SeparLocalVpnService.kt`):** استفاده از `VpnService` اندروید برای رهگیری کوئری‌های DNS و مسدودسازی فوری دامنه‌های فیشینگ با `NXDOMAIN`.
4. **نگهبان نصب فایل APK (`SeparApkGuardAccessibilityService.kt`):** محدود به پنجره `PackageInstaller` جهت هشدار فوری هنگام نصب فایل‌های مشکوک با عناوین فریبنده.
5. **تحلیل عمیق ابری اختیاری (`CloudAnalyzerClient.kt` + `PiiRedactor.kt`):** تنها با تأیید صریح کاربر در پنجره رضایت و پس از سانسور خودکار شماره کارت، شبا، تلفن، کد ملی، رمز پویا، مبلغ و نام‌ها روی گوشی.

## نحوه باز کردن و ساخت APK در Android Studio
1. نرم‌افزار **Android Studio (Ladybug / Meerkat یا جدیدتر)** را باز کرده و پوشه `android-app/` را انتخاب کنید.
2. در فایل `android-app/gradle.properties` آدرس سرور استقراریافته وب خود را تنظیم کنید (اختیاری؛ فقط برای تحلیل ابری):
   ```properties
   SEPAR_API_BASE_URL=https://your-separ-banki-domain.ir
   ```
3. برای اجرای تست‌های واحد Kotlin:
   ```bash
   ./gradlew testDebugUnitTest
   ```
4. برای ساخت نسخه نصبی آزمایشی (Debug APK) یا انتشار (Release AAB):
   - از منوی **Build → Build Bundle(s) / APK(s) → Build APK(s)** استفاده کنید.
5. پس از نصب روی گوشی واقعی، می‌توانید هر یک از ۳ لایه (دسترسی اعلان‌ها، فیلتر محلی DNS و نگهبان نصب APK) را به انتخاب خودتان از داشبورد فعال کنید.

## نکته انتشار در فروشگاه‌ها
در صورت انتشار در Google Play، کافه‌بازار یا مایکت، استفاده از `AccessibilityService` و `NotificationListenerService` نیازمند ثبت فرم افشای دسترسی (Prominent Disclosure) و لینک سیاست حریم خصوصی است.
