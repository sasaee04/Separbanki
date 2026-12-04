# سپر بانکی — اپلیکیشن بومی iOS (SwiftUI + SMS Filter Extension)

این پوشه پروژه بومی iOS برای **سپر بانکی** است که مطابق با محدودیت‌های امنیتی رسمی اپل طراحی شده است:

## قابلیت‌های پیاده‌سازی‌شده روی iOS
1. **افزونه رسمی فیلتر پیامک (`SeparBankiSMSFilter/MessageFilterExtension.swift`):** استفاده از `ILMessageFilterExtension` اپل برای شناسایی و انتقال خودکار پیامک‌های فیشینگ (ثنا، یارانه، درگاه جعلی شاپرک) به پوشه Junk — **۱۰۰٪ آفلاین روی آیفون**.
2. **موتور تحلیل محلی Swift (`Shared/ThreatAnalyzer.swift`):** تحلیل پیامک و لینک‌ها، تشابه اسمی دامنه‌های ایرانی و هش واقعی `SHA-256` با `CryptoKit`.
3. **تحلیل عمیق ابری اختیاری (`CloudAnalyzerClient.swift` + `PiiRedactor.swift`):** فقط با تأیید صریح کاربر در پنجره رضایت و پس از سانسور خودکار اطلاعات شخصی روی آیفون.
4. **رابط فارسی RTL با حالت شب (Dark Mode):** ساخته شده با SwiftUI و پشتیبانی از iOS 16+.

## نحوه ساخت پروژه در Xcode (روی سیستم Mac)
1. ابزار [XcodeGen](https://github.com/yonaskolb/XcodeGen) را نصب کنید:
   ```bash
   brew install xcodegen
   ```
2. در پوشه `ios-app/` پروژه Xcode را بسازید:
   ```bash
   cd ios-app
   xcodegen generate
   open SeparBanki.xcodeproj
   ```
3. در تنظیمات Build Settings مقدار `SEPAR_API_BASE_URL` را به دامنه سرور وب سپر بانکی خود تغییر دهید (اختیاری؛ فقط برای تحلیل ابری).
4. تیم امضای اپل (`Signing & Capabilities`) را برای هر دو تارگت `SeparBanki` و `SeparBankiSMSFilter` تنظیم کرده و روی آیفون یا شبیه‌ساز اجرا کنید.
5. برای فعال‌سازی فیلتر خودکار پیامک روی آیفون: **Settings → Messages → Unknown & Spam → Filter Unknown Senders → فیلتر پیامک سپر بانکی**.
