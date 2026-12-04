import { ArrowRight, FileText, Lock, Mail } from 'lucide-react';

interface LegalPageProps {
  page: 'privacy' | 'terms';
  onBack: () => void;
}

export function LegalPagesView({ page, onBack }: LegalPageProps) {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <button
        type="button"
        onClick={onBack}
        className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-[var(--app-border)] bg-[var(--app-surface)] px-3.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-slate-800 cursor-pointer"
      >
        <ArrowRight className="h-4 w-4" aria-hidden="true" />
        <span>بازگشت به سامانه</span>
      </button>

      {page === 'privacy' ? (
        <article className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6 sm:p-8 space-y-6">
          <div className="flex items-center gap-3 border-b border-[var(--app-border)] pb-4">
            <Lock className="h-5 w-5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <div>
              <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
                سیاست حفظ حریم خصوصی — سپر بانکی
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                آخرین به‌روزرسانی: ۱۴۰۵/۰۹/۱۳ (2026-12-04) · نسخه ۱.۱
              </p>
            </div>
          </div>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۱. تحلیل محلی پیش‌فرض (وب، اندروید و iOS)
            </h2>
            <p>
              تحلیل پیش‌فرض پیامک‌ها، لینک‌ها و مشخصات فایل APK (از جمله محاسبه هش واقعی SHA-256 فایل)
              با فایل قوانین مشترک امضاشده به‌طور کامل روی دستگاه یا مرورگر شما اجرا می‌شود. تا زمانی که
              خودتان دکمه «تحلیل عمیق ابری» را نزنید و پنجره رضایت را تأیید نکنید، هیچ متنی به سرور
              ارسال نمی‌شود. تنها یک درخواست پس‌زمینه برای بررسی نسخه جدید قوانین امضاشده (
              <span dir="ltr" className="font-mono text-xs">GET /api/rules</span>) بدون ارسال هیچ داده شخصی
              انجام می‌شود.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۲. تحلیل عمیق ابری و پردازش توسط Google Gemini
            </h2>
            <p>
              اگر به انتخاب خودتان تحلیل ابری را درخواست کنید، پیش از ارسال، اطلاعات شخصی قابل تشخیص
              روی دستگاه شما سانسور می‌شوند (شماره کارت ۱۶ رقمی، شماره شبا، شماره تلفن، کد ملی، رمز
              پویا/کد تأیید، مبالغ و نام‌های قابل تشخیص). تنها متن سانسورشده، آدرس لینک‌ها یا فراداده APK
              (نام فایل، شناسه بسته، فهرست مجوزها و در صورت انتخاب هش SHA-256) به سرور سپر بانکی ارسال
              می‌شود و سرور آن را جهت تحلیل مهندسی اجتماعی به سرویس <strong>Google Gemini API</strong>{' '}
              منتقل می‌کند.
            </p>
            <p>
              برای جلوگیری از سوءاستفاده، سرور از توکن نشست موقت کوتاه‌عمر (در حافظه موقت برنامه)،
              محدودیت نرخ و سقف روزانه/ماهانه استفاده می‌کند.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۳. لاگ‌های سرور (بدون ذخیره متن پیام یا اطلاعات تماس)
            </h2>
            <p>
              سرور سپر بانکی هرگز متن پیام‌ها، آدرس لینک‌های بررسی‌شده، یا ایمیل و شماره تماس شما را
              در فایل‌های لاگ ثبت نمی‌کند. تنها شمارنده‌های تجمیعی غیرشخصی (تعداد کل درخواست‌های موفق
              روزانه و ماهانه برای اعمال سقف هزینه) و کدهای خطای فنی ساختاریافته ثبت می‌شوند.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۴. لیست انتظار (ذخیره‌سازی رمزنگاری‌شده، دوره نگهداری و حذف فوری)
            </h2>
            <p>
              در صورت ثبت ایمیل یا شماره موبایل در فرم «لیست انتظار»، اطلاعات تماس شما در پایگاه داده
              SQLite سرور به‌صورت <strong>رمزنگاری‌شده در حالت سکون (AES-256-GCM)</strong> همراه با یک
              هش نمک‌سودشده صرفاً جهت جلوگیری از ثبت تکراری نگهداری می‌شود و در اختیار اشخاص ثالث قرار
              نمی‌گیرد. دوره نگهداری پیش‌فرض داده‌های لیست انتظار{' '}
              <strong>۱۸۰ روز</strong> (قابل تنظیم توسط مدیر سرور) است و رکوردهای منقضی‌شده به‌طور
              خودکار پاک می‌شوند.
            </p>
            <p>
              هر زمان که بخواهید می‌توانید از طریق فرم «حذف اطلاعات از لیست انتظار» در بخش معماری و
              طرح‌ها (نقطه پایانی <span dir="ltr" className="font-mono text-xs">POST /api/waitlist/delete</span>
              ) ایمیل یا شماره موبایل خود را وارد کرده و با تأیید صریح، رکورد خود را برای همیشه پاک کنید.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۵. رفتار اپلیکیشن آزمایشی اندروید (اعلان‌ها، VPN محلی، دسترسی‌پذیری و تاریخچه)
            </h2>
            <ul className="list-disc pr-5 space-y-1.5">
              <li>
                <strong>دسترسی اعلان‌ها (NotificationListenerService):</strong> صرفاً اعلان‌های پیامک
                و پیام‌رسان‌های پشتیبانی‌شده را به‌صورت ۱۰۰٪ محلی روی گوشی تحلیل می‌کند و هرگز متن اعلان
                را به سرور نمی‌فرستد.
              </li>
              <li>
                <strong>فیلتر محلی DNS (VpnService):</strong> تونل ریموت ندارد و فقط درخواست‌های DNS
                را محلی بررسی می‌کند. دامنه‌های فیشینگ روی گوشی با{' '}
                <span dir="ltr" className="font-mono text-xs">NXDOMAIN</span> مسدود می‌شوند و سایر نام‌های
                دامنه به <strong>سرویس‌دهنده DNS انتخابی کاربر</strong> (DNS پیش‌فرض شبکه/اپراتور،
                Cloudflare، Google، Quad9 یا DNS دلخواه) ارسال می‌گردند تا آدرس IP آن‌ها دریافت شود.
                توجه: فعال بودن Private DNS اندروید یا DoH داخل مرورگر می‌تواند این فیلتر را دور بزند.
              </li>
              <li>
                <strong>سرویس دسترسی‌پذیری (AccessibilityService):</strong> صرفاً به صفحه نصب‌کننده بسته
                (Package Installer) محدود است و هیچ داده‌ای را از دستگاه خارج نمی‌کند یا برای هدف دیگری
                به‌کار نمی‌برد.
              </li>
              <li>
                <strong>تاریخچه محلی و نحوه حذف:</strong> تاریخچه بررسی‌ها و هشدارها (با سانسور اطلاعات
                شخصی) صرفاً روی حافظه محلی گوشی (یا <span dir="ltr" className="font-mono text-xs">localStorage</span>{' '}
                در نسخه وب) ذخیره می‌شود و از بخش «تنظیمات ← حذف تمام داده‌ها» هر لحظه قابل پاک‌سازی است.
              </li>
            </ul>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۶. رفتار و محدودیت اپلیکیشن آزمایشی iOS
            </h2>
            <p>
              افزونه فیلتر پیامک اپل (<span dir="ltr" className="font-mono text-xs">ILMessageFilterExtension</span>)
              در حالت آفلاین هیچ دسترسی شبکه‌ای ندارد و هیچ پیامکی را از آیفون خارج نمی‌کند. مطابق
              محدودیت سیستم‌عامل iOS، این فیلتر <strong>تنها برای پیامک‌های SMS/MMS از فرستندگان ناشناس</strong>{' '}
              (شماره‌هایی که در مخاطبین شما ذخیره نشده‌اند) عمل می‌کند و شامل مخاطبین، iMessage و
              پیام‌رسان‌هایی مانند ایتا، تلگرام یا واتساپ نمی‌شود.
            </p>
          </section>

          <section className="rounded-xl border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] p-4 space-y-1.5 text-sm text-slate-700 dark:text-slate-300">
            <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Mail className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              <span>تماس با مسئول حفاظت از داده‌ها (Data Controller)</span>
            </h2>
            <p className="text-xs sm:text-sm leading-relaxed">
              برای پرسش‌های حریم خصوصی یا درخواست حذف داده با نشانی زیر مکاتبه کنید (نشانی نمونه — پیش
              از انتشار عمومی با ایمیل واقعی اپراتور جایگزین شود):{' '}
              <span dir="ltr" className="inline-block font-mono font-semibold text-slate-900 dark:text-slate-100">
                privacy@separbanki.ir
              </span>
            </p>
          </section>
        </article>
      ) : (
        <article className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6 sm:p-8 space-y-6">
          <div className="flex items-center gap-3 border-b border-[var(--app-border)] pb-4">
            <FileText className="h-5 w-5 text-blue-700 dark:text-blue-400" aria-hidden="true" />
            <div>
              <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
                شرایط استفاده — سپر بانکی
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                آخرین به‌روزرسانی: ۱۴۰۵/۰۹/۱۳ (2026-12-04) · نسخه ۱.۱
              </p>
            </div>
          </div>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۱. ماهیت نسخه پیش‌نمایش وب و نسخه‌های آزمایشی موبایل
            </h2>
            <p>
              این وب‌اپلیکیشن یک ابزار کمکی و نسخه پیش‌نمایش وب از «سپر بانکی» است که تنها پیامک‌ها،
              لینک‌ها و مشخصات یا فایل‌های APK را که کاربر به‌صورت دستی وارد می‌کند بررسی می‌نماید.
              نسخه‌های بومی اندروید و iOS موجود در مخزن پروژه همچنان <strong>نسخه‌های آزمایشی منتشرنشده</strong>{' '}
              هستند و بسته به محدودیت‌های سیستم‌عامل (از جمله محدودیت‌های OEM در اندروید و محدودیت
              فرستندگان ناشناس در iOS) عمل می‌کنند.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۲. حدود مسئولیت و هشدار امنیتی
            </h2>
            <p>
              نتایج موتور قوانین محلی و تحلیل ابری با هدف کمک به تشخیص سریع‌تر تهدیدها ارائه می‌شود و
              تضمین صددرصدی در برابر تمامی روش‌های جدید کلاهبرداری نیست. تصمیم نهایی برای کلیک روی لینک،
              نصب نرم‌افزار یا انجام تراکنش بانکی بر عهده کاربر است. در صورت بروز حادثه بانکی، فوراً با
              بانک خود و پلیس فتا (شماره ۰۹۶۳۸۰ و وب‌سایت fata.gov.ir) تماس بگیرید.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۳. استفاده مجاز، نشست‌های موقت و سقف درخواست‌ها
            </h2>
            <p>
              برای حفظ پایداری سرویس ابری، دسترسی به تحلیل عمیق ابری مستلزم دریافت نشست موقت از سرور و
              رعایت محدودیت نرخ (به‌ازای هر IP، هر نشست و سقف روزانه/ماهانه سراسری) است. استفاده خودکار
              یا ارسال درخواست‌های مخرب مجاز نیست. در صورت تکمیل سقف ابری، تحلیل محلی در مرورگر بدون
              محدودیت به کار خود ادامه می‌دهد.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۴. مالکیت معنوی
            </h2>
            <p>
              تمامی حقوق این نرم‌افزار و محتوای آن محفوظ و متعلق به مالک اثر (Akbar Aghoch) است.
            </p>
          </section>
        </article>
      )}
    </div>
  );
}
