import { ArrowRight, FileText, Lock } from 'lucide-react';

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
                آخرین به‌روزرسانی: نسخه ۱.۰ (پیش‌نمایش وب)
              </p>
            </div>
          </div>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۱. تحلیل محلی پیش‌فرض در مرورگر شما
            </h2>
            <p>
              تحلیل پیش‌فرض پیامک‌ها، لینک‌ها و مشخصات فایل APK (از جمله محاسبه هش واقعی SHA-256 فایل)
              به‌طور کامل داخل مرورگر شما اجرا می‌شود. تا زمانی که خودتان دکمه «تحلیل عمیق ابری» را نزنید
              و پنجره رضایت را تأیید نکنید، هیچ متنی به سرور ارسال نمی‌شود.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۲. تحلیل عمیق ابری (کاملاً اختیاری و با سانسور سمت کاربر)
            </h2>
            <p>
              اگر به انتخاب خودتان تحلیل ابری با هوش مصنوعی (Gemini) را درخواست کنید، پیش از ارسال،
              داده‌های شخصی قابل تشخیص در مرورگر شما حذف و جایگزین می‌شوند؛ از جمله شماره کارت ۱۶ رقمی،
              شماره شبا، شماره تلفن، کد ملی، رمز پویا/کد تأیید، مبالغ و نام‌های قابل تشخیص. لینک‌ها و
              دامنه‌ها برای بررسی دقیق فیشینگ بدون تغییر ارسال می‌شوند.
            </p>
            <p>
              سرور سپر بانکی متن پیام‌ها را در لاگ‌ها یا پایگاه داده ذخیره نمی‌کند و صرفاً درخواست را برای
              دریافت پاسخ به سرویس هوش مصنوعی منتقل می‌نماید.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۳. ذخیره‌سازی محلی در مرورگر (LocalStorage)
            </h2>
            <p>
              تاریخچه بررسی‌های شما، فهرست پیش‌نمایش اعضای خانواده و تنظیمات ظاهری (مانند حالت شب) تنها در
              حافظه محلی مرورگر خودتان (localStorage) نگهداری می‌شود. هر زمان که بخواهید می‌توانید از بخش
              تنظیمات از داده‌های خود خروجی JSON بگیرید یا تمام آن‌ها را برای همیشه پاک کنید.
            </p>
          </section>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۴. فهرست انتظار (Waitlist)
            </h2>
            <p>
              در صورت ثبت ایمیل یا شماره موبایل در فرم «لیست انتظار»، این اطلاعات صرفاً برای اطلاع‌رسانی
              درباره انتشار اپلیکیشن‌های موبایل (اندروید و iOS) و سرویس‌های آینده استفاده می‌شود و در اختیار اشخاص ثالث قرار
              نمی‌گیرد.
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
                آخرین به‌روزرسانی: نسخه ۱.۰ (پیش‌نمایش وب)
              </p>
            </div>
          </div>

          <section className="space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-7">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              ۱. ماهیت نسخه پیش‌نمایش وب
            </h2>
            <p>
              این وب‌اپلیکیشن یک ابزار کمکی و نسخه پیش‌نمایش وب از «سپر بانکی» است که تنها پیامک‌ها،
              لینک‌ها و مشخصات یا فایل‌های APK را که کاربر به‌صورت دستی وارد می‌کند بررسی می‌نماید.
              قابلیت‌های محافظت خودکار روی دستگاه (مانند شنود اعلان، Local VPN/DNS و مسدودسازی نصب APK)
              در این نسخه وب فعال نیستند؛ نسخه‌های آزمایشی اپ بومی اندروید و افزونهٔ فیلتر پیامک iOS هنوز منتشر نشده‌اند.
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
              ۳. استفاده مجاز و محدودیت درخواست‌ها
            </h2>
            <p>
              برای حفظ پایداری سرویس ابری، تعداد درخواست‌های تحلیل عمیق ابری و ثبت‌نام لیست انتظار دارای
              محدودیت نرخ (Rate Limit) است. استفاده خودکار یا ارسال درخواست‌های مخرب مجاز نیست.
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
