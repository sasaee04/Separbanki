import { useState } from 'react';
import {
  Building2,
  Check,
  CheckCircle2,
  Loader2,
  Lock,
  Shield,
  Smartphone,
  X,
} from 'lucide-react';

type PlanId = 'free' | 'family' | 'enterprise';

const PLANS: ReadonlyArray<{
  id: PlanId;
  audience: string;
  name: string;
  price: string;
  statusNote: string;
  features: string[];
}> = [
  {
    id: 'free',
    audience: 'برای استفاده فردی و شروع سریع',
    name: 'سپر رایگان (Freemium)',
    price: 'رایگان همیشگی',
    statusNote: 'تحلیلگر دستی وب فعال است · نسخهٔ آزمایشی اپ اندروید و فیلتر پیامک iOS در حال تست‌اند (هنوز منتشر نشده)',
    features: [
      'تحلیل محلی پیامک، لینک و هش SHA-256 فایل APK در مرورگر (فعال)',
      'شنود اعلان پیامک و پیام‌رسان‌ها و فیلتر DNS در نسخهٔ آزمایشی اپ اندروید (در حال تست، منتشر نشده)',
      'ظرفیت برنامه‌ریزی‌شده تا ۲ گوشی در محافظ خانواده (پیش‌نمایش)',
      'تحلیل عمیق ابری اختیاری پس از سانسور اطلاعات شخصی',
    ],
  },
  {
    id: 'family',
    audience: 'برای محافظت از والدین و اعضای خانواده',
    name: 'پلاس خانواده',
    price: '۴۹ هزار تومان / ماهانه (قیمت پیشنهادی زمان انتشار)',
    statusNote: 'بخشی از قابلیت‌ها در نسخهٔ آزمایشی اندروید هست؛ پلن پولی هنوز فعال نیست',
    features: [
      'ظرفیت برنامه‌ریزی‌شده تا ۵ گوشی هم‌زمان در محافظ خانواده (پیش‌نمایش)',
      'هشدار هنگام نصب APK مشکوک در اندروید (نسخهٔ آزمایشی؛ نصب را مسدود نمی‌کند — مسدودسازی واقعی هنوز پیاده نشده)',
      'محافظ رمز پویا (OTP Shield) با فایروال محلی روی دستگاه (به‌زودی)',
      'هشدار لحظه‌ای به گوشی مدیر خانواده پیش از کلیک والدین (به‌زودی)',
    ],
  },
  {
    id: 'enterprise',
    audience: 'برای بانک‌ها، نئوبانک‌ها و سوپراپ‌های پرداخت',
    name: 'نسخه سازمانی و SDK بانکی (B2B2C)',
    price: 'قرارداد سازمانی',
    statusNote: 'در دست توسعه · ثبت‌نام برای جلسه معرفی و پایلوت',
    features: [
      'ادغام SDK امنیتی داخل همراه بانک به‌صورت White-Label (به‌زودی)',
      'ظرفیت برنامه‌ریزی‌شده تا ۲۰ دستگاه آزمایشی در پنل پایلوت (پیش‌نمایش)',
      'کاهش پرونده‌های کلاهبرداری فیشینگ و تماس‌های پشتیبانی بانکی',
      'فید به‌روزرسانی دامنه‌های فیشینگ بانکی ایران (به‌زودی)',
    ],
  },
];

interface ArchitecturePlansViewProps {
  onOpenPrivacy: () => void;
}

export function ArchitecturePlansView({ onOpenPrivacy }: ArchitecturePlansViewProps) {
  const [waitlistPlan, setWaitlistPlan] = useState<PlanId | null>(null);
  const [contact, setContact] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submittedPlan, setSubmittedPlan] = useState<PlanId | null>(null);
  const [submitSuccessMessage, setSubmitSuccessMessage] = useState<string | null>(null);

  const selectedPlanObj = PLANS.find((p) => p.id === waitlistPlan);

  const handleOpenWaitlist = (planId: PlanId) => {
    setWaitlistPlan(planId);
    setSubmitError(null);
    setSubmitSuccessMessage(null);
  };

  const handleSubmitWaitlist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!waitlistPlan) return;
    setSubmitError(null);

    const trimmed = contact.trim();
    if (!trimmed) {
      setSubmitError('لطفاً نشانی ایمیل یا شماره موبایل معتبر خود را وارد کنید.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/waitlist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: waitlistPlan, contact: trimmed }),
      });
      const data = (await res.json()) as { message?: string; error?: string };
      if (!res.ok) {
        setSubmitError(data.error || 'ثبت اطلاعات در لیست انتظار ناموفق بود.');
        return;
      }
      setSubmittedPlan(waitlistPlan);
      setSubmitSuccessMessage(
        data.message || 'اطلاعات تماس شما با موفقیت در لیست انتظار سپر بانکی ثبت شد.',
      );
      setContact('');
    } catch {
      setSubmitError('خطا در برقراری ارتباط با سرور. لطفاً دوباره تلاش کنید.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
          معماری واقعی، وضعیت اپ‌های موبایل و لیست انتظار
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          شفافیت کامل درباره آنچه هم‌اکنون در نسخه وب اجرا می‌شود و وضعیت نسخه‌های آزمایشی اپ‌های موبایل (اندروید و iOS) که هنوز منتشر نشده‌اند.
        </p>
      </div>

      {/* Honest Architecture & Privacy Matrix */}
      <section
        aria-labelledby="arch-table-heading"
        className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] overflow-hidden"
      >
        <div className="border-b border-[var(--app-border)] px-5 py-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-slate-700 dark:text-slate-300" aria-hidden="true" />
            <h2 id="arch-table-heading" className="text-base font-bold text-slate-900 dark:text-slate-100">
              وضعیت لایه‌های فنی و سیاست واقعی حریم خصوصی
            </h2>
          </div>
          <button
            type="button"
            onClick={onOpenPrivacy}
            className="text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
          >
            مطالعه سیاست کامل حریم خصوصی
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-right text-sm">
            <thead className="bg-slate-50 dark:bg-[#0B1120] text-xs font-semibold text-slate-600 dark:text-slate-400 border-b border-[var(--app-border)]">
              <tr>
                <th className="px-5 py-3.5">لایه / قابلیت</th>
                <th className="px-5 py-3.5">وضعیت فعلی</th>
                <th className="px-5 py-3.5">فناوری و نحوه عملکرد</th>
                <th className="px-5 py-3.5">رفتار واقعی حریم خصوصی</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--app-border)] text-slate-700 dark:text-slate-300">
              <tr>
                <td className="px-5 py-4 font-bold text-slate-900 dark:text-slate-100">
                  موتور قوانین محلی وب + هش SHA-256
                </td>
                <td className="px-5 py-4 whitespace-nowrap font-semibold text-emerald-700 dark:text-emerald-400">
                  فعال در نسخه وب
                </td>
                <td className="px-5 py-4 leading-relaxed">
                  بررسی دستی متن پیامک، دامنه لینک‌ها (تشابه اسمی شاپرک، ثنا و بانک‌ها)، مجوزهای APK و
                  محاسبه هش واقعی SHA-256 فایل با{' '}
                  <span dir="ltr" className="inline-block font-mono text-xs">
                    Web Crypto API
                  </span>
                  .
                </td>
                <td className="px-5 py-4 text-emerald-800 dark:text-emerald-300 font-medium">
                  ۱۰۰٪ داخل مرورگر شما؛ بدون ارسال هیچ داده‌ای به سرور
                </td>
              </tr>
              <tr>
                <td className="px-5 py-4 font-bold text-slate-900 dark:text-slate-100">
                  تحلیل عمیق ابری با هوش مصنوعی
                </td>
                <td className="px-5 py-4 whitespace-nowrap font-semibold text-blue-700 dark:text-blue-400">
                  فعال (اختیاری)
                </td>
                <td className="px-5 py-4 leading-relaxed">
                  درخواست اختیاری به سرور سپر بانکی و مدل هوش مصنوعی Gemini برای تحلیل مهندسی اجتماعی
                  پیچیده؛ همراه با محدودیت نرخ و اعتبارسنجی سرور.
                </td>
                <td className="px-5 py-4 text-slate-800 dark:text-slate-200 font-medium">
                  فقط با تأیید صریح هر درخواست + سانسور خودکار کارت، شبا، تلفن، کد ملی، رمز پویا و مبلغ
                  پیش از ارسال؛ بدون لاگ کردن متن در سرور
                </td>
              </tr>
              <tr>
                <td className="px-5 py-4 font-bold text-slate-900 dark:text-slate-100">
                  شنود اعلان، Local VPN/DNS و توقف نصب APK
                </td>
                <td className="px-5 py-4 whitespace-nowrap font-semibold text-amber-700 dark:text-amber-400">
                  نسخهٔ آزمایشی اندروید (منتشر نشده)
                </td>
                <td className="px-5 py-4 leading-relaxed">
                  <span dir="ltr" className="inline-block font-mono text-xs">
                    NotificationListenerService
                  </span>
                  ،{' '}
                  <span dir="ltr" className="inline-block font-mono text-xs">
                    Local VPN/DNS
                  </span>{' '}
                  و{' '}
                  <span dir="ltr" className="inline-block font-mono text-xs">
                    AccessibilityService
                  </span>{' '}
                  در اپ بومی اندروید: فیلتر DNS دامنه‌های فیشینگ را مسدود می‌کند؛ اعلان‌ها و صفحهٔ نصب APK فقط هشدار می‌دهند.
                </td>
                <td className="px-5 py-4 text-slate-600 dark:text-slate-400">
                  در این نسخه وب پیاده‌سازی نشده است و دسترسی به گوشی ندارد
                </td>
              </tr>
              <tr>
                <td className="px-5 py-4 font-bold text-slate-900 dark:text-slate-100">
                  مدل روی دستگاه (TFLite/ONNX) و SDK بانکی
                </td>
                <td className="px-5 py-4 whitespace-nowrap font-semibold text-amber-700 dark:text-amber-400">
                  به‌زودی (نقشه راه)
                </td>
                <td className="px-5 py-4 leading-relaxed">
                  مدل فشرده روی دستگاه (<span dir="ltr" className="font-mono text-xs">TFLite / ONNX</span>)
                  برای دسته‌بندی آفلاین در اندروید و بسته{' '}
                  <span dir="ltr" className="font-mono text-xs">Bank SDK</span> جهت ادغام در همراه بانک‌ها.
                </td>
                <td className="px-5 py-4 text-slate-600 dark:text-slate-400">
                  در دست توسعه برای انتشار اپلیکیشن بومی
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* Android vs iOS Realistic Roadmap */}
      <section aria-labelledby="os-compare-heading" className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <article className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2
              id="os-compare-heading"
              className="text-base font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2"
            >
              <Smartphone className="h-4 w-4 text-slate-700 dark:text-slate-300" aria-hidden="true" />
              اپلیکیشن اندروید (نسخهٔ آزمایشی)
            </h2>
            <span className="text-xs font-bold text-amber-700 dark:text-amber-400">در حال تست · منتشر نشده</span>
          </div>
          <ul className="space-y-2 text-sm text-slate-700 dark:text-slate-300 list-disc pr-5 leading-relaxed">
            <li>فیلتر DNS محلی با VpnService که دامنه‌های فیشینگ را مسدود (NXDOMAIN) می‌کند؛ با DNS خصوصی یا DoH مرورگر ممکن است دور زده شود</li>
            <li>هشدار روی صفحهٔ نصب APK مشکوک با سرویس دسترسی‌پذیری (فقط هشدار می‌دهد و نصب را متوقف نمی‌کند) و اسکن دستی مجوزها و SHA-256</li>
            <li>شنود اعلان پیامک، ایتا، روبیکا، بله، تلگرام و واتساپ روی خود گوشی (محافظ رمز پویا هنوز پیاده نشده)</li>
            <li>اتصال واقعی «محافظ خانواده» با کد اتصال یک‌بارمصرف بین گوشی‌ها (هنوز پیاده نشده)</li>
          </ul>
        </article>

        <article className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Shield className="h-4 w-4 text-slate-700 dark:text-slate-300" aria-hidden="true" />
              نسخه iOS (آیفون)
            </h2>
            <span className="text-xs font-bold text-amber-700 dark:text-amber-400">
              نسخهٔ آزمایشی (ساخت فقط روی Mac) · متناسب با محدودیت اپل
            </span>
          </div>
          <ul className="space-y-2 text-sm text-slate-700 dark:text-slate-300 list-disc pr-5 leading-relaxed">
            <li>افزونهٔ رسمی فیلتر پیامک اپل (SMS Filter Extension) که پیامک پرخطر را به Junk می‌فرستد؛ فقط برای فرستندگان ناشناس (خارج از مخاطبین) و فقط SMS/MMS، نه iMessage یا پیام‌رسان‌ها</li>
            <li>افزونهٔ Safari برای بررسی لینک هنوز ساخته نشده است (به‌زودی)</li>
            <li>دریافت هشدارهای لحظه‌ای «محافظ خانواده» روی آیفون مدیر خانواده (هنوز پیاده نشده)</li>
            <li>هم‌اکنون قابل استفاده به‌صورت وب‌اپلیکیشن PWA روی آیفون</li>
          </ul>
        </article>
      </section>

      {/* Plans & Honest Waitlist */}
      <section aria-labelledby="plans-heading" className="space-y-4">
        <div>
          <h2 id="plans-heading" className="text-lg font-bold text-slate-900 dark:text-slate-100">
            طرح‌های برنامه‌ریزی‌شده و ثبت‌نام در لیست انتظار
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            پرداخت آنلاین در نسخه پیش‌نمایش وب غیرفعال است و سقف تعداد دستگاه‌ها (۲، ۵ و ۲۰) صرفاً
            به‌عنوان مشخصات پیش‌نمایش طرح‌های آینده نمایش داده می‌شود. برای دریافت دسترسی زودهنگام در
            لیست انتظار ثبت‌نام کنید.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {PLANS.map((plan) => {
            const isRegistered = submittedPlan === plan.id;
            return (
              <article
                key={plan.id}
                className="flex flex-col justify-between rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6 transition-colors"
              >
                <div className="space-y-4">
                  <div>
                    <p className="text-xs text-slate-500 dark:text-slate-400">{plan.audience}</p>
                    <h3 className="mt-1 text-lg font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                      {plan.id === 'enterprise' && (
                        <Building2
                          className="h-4 w-4 text-slate-700 dark:text-slate-300"
                          aria-hidden="true"
                        />
                      )}
                      {plan.name}
                    </h3>
                    <p className="mt-2 text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                      {plan.price}
                    </p>
                    <p className="mt-1 text-xs font-medium text-amber-700 dark:text-amber-400">
                      {plan.statusNote}
                    </p>
                  </div>

                  <ul className="space-y-2.5 border-t border-[var(--app-border)] pt-4 text-sm text-slate-700 dark:text-slate-300">
                    {plan.features.map((feat) => (
                      <li key={feat} className="flex items-start gap-2">
                        <Check
                          className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400"
                          aria-hidden="true"
                        />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <button
                  type="button"
                  onClick={() => handleOpenWaitlist(plan.id)}
                  className={`mt-6 min-h-[44px] w-full rounded-xl px-4 py-2.5 text-sm font-semibold transition-colors cursor-pointer ${
                    isRegistered
                      ? 'bg-emerald-700 text-white hover:bg-emerald-800'
                      : 'bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-500'
                  }`}
                >
                  {isRegistered ? 'در لیست انتظار ثبت شد' : 'ثبت‌نام در لیست انتظار'}
                </button>
              </article>
            );
          })}
        </div>
      </section>

      {/* Waitlist Registration Dialog */}
      {waitlistPlan && selectedPlanObj && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="waitlist-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4"
        >
          <div className="w-full max-w-md rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6 space-y-5 shadow-2xl">
            <div className="flex items-start justify-between gap-3 border-b border-[var(--app-border)] pb-3">
              <div>
                <h2
                  id="waitlist-dialog-title"
                  className="text-base font-bold text-slate-900 dark:text-slate-100"
                >
                  ثبت‌نام در لیست انتظار — {selectedPlanObj.name}
                </h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  تنها ایمیل یا شماره موبایل شما برای اطلاع‌رسانی زمان انتشار ثبت می‌شود.
                </p>
              </div>
              <button
                type="button"
                aria-label="بستن پنجره لیست انتظار"
                onClick={() => setWaitlistPlan(null)}
                className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            {submitSuccessMessage ? (
              <div className="space-y-4">
                <div
                  role="status"
                  className="flex items-start gap-2.5 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 p-4 text-sm text-emerald-950 dark:text-emerald-100"
                >
                  <CheckCircle2
                    className="h-5 w-5 shrink-0 text-emerald-700 dark:text-emerald-400 mt-0.5"
                    aria-hidden="true"
                  />
                  <span>{submitSuccessMessage}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setWaitlistPlan(null)}
                  className="min-h-[42px] w-full rounded-xl bg-slate-900 dark:bg-blue-600 py-2 text-sm font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 cursor-pointer"
                >
                  بستن
                </button>
              </div>
            ) : (
              <form onSubmit={(e) => void handleSubmitWaitlist(e)} noValidate className="space-y-4">
                <div>
                  <label
                    htmlFor="waitlist-contact"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    ایمیل یا شماره موبایل
                  </label>
                  <input
                    id="waitlist-contact"
                    type="text"
                    dir="ltr"
                    value={contact}
                    onChange={(e) => setContact(e.target.value)}
                    placeholder="name@example.com یا 09123456789"
                    className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3.5 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
                  />
                </div>

                {submitError && (
                  <p role="alert" className="text-xs font-medium text-red-700 dark:text-red-400">
                    {submitError}
                  </p>
                )}

                <div className="flex items-center justify-end gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={() => setWaitlistPlan(null)}
                    className="min-h-[42px] rounded-xl border border-[var(--app-border)] px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    انصراف
                  </button>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-slate-900 dark:bg-blue-600 px-5 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 disabled:opacity-60 cursor-pointer"
                  >
                    {submitting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                    <span>{submitting ? 'در حال ثبت...' : 'ثبت در لیست انتظار'}</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
