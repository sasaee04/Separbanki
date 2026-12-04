import { useState } from 'react';
import {
  CheckCircle2,
  Globe,
  Info,
  KeyRound,
  MessageSquareWarning,
  PackageCheck,
  ShieldAlert,
  WifiOff,
} from 'lucide-react';
import type { ShieldLayerId, ThreatChannel } from '../security/analyzer';
import type { ThreatLogEntry } from '../data/seedData';

interface PhoneScenario {
  id: ShieldLayerId;
  tabLabel: string;
  osHook: string;
  incomingApp: string;
  incomingTitle: string;
  incomingContent: string;
  interceptBannerTitle: string;
  interceptBannerBody: string;
  primaryButtonLabel: string;
  channel: ThreatChannel;
  snippet: string;
}

const SCENARIOS: PhoneScenario[] = [
  {
    id: 'sms',
    tabLabel: 'پیامک ثنا',
    osHook: 'NotificationListenerService + قوانین محلی فارسی (نسخهٔ آزمایشی اندروید)',
    incomingApp: 'پیام‌رسان ایتا · فرستنده ناشناس',
    incomingTitle: 'ابلاغیه قضایی فوری (0935***2811)',
    incomingContent:
      'علیه شما پرونده ثبت شده است. تا ۲ ساعت آینده وارد لینک adliran-sana.top شوید تا حساب شما مسدود نشود.',
    interceptBannerTitle: 'هشدار قرمز سپر بانکی: پیام کلاهبرداری است',
    interceptBannerBody:
      'ارسال ادعای قضایی از خط شخصی همراه با تهدید به مسدودی حساب. لینک غیرفعال شد.',
    primaryButtonLabel: 'حذف پیام و مسدودسازی فرستنده',
    channel: 'ایتا',
    snippet: 'adliran-sana.top (ارسال از 0935***2811)',
  },
  {
    id: 'link',
    tabLabel: 'درگاه جعلی شاپرک',
    osHook: 'Local VPN و فیلتر DNS بدون روت (نسخهٔ آزمایشی اندروید)',
    incomingApp: 'مرورگر کروم · درگاه پرداخت',
    incomingTitle: 'shaparak-ir.xyz/payment',
    incomingContent:
      'درگاه پرداخت مبلغ ۲,۰۰۰ تومان هزینه ثبت آدرس مرسوله پستی — شماره کارت، CVV2 و رمز پویا را وارد کنید.',
    interceptBannerTitle: 'صفحه پرداخت جعلی مسدود شد!',
    interceptBannerBody:
      'این آدرس (.xyz) تقلید از شاپرک واقعی (shaparak.ir) است. Local VPN پیش از بارگذاری صفحه اتصال را قطع کرد.',
    primaryButtonLabel: 'بازگشت امن و بستن صفحه',
    channel: 'مرورگر',
    snippet: 'https://shaparak-ir.xyz/payment',
  },
  {
    id: 'apk',
    tabLabel: 'نصب APK یارانه',
    osHook: 'AccessibilityService + هشدار صفحهٔ نصب (نسخهٔ آزمایشی؛ نصب را مسدود نمی‌کند)',
    incomingApp: 'نصب‌کننده بسته اندروید',
    incomingTitle: 'استعلام-یارانه-جدید.apk',
    incomingContent:
      'این برنامه درخواست مجوزهای: خواندن تمام پیامک‌ها (READ_SMS)، سرویس دسترسی‌پذیری و نمایش روی برنامه‌های دیگر را دارد.',
    interceptBannerTitle: 'نصب خودکار متوقف شد (بدافزار بانکی)',
    interceptBannerBody:
      'برنامه استعلام یارانه هیچ نیازی به خواندن پیامک رمز پویا ندارد. فایل در قرنطینه قرار گرفت.',
    primaryButtonLabel: 'پاک‌سازی کامل فایل APK',
    channel: 'نصب APK',
    snippet: 'استعلام-یارانه-جدید.apk (READ_SMS + Accessibility)',
  },
  {
    id: 'otp',
    tabLabel: 'سرقت رمز پویا',
    osHook: 'محافظ رمز پویا (OTP Shield) + فایروال محلی (هنوز پیاده نشده)',
    incomingApp: 'پایش پس‌زمینه اندروید',
    incomingTitle: 'دریافت رمز پویا از بانک ملی: ******',
    incomingContent:
      'اپلیکیشن پس‌زمینه مشکوک بلافاصله پس از ورود پیامک رمز پویا تلاش کرد محتوای پیامک را به سرور خارجی بفرستد.',
    interceptBannerTitle: 'اینترنت برنامه جاسوس در لحظه قطع شد!',
    interceptBannerBody:
      'سپر رمز پویا اجازه خروج پیامک بانکی از گوشی را نداد. حساب شما کاملاً سالم ماند.',
    primaryButtonLabel: 'حذف اپلیکیشن مخرب از گوشی',
    channel: 'نصب APK',
    snippet: 'قطع ارتباط سرور خارجی هنگام دریافت رمز پویا',
  },
];

const SCENARIO_ICONS: Record<ShieldLayerId, typeof MessageSquareWarning> = {
  sms: MessageSquareWarning,
  link: Globe,
  apk: PackageCheck,
  otp: KeyRound,
};

interface PhoneSimulatorViewProps {
  onLogIntercept: (entry: Omit<ThreatLogEntry, 'id' | 'timestamp'>) => void;
  onGoToPlans: () => void;
}

export function PhoneSimulatorView({ onLogIntercept, onGoToPlans }: PhoneSimulatorViewProps) {
  const [activeId, setActiveId] = useState<ShieldLayerId>('link');
  const [resolvedMap, setResolvedMap] = useState<Record<string, boolean>>({});

  const scenario = SCENARIOS.find((s) => s.id === activeId) ?? SCENARIOS[0];
  const isResolved = Boolean(resolvedMap[scenario.id]);

  const handleConfirmBlock = () => {
    setResolvedMap((prev) => ({ ...prev, [scenario.id]: true }));
    onLogIntercept({
      title: `شبیه‌ساز آموزشی اندروید: ${scenario.interceptBannerTitle}`,
      channel: scenario.channel,
      layerId: scenario.id,
      verdict: 'dangerous',
      riskScore: 97,
      targetSnippet: scenario.snippet,
      detail: scenario.interceptBannerBody,
      actionTaken: 'مسدود شد',
      deviceOwner: 'شبیه‌ساز آموزشی',
    });
  };

  return (
    <div className="space-y-6">
      {/* Honest Coming-Soon Banner */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between rounded-2xl border border-amber-300 dark:border-amber-800 bg-amber-50/80 dark:bg-amber-950/35 p-4 text-xs sm:text-sm text-amber-950 dark:text-amber-100">
        <div className="flex items-start gap-2.5">
          <Info className="h-5 w-5 shrink-0 mt-0.5 text-amber-700 dark:text-amber-400" aria-hidden="true" />
          <div>
            <p className="font-bold">پیش‌نمایش تعاملی اپ بومی اندروید (نسخهٔ آزمایشی، منتشر نشده)</p>
            <p className="mt-0.5 text-xs text-amber-900/90 dark:text-amber-200/90 leading-relaxed">
              این صفحه صرفاً شبیه‌ساز آموزشی عملکرد محافظت خودکار روی گوشی اندروید است و دسترسی واقعی به
              پیامک‌ها یا شبکه دستگاه شما ندارد.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onGoToPlans}
          className="inline-flex min-h-[38px] items-center justify-center rounded-xl bg-amber-900 dark:bg-amber-500 px-3.5 py-1.5 text-xs font-semibold text-white dark:text-slate-950 hover:bg-amber-800 dark:hover:bg-amber-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          ثبت‌نام در لیست انتظار اندروید
        </button>
      </div>

      <div>
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
          شبیه‌ساز اپلیکیشن اندروید (آموزشی)
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          طراحی تجربه کاربری هشدار لحظه‌ای در اپ بومی اندروید برای نمایش ساده و قابل فهم به همه
          اعضای خانواده.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 items-start">
        {/* Scenario Controls Column */}
        <div className="lg:col-span-7 space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {SCENARIOS.map((item) => {
              const Icon = SCENARIO_ICONS[item.id];
              const active = item.id === activeId;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveId(item.id)}
                  className={`flex flex-col items-start gap-2 rounded-2xl border p-4 text-right transition-colors cursor-pointer ${
                    active
                      ? 'border-slate-900 bg-slate-900 text-white dark:border-blue-500 dark:bg-blue-600'
                      : 'border-[var(--app-border)] bg-[var(--app-surface)] text-slate-900 dark:text-slate-100 hover:border-slate-400 dark:hover:border-slate-600'
                  }`}
                >
                  <div className="flex w-full items-center justify-between">
                    <Icon
                      className={`h-5 w-5 ${active ? 'text-white' : 'text-slate-700 dark:text-slate-300'}`}
                      aria-hidden="true"
                    />
                    {resolvedMap[item.id] && (
                      <span
                        className={`text-xs font-semibold ${
                          active ? 'text-emerald-200' : 'text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        تست شد
                      </span>
                    )}
                  </div>
                  <p className="text-sm font-bold">{item.tabLabel}</p>
                  <p
                    className={`text-xs leading-relaxed ${
                      active ? 'text-slate-200' : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {item.osHook}
                  </p>
                </button>
              );
            })}
          </div>

          {/* Technical Explanation Panel */}
          <div className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-4">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              در اپ بومی اندروید چه مکانیسمی اجرا می‌شود یا برنامه‌ریزی شده است؟
            </h2>
            <dl className="space-y-3 text-sm">
              <div className="flex flex-col gap-0.5 sm:flex-row sm:justify-between border-b border-[var(--app-border)] pb-3">
                <dt className="font-semibold text-slate-600 dark:text-slate-400">سرویس اندروید (آزمایشی یا برنامه‌ریزی‌شده)</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100">{scenario.osHook}</dd>
              </div>
              <div className="flex flex-col gap-0.5 sm:flex-row sm:justify-between border-b border-[var(--app-border)] pb-3">
                <dt className="font-semibold text-slate-600 dark:text-slate-400">نقطه ورود حمله</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100">{scenario.incomingApp}</dd>
              </div>
              <div className="flex flex-col gap-0.5 sm:flex-row sm:justify-between">
                <dt className="font-semibold text-slate-600 dark:text-slate-400">وضعیت فعلی در وب</dt>
                <dd className="font-medium text-amber-800 dark:text-amber-300">
                  شبیه‌سازی نمایشی · بررسی واقعی متن/لینک در بخش «تحلیلگر تهدید» انجام می‌شود
                </dd>
              </div>
            </dl>
          </div>
        </div>

        {/* Interactive Phone Mockup Frame */}
        <div className="lg:col-span-5 flex justify-center">
          <div className="w-full max-w-[330px] rounded-[2.25rem] border-[6px] border-slate-900 dark:border-slate-700 bg-slate-950 p-3 shadow-xl">
            {/* Phone Status Bar */}
            <div className="flex items-center justify-between px-3 py-1.5 text-[11px] text-slate-300">
              <span dir="ltr" className="font-mono tabular-nums">
                10:45
              </span>
              <span className="font-sans font-medium text-amber-300">پیش‌نمایش اندروید</span>
              <span dir="ltr" className="font-mono tabular-nums">
                4G · 86%
              </span>
            </div>

            {/* Phone Screen */}
            <div className="mt-1 rounded-[1.5rem] bg-slate-100 dark:bg-[#0F172A] min-h-[460px] flex flex-col justify-between p-4">
              {/* Simulated Underlying Threat Content */}
              <div className="space-y-3">
                <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                  {scenario.incomingApp}
                </p>
                <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#1E293B] p-3.5 space-y-1.5 opacity-90">
                  <p className="text-xs font-bold text-slate-900 dark:text-slate-100 break-words">
                    {scenario.incomingTitle}
                  </p>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {scenario.incomingContent}
                  </p>
                </div>
              </div>

              {/* Active Agent Interception Card */}
              {isResolved ? (
                <div className="mt-4 rounded-2xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/50 p-4 space-y-3 text-center">
                  <CheckCircle2
                    className="mx-auto h-10 w-10 text-emerald-700 dark:text-emerald-400"
                    aria-hidden="true"
                  />
                  <h3 className="text-sm font-bold text-emerald-950 dark:text-emerald-100">
                    سناریو با موفقیت آزمایش شد
                  </h3>
                  <p className="text-xs text-emerald-800 dark:text-emerald-300 leading-relaxed">
                    این نمونه آموزشی در تاریخچه محلی شما ثبت گردید.
                  </p>
                  <button
                    type="button"
                    onClick={() =>
                      setResolvedMap((prev) => ({ ...prev, [scenario.id]: false }))
                    }
                    className="min-h-[40px] w-full rounded-xl border border-emerald-300 dark:border-emerald-700 bg-white dark:bg-[#131C2E] text-xs font-semibold text-emerald-900 dark:text-emerald-200 hover:bg-emerald-100/50 cursor-pointer"
                  >
                    اجرای مجدد این سناریو
                  </button>
                </div>
              ) : (
                <div className="mt-4 rounded-2xl border border-red-400 bg-red-700 p-4 text-white space-y-3">
                  <div className="flex items-center gap-2">
                    {scenario.id === 'otp' ? (
                      <WifiOff className="h-5 w-5 shrink-0" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden="true" />
                    )}
                    <h3 className="text-sm font-bold leading-snug">
                      {scenario.interceptBannerTitle}
                    </h3>
                  </div>
                  <p className="text-xs text-red-50 leading-relaxed">
                    {scenario.interceptBannerBody}
                  </p>
                  <button
                    type="button"
                    onClick={handleConfirmBlock}
                    className="min-h-[44px] w-full rounded-xl bg-white px-3 py-2 text-xs font-bold text-red-800 hover:bg-red-50 transition-colors cursor-pointer"
                  >
                    {scenario.primaryButtonLabel}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
