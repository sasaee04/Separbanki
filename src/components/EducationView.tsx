import { AlertTriangle, ArrowLeft, BookOpen, CheckCircle2, Globe, MessageSquareWarning, PackageCheck, ShieldAlert } from 'lucide-react';
import type { ThreatChannel } from '../security/analyzer';

export interface EducationTryPayload {
  mode: 'sms' | 'url' | 'apk';
  smsChannel?: ThreatChannel;
  smsSender?: string;
  smsMessage?: string;
  url?: string;
  apkName?: string;
  apkPackage?: string;
  apkPermissions?: string[];
}

interface EducationViewProps {
  onTryInAnalyzer: (payload: EducationTryPayload) => void;
}

interface PhishingPatternCard {
  id: string;
  title: string;
  subtitle: string;
  Icon: typeof MessageSquareWarning;
  realWorldExample: string;
  redFlags: string[];
  howToVerify: string;
  tryPayload: EducationTryPayload;
}

const PHISHING_PATTERNS: PhishingPatternCard[] = [
  {
    id: 'sana',
    title: 'ابلاغیه جعلی ثنا (قوه قضاییه)',
    subtitle: 'رایج‌ترین کلاهبرداری پیامکی با ایجاد ترس و عجله',
    Icon: MessageSquareWarning,
    realWorldExample:
      'فرستنده: 09381249011 — «اخطار فوری قوه قضاییه: علیه شما شکواییه ثبت شده است. جهت مشاهده ابلاغیه ثنا ظرف ۲ ساعت وارد لینک https://adliran-sana.top/view شوید.»',
    redFlags: [
      'ارسال پیام از شماره موبایل شخصی (09xx) به‌جای سرشماره رسمی ADLIRAN',
      'فشار زمانی ساختگی مانند «ظرف ۲ ساعت» یا تهدید به مسدودی حساب بانکی',
      'لینک با پسوندهای غیرایرانی (.top، .xyz، .online) به‌جای دامنه رسمی adliran.ir',
      'درخواست پرداخت هزینه اندک (۲ یا ۵ هزار تومان) برای دیدن متن ابلاغیه',
    ],
    howToVerify:
      'هیچ‌گاه روی لینک پیامک کلیک نکنید. مستقیماً نشانی sana.adliran.ir را در مرورگر تایپ کنید و از طریق کد ملی و رمز شخصی وارد شوید.',
    tryPayload: {
      mode: 'sms',
      smsChannel: 'پیامک',
      smsSender: '09381249011',
      smsMessage:
        'اخطار فوری قوه قضاییه: علیه شما شکواییه ثبت شده است. جهت جلوگیری از مسدودی حساب بانکی ظرف ۲ ساعت ابلاغیه ثنا را ببینید: https://adliran-sana.top/view',
    },
  },
  {
    id: 'yaraneh',
    title: 'پیامک جعلی یارانه، کالابرگ و سهام عدالت',
    subtitle: 'سوءاستفاده از وعده واریز سود یا قطع شدن یارانه معیشتی',
    Icon: ShieldAlert,
    realWorldExample:
      'فرستنده: 09198821044 — «مرحله جدید سود سهام عدالت و کالابرگ فعال شد. برای جلوگیری از حذف یارانه، فوری ثبت‌نام کنید: https://yarane-gov-ir.xyz/claim»',
    redFlags: [
      'وعده واریز فوری مبلغ بالا یا تهدید به قطع یارانه تا پایان امشب',
      'دامنه‌های شبه‌دولتی مانند yarane-gov-ir.xyz یا saham-edalat.online',
      'درخواست شماره کارت، رمز دوم یا نصب فایل APK برای استعلام یارانه',
    ],
    howToVerify:
      'تمامی استعلام‌های رسمی صرفاً از پنجره ملی خدمات دولت هوشمند (my.gov.ir) یا سامانه‌های دارای پسوند رسمی .gov.ir انجام می‌شود.',
    tryPayload: {
      mode: 'sms',
      smsChannel: 'پیامک',
      smsSender: '09198821044',
      smsMessage:
        'فوری: مرحله جدید سود سهام عدالت و کالابرگ فعال شد. برای جلوگیری از قطع یارانه وارد شوید: https://yarane-gov-ir.xyz/claim',
    },
  },
  {
    id: 'shaparak',
    title: 'صفحات جعلی درگاه پرداخت شاپرک',
    subtitle: 'جعل ظاهر درگاه بانکی برای سرقت شماره کارت، CVV2 و رمز پویا',
    Icon: Globe,
    realWorldExample:
      'آدرس جعلی: https://shaparak-ir.xyz/payment/card (به‌جای درگاه رسمی *.shaparak.ir) — اغلب همراه با بهانه پرداخت ۲ هزار تومان هزینه پست یا ثبت‌نام.',
    redFlags: [
      'پسوند دامنه دقیقاً به .shaparak.ir ختم نمی‌شود (مثلاً shaparak-ir.xyz یا shaparok.top)',
      'تغییر یک یا دو حرف در نام شاپرک برای فریب چشم (Typosquatting)',
      'استفاده از کوتاه‌کننده لینک (b2n.ir، yun.ir، bit.ly) برای مخفی کردن مقصد واقعی',
      'صفحه پرداخت جعلی دکمه «درخواست رمز پویا» ندارد یا پیامک رمز پویا برای مبلغ متفاوتی می‌آید',
    ],
    howToVerify:
      'پیش از وارد کردن اطلاعات کارت، نوار آدرس مرورگر را دقیق بخوانید: بخش اصلی دامنه پیش از اولین «/» باید دقیقاً به shaparak.ir ختم شود و دارای قفل HTTPS باشد.',
    tryPayload: {
      mode: 'url',
      url: 'https://shaparak-ir.xyz/payment/card',
    },
  },
  {
    id: 'apk',
    title: 'بدافزارهای اندرویدی (APK) در پیام‌رسان‌ها',
    subtitle: 'فایل‌های نصبی آلوده در تلگرام، ایتا، روبیکا و واتساپ',
    Icon: PackageCheck,
    realWorldExample:
      'فایل «استعلام-یارانه.apk» یا «ابلاغیه-ثنا.apk» که پس از نصب، مجوز خواندن پیامک (READ_SMS) و سرویس دسترسی‌پذیری (Accessibility) درخواست می‌کند.',
    redFlags: [
      'ارسال مستقیم فایل با پسوند .apk در کانال‌ها یا چت‌های پیام‌رسان به‌جای فروشگاه رسمی',
      'درخواست دسترسی به پیامک‌ها (READ_SMS / RECEIVE_SMS) برای برنامه‌ای که هیچ نیازی به پیامک ندارد',
      'درخواست فعال‌سازی سرویس دسترسی‌پذیری (Accessibility) که کنترل کامل صفحه را به مهاجم می‌دهد',
      'مخفی شدن آیکون برنامه پس از نصب و خالی شدن حساب هم‌زمان با دریافت رمز پویا',
    ],
    howToVerify:
      'هرگز فایل APK دریافتی از پیام‌رسان‌ها را نصب نکنید. اپلیکیشن‌ها را فقط از فروشگاه‌های معتبر (گوگل‌پلی، کافه‌بازار، مایکت) دریافت نمایید و پیش از نصب، هش و مجوزها را بررسی کنید.',
    tryPayload: {
      mode: 'apk',
      apkName: 'استعلام-یارانه-جدید.apk',
      apkPackage: 'com.fast.yarane.check',
      apkPermissions: [
        'READ_SMS',
        'RECEIVE_SMS',
        'BIND_ACCESSIBILITY_SERVICE',
        'SYSTEM_ALERT_WINDOW',
        'INTERNET',
      ],
    },
  },
];

export function EducationView({ onTryInAnalyzer }: EducationViewProps) {
  return (
    <div className="space-y-8">
      <div className="space-y-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
          <BookOpen className="h-4 w-4" aria-hidden="true" />
          <span>راهنمای عملی پیشگیری از فیشینگ بانکی در ایران</span>
        </div>
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
          آموزش شناسایی کلاهبرداری‌های رایج بانکی
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl leading-relaxed">
          با شناختن چهار الگوی اصلی فیشینگ در ایران، می‌توانید پیش از کلیک روی لینک یا نصب فایل مخرب،
          تلاش کلاهبرداران را تشخیص دهید. هر نمونه را می‌توانید مستقیماً در تحلیلگر محلی آزمایش کنید.
        </p>
      </div>

      {/* Emergency Quick Rules Strip */}
      <section
        aria-label="سه قانون طلایی ایمنی بانکی"
        className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6"
      >
        <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 mb-4">
          سه قانون طلایی هنگام دریافت پیامک یا لینک مشکوک
        </h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-sm">
          <div className="space-y-1">
            <p className="font-bold text-slate-900 dark:text-slate-100">۱. شماره شخصی = جعلی</p>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              قوه قضاییه، بانک‌ها، پست و سازمان هدفمندی هرگز از شماره موبایل شخصی (09xx) لینک پرداخت یا فایل نصبی ارسال نمی‌کنند.
            </p>
          </div>
          <div className="space-y-1">
            <p className="font-bold text-slate-900 dark:text-slate-100">۲. فقط پسوند .shaparak.ir</p>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              تنها درگاه پرداخت قانونی ایران زیرمجموعه دقیق shaparak.ir است. پسوندهای .xyz و .top و .online قطعا جعلی هستند.
            </p>
          </div>
          <div className="space-y-1">
            <p className="font-bold text-slate-900 dark:text-slate-100">۳. شماره اضطراری پلیس فتا: ۰۹۶۳۸۰</p>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              در صورت ورود اشتباهی اطلاعات کارت، فوراً رمز دوم را غیرفعال کرده، با بانک تماس بگیرید و مورد را به پلیس فتا گزارش دهید.
            </p>
          </div>
        </div>
      </section>

      {/* Pattern Cards */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {PHISHING_PATTERNS.map((pattern) => {
          const Icon = pattern.Icon;
          return (
            <article
              key={pattern.id}
              className="flex flex-col justify-between rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-5"
            >
              <div className="space-y-4">
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-900 text-white dark:bg-blue-600">
                    <Icon className="h-5 w-5" aria-hidden="true" />
                  </div>
                  <div>
                    <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                      {pattern.title}
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {pattern.subtitle}
                    </p>
                  </div>
                </div>

                {/* Real-world Example */}
                <div className="rounded-xl border border-red-200 bg-red-50/70 p-3.5 dark:border-red-900/60 dark:bg-red-950/30 space-y-1">
                  <p className="text-xs font-bold text-red-800 dark:text-red-300 flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                    نمونه رایج کلاهبرداری:
                  </p>
                  <p className="text-xs text-red-950 dark:text-red-100 leading-relaxed break-words">
                    {pattern.realWorldExample}
                  </p>
                </div>

                {/* Red Flags */}
                <div className="space-y-2">
                  <h3 className="text-xs font-bold text-slate-800 dark:text-slate-200">
                    چطور آن را تشخیص دهیم؟
                  </h3>
                  <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300 list-disc pr-4 leading-relaxed">
                    {pattern.redFlags.map((flag) => (
                      <li key={flag}>{flag}</li>
                    ))}
                  </ul>
                </div>

                {/* Verification Tip */}
                <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 dark:border-emerald-900/60 dark:bg-emerald-950/30 space-y-1">
                  <p className="text-xs font-bold text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    روش صحیح بررسی:
                  </p>
                  <p className="text-xs text-emerald-950 dark:text-emerald-100 leading-relaxed">
                    {pattern.howToVerify}
                  </p>
                </div>
              </div>

              <div className="pt-2 border-t border-[var(--app-border)]">
                <button
                  type="button"
                  onClick={() => onTryInAnalyzer(pattern.tryPayload)}
                  className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 transition-colors cursor-pointer"
                >
                  <span>آزمایش این نمونه در تحلیلگر محلی</span>
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
