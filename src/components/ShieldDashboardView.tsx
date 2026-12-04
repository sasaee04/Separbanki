import { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Eye,
  FlaskConical,
  Globe,
  KeyRound,
  MessageSquareWarning,
  PackageCheck,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  type ShieldLayerId,
  type ShieldLayerState,
  type ThreatVerdict,
} from '../security/analyzer';
import type { ThreatLogEntry } from '../data/seedData';
import { getVerdictMeta, TrafficLightIndicator } from './TrafficLightStatus';

interface ShieldDashboardViewProps {
  layers: ShieldLayerState[];
  threatLogs: ThreatLogEntry[];
  pendingFamilyAlertsCount: number;
  simpleMode: boolean;
  demoMode: boolean;
  onToggleSimpleMode: () => void;
  onToggleDemoMode: () => void;
  onGoToAnalyzer: () => void;
  onGoToFamily: () => void;
  onGoToEducation: () => void;
  onUpdateThreatAction: (id: string, action: ThreatLogEntry['actionTaken']) => void;
}

const LAYER_ICONS: Record<ShieldLayerId, typeof MessageSquareWarning> = {
  sms: MessageSquareWarning,
  link: Globe,
  apk: PackageCheck,
  otp: KeyRound,
};

export function ShieldDashboardView({
  layers,
  threatLogs,
  pendingFamilyAlertsCount,
  simpleMode,
  demoMode,
  onToggleSimpleMode,
  onToggleDemoMode,
  onGoToAnalyzer,
  onGoToFamily,
  onGoToEducation,
  onUpdateThreatAction,
}: ShieldDashboardViewProps) {
  const [filterVerdict, setFilterVerdict] = useState<'all' | ThreatVerdict>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);

  const dangerousCount = useMemo(
    () => threatLogs.filter((t) => t.verdict === 'dangerous').length,
    [threatLogs],
  );
  const suspiciousCount = useMemo(
    () => threatLogs.filter((t) => t.verdict === 'suspicious').length,
    [threatLogs],
  );

  // Real summary verdict based on actual user history (or empty safe/ready state)
  const overallVerdict: ThreatVerdict =
    pendingFamilyAlertsCount > 0 ? 'suspicious' : 'safe';
  const statusMeta = getVerdictMeta(overallVerdict);
  const StatusIcon = statusMeta.Icon;

  const layerCounts = useMemo(() => {
    const map: Record<ShieldLayerId, number> = { sms: 0, link: 0, apk: 0, otp: 0 };
    for (const entry of threatLogs) {
      map[entry.layerId] = (map[entry.layerId] ?? 0) + 1;
    }
    return map;
  }, [threatLogs]);

  const filteredLogs = useMemo(() => {
    return threatLogs.filter((entry) => {
      if (filterVerdict !== 'all' && entry.verdict !== filterVerdict) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        return (
          entry.title.toLowerCase().includes(q) ||
          entry.targetSnippet.toLowerCase().includes(q) ||
          entry.channel.toLowerCase().includes(q) ||
          entry.deviceOwner.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [threatLogs, filterVerdict, searchQuery]);

  return (
    <div className="space-y-8">
      {/* Demo Mode Banner (only shown when explicitly turned on) */}
      {demoMode && (
        <div
          role="status"
          className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 text-xs sm:text-sm text-amber-950 dark:text-amber-100"
        >
          <span>
            <strong>حالت نمایشی (Demo Mode) فعال است:</strong> آمار و موارد زیر صرفاً داده‌های نمونه
            آموزشی هستند و از دستگاه واقعی شما خوانده نشده‌اند.
          </span>
          <button
            type="button"
            onClick={onToggleDemoMode}
            className="text-xs font-bold underline underline-offset-4 shrink-0 self-start sm:self-auto cursor-pointer"
          >
            خروج از نسخه نمایشی
          </button>
        </div>
      )}

      {/* Dominant Focal Anchor: Honest Web Preview Overview */}
      <section
        aria-label="خلاصه وضعیت تحلیلگر وب سپر بانکی"
        className={`rounded-2xl border p-5 sm:p-7 transition-colors ${statusMeta.surfaceClass}`}
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-3 max-w-2xl">
            <div className="flex flex-wrap items-center gap-3">
              <TrafficLightIndicator verdict={overallVerdict} />
              <span className={`text-sm font-semibold ${statusMeta.textClass}`}>
                تحلیلگر محلی مرورگر آماده است
              </span>
              <span className="text-slate-400" aria-hidden="true">
                ·
              </span>
              <span className="text-xs sm:text-sm text-slate-700 dark:text-slate-300">
                نسخه پیش‌نمایش وب (بررسی دستی)
              </span>
            </div>

            <div className="flex items-start gap-3">
              <StatusIcon
                className={`mt-1 h-7 w-7 shrink-0 ${statusMeta.textClass}`}
                aria-hidden="true"
              />
              <div className="space-y-1.5">
                <h1
                  className={`font-bold tracking-tight text-slate-900 dark:text-slate-100 ${
                    simpleMode ? 'text-2xl sm:text-3xl' : 'text-xl sm:text-2xl'
                  }`}
                >
                  بررسی امن پیامک‌ها، لینک‌ها و فایل‌های APK در مرورگر
                </h1>
                <p
                  className={`text-slate-700 dark:text-slate-300 leading-relaxed ${
                    simpleMode ? 'text-base sm:text-lg' : 'text-sm sm:text-base'
                  }`}
                >
                  متن پیامک مشکوک، آدرس درگاه پرداخت یا فایل APK را جای‌گذاری کنید تا موتور محلی ظرف
                  چند میلی‌ثانیه بدون ارسال داده به سرور آن را بررسی کند. محافظت خودکار پس‌زمینه در اپ‌های بومی آزمایشی (منتشر نشده) پیاده شده است.
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onGoToAnalyzer}
              className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-slate-900 dark:bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              بررسی پیامک یا لینک
            </button>

            <button
              type="button"
              onClick={onToggleDemoMode}
              aria-pressed={demoMode}
              className={`inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border px-4 py-2.5 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                demoMode
                  ? 'border-amber-600 bg-amber-600 text-white'
                  : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131C2E] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              <FlaskConical className="h-4 w-4" aria-hidden="true" />
              {demoMode ? 'نسخه نمایشی: روشن' : 'مشاهده نسخه نمایشی'}
            </button>

            <button
              type="button"
              onClick={onToggleSimpleMode}
              aria-pressed={simpleMode}
              className={`inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border px-3.5 py-2.5 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                simpleMode
                  ? 'border-slate-900 bg-slate-900/10 text-slate-900 dark:border-blue-400 dark:bg-blue-500/20 dark:text-blue-200'
                  : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-[#131C2E] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              <Eye className="h-4 w-4" aria-hidden="true" />
              {simpleMode ? 'خوانایی ساده: روشن' : 'خوانایی ساده'}
            </button>
          </div>
        </div>

        {/* Real Stats Derived Only From User's Own History (or Demo Mode when toggled) */}
        <div className="mt-6 grid grid-cols-2 gap-4 border-t border-slate-900/10 dark:border-slate-100/10 pt-5 sm:grid-cols-4">
          <div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              {demoMode ? 'بررسی‌های نمایشی' : 'کل بررسی‌های شما'}
            </p>
            <p className="mt-1 text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
              {threatLogs.length}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-600 dark:text-slate-400">موارد خطرناک شناسایی‌شده</p>
            <p className="mt-1 text-2xl font-bold text-red-700 dark:text-red-400 tabular-nums">
              {dangerousCount}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-600 dark:text-slate-400">موارد مشکوک</p>
            <p className="mt-1 text-2xl font-bold text-amber-700 dark:text-amber-400 tabular-nums">
              {suspiciousCount}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-600 dark:text-slate-400">حریم خصوصی پیش‌فرض</p>
            <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
              محلی در مرورگر (ابری اختیاری)
            </p>
          </div>
        </div>
      </section>

      {/* Honest Capabilities Grid: Active Web Manual vs Upcoming Android Layers */}
      <section aria-labelledby="shield-layers-heading" className="space-y-4">
        <div className="flex flex-col gap-1 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2
              id="shield-layers-heading"
              className={`font-bold text-slate-900 dark:text-slate-100 ${
                simpleMode ? 'text-xl' : 'text-lg'
              }`}
            >
              وضعیت لایه‌های حفاظتی (نسخه وب در برابر اپلیکیشن اندروید)
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              قابلیت‌های بررسی دستی هم‌اکنون در مرورگر فعال هستند؛ محافظت خودکار روی گوشی (فیلتر DNS، شنود اعلان، هشدار/بررسی پس‌ازنصب APK و سپر محدود رمز پویا) در نسخه آزمایشی اپ اندروید (منتشر نشده) پیاده‌سازی شده است.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {layers.map((layer) => {
            const Icon = LAYER_ICONS[layer.id];
            const isComingSoon = layer.availability === 'coming-soon';
            const count = layerCounts[layer.id] ?? 0;

            return (
              <article
                key={layer.id}
                className="flex flex-col justify-between rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 transition-colors"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-start gap-3">
                      <div
                        className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${
                          isComingSoon
                            ? 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                            : 'bg-slate-900 text-white dark:bg-blue-600'
                        }`}
                      >
                        <Icon className="h-5 w-5" aria-hidden="true" />
                      </div>
                      <div>
                        <h3
                          className={`font-semibold text-slate-900 dark:text-slate-100 ${
                            simpleMode ? 'text-lg' : 'text-base'
                          }`}
                        >
                          {layer.title}
                        </h3>
                        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                          <span
                            className={
                              isComingSoon
                                ? 'font-semibold text-amber-700 dark:text-amber-400'
                                : 'font-semibold text-emerald-700 dark:text-emerald-400'
                            }
                          >
                            {layer.availabilityLabel}
                          </span>
                          <span className="mx-1.5" aria-hidden="true">
                            ·
                          </span>
                          {count} مورد در تاریخچه
                        </p>
                      </div>
                    </div>
                  </div>

                  <p
                    className={`text-slate-600 dark:text-slate-400 leading-relaxed ${
                      simpleMode ? 'text-base' : 'text-sm'
                    }`}
                  >
                    {layer.subtitle}
                  </p>
                </div>

                <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--app-border)] pt-3.5">
                  <span className="text-xs text-slate-500 dark:text-slate-400 min-w-0 flex-1">
                    {layer.androidMechanism}
                  </span>
                  {!isComingSoon ? (
                    <button
                      type="button"
                      onClick={onGoToAnalyzer}
                      className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[var(--app-border)] px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      شروع بررسی دستی
                    </button>
                  ) : (
                    <span className="text-xs font-semibold text-amber-700 dark:text-amber-400 whitespace-nowrap shrink-0">
                      نسخه آزمایشی اندروید (منتشر نشده)
                    </span>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      </section>

      {/* User's Real Analysis History Log */}
      <section
        aria-labelledby="threat-log-heading"
        className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)]"
      >
        <div className="flex flex-col gap-4 border-b border-[var(--app-border)] p-5 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 id="threat-log-heading" className="text-lg font-bold text-slate-900 dark:text-slate-100">
              {demoMode ? 'تاریخچه نمونه نمایشی' : 'تاریخچه بررسی‌های شما (ذخیره‌شده در مرورگر)'}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
              نمایش {filteredLogs.length} از {threatLogs.length} مورد ثبت‌شده
            </p>
          </div>

          {threatLogs.length > 0 && (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="جستجو در تاریخچه..."
                  aria-label="جستجو در تاریخچه بررسی‌ها"
                  className="min-h-[40px] w-full sm:w-56 rounded-lg border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] pr-9 pl-3 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
                />
              </div>

              <div
                role="group"
                aria-label="فیلتر سطح خطر"
                className="inline-flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-[#0B1120] p-1 self-start sm:self-auto"
              >
                {(
                  [
                    { id: 'all', label: 'همه' },
                    { id: 'dangerous', label: 'خطرناک' },
                    { id: 'suspicious', label: 'مشکوک' },
                    { id: 'safe', label: 'امن' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setFilterVerdict(tab.id)}
                    className={`min-h-[34px] rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      filterVerdict === tab.id
                        ? 'bg-white dark:bg-[#1B2740] text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {threatLogs.length === 0 ? (
          <div className="p-8 sm:p-12 text-center space-y-4">
            <p className="text-base font-bold text-slate-900 dark:text-slate-100">
              هنوز هیچ پیامک، لینک یا فایل APK بررسی و ثبت نکرده‌اید
            </p>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto leading-relaxed">
              برخلاف نمایشگرهای جعلی، آمار اینجا تنها بر اساس بررسی‌های واقعی خود شما محاسبه می‌شود.
              برای شروع یک پیام یا لینک مشکوک را تحلیل کنید، یا حالت نمایشی را روشن کنید.
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
              <button
                type="button"
                onClick={onGoToAnalyzer}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-slate-900 dark:bg-blue-600 px-5 py-2 text-xs sm:text-sm font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 cursor-pointer"
              >
                شروع اولین تحلیل محلی
              </button>
              <button
                type="button"
                onClick={onGoToEducation}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-[var(--app-border)] px-4 py-2 text-xs sm:text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                مطالعه الگوهای فیشینگ ایران
              </button>
            </div>
          </div>
        ) : filteredLogs.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              هیچ رویدادی با فیلتر انتخاب‌شده یافت نشد.
            </p>
            <button
              type="button"
              onClick={() => {
                setFilterVerdict('all');
                setSearchQuery('');
              }}
              className="inline-flex min-h-[40px] items-center rounded-lg border border-[var(--app-border)] px-4 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
            >
              پاک کردن فیلترها
            </button>
          </div>
        ) : (
          <ul className="divide-y divide-[var(--app-border)]">
            {filteredLogs.map((entry) => {
              const meta = getVerdictMeta(entry.verdict);
              const EntryIcon = meta.Icon;
              const isExpanded = expandedLogId === entry.id;

              return (
                <li
                  key={entry.id}
                  className="transition-colors hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                >
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    onClick={() => setExpandedLogId(isExpanded ? null : entry.id)}
                    className="flex w-full items-center justify-between gap-4 px-5 py-4 text-right cursor-pointer"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <EntryIcon
                        className={`mt-0.5 h-5 w-5 shrink-0 ${meta.textClass}`}
                        aria-hidden="true"
                      />
                      <div className="min-w-0 space-y-1">
                        <p className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {entry.title}
                        </p>
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                          <span className={`font-medium ${meta.textClass}`}>{meta.label}</span>
                          <span aria-hidden="true">·</span>
                          <span>{entry.channel}</span>
                          <span aria-hidden="true">·</span>
                          <span>{entry.deviceOwner}</span>
                          <span aria-hidden="true">·</span>
                          <span className="tabular-nums">{entry.timestamp}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-4 shrink-0">
                      <div className="hidden sm:block text-left">
                        <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                          ریسک {entry.riskScore}/100
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          {entry.actionTaken}
                        </p>
                      </div>
                      {isExpanded ? (
                        <ChevronUp className="h-4 w-4 text-slate-400" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="h-4 w-4 text-slate-400" aria-hidden="true" />
                      )}
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="border-t border-[var(--app-border)] bg-slate-50/70 dark:bg-[#0B1120]/60 px-5 py-4 space-y-3">
                      <div className="space-y-1">
                        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                          خلاصه مورد ثبت‌شده:
                        </p>
                        <p className="rounded-lg border border-[var(--app-border)] bg-[var(--app-surface)] px-3 py-2 text-xs text-slate-800 dark:text-slate-200 break-all font-mono">
                          {entry.targetSnippet}
                        </p>
                      </div>
                      <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                        {entry.detail}
                      </p>
                      {!demoMode && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <button
                            type="button"
                            onClick={() => onUpdateThreatAction(entry.id, 'مسدود شد')}
                            className={`min-h-[36px] rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                              entry.actionTaken === 'مسدود شد'
                                ? 'bg-red-700 text-white'
                                : 'border border-[var(--app-border)] bg-[var(--app-surface)] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                            }`}
                          >
                            علامت‌گذاری به‌عنوان مسدودشده
                          </button>
                          <button
                            type="button"
                            onClick={() => onUpdateThreatAction(entry.id, 'تأیید کاربر')}
                            className={`min-h-[36px] rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                              entry.actionTaken === 'تأیید کاربر'
                                ? 'bg-emerald-700 text-white'
                                : 'border border-[var(--app-border)] bg-[var(--app-surface)] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                            }`}
                          >
                            اعلام به‌عنوان مورد امن
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {pendingFamilyAlertsCount > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-200 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 p-4 text-xs sm:text-sm text-amber-950 dark:text-amber-100">
          <span>
            {pendingFamilyAlertsCount} هشدار باز در بخش پیش‌نمایش «محافظ خانواده» ثبت شده است.
          </span>
          <button
            type="button"
            onClick={onGoToFamily}
            className="font-bold underline underline-offset-4 cursor-pointer"
          >
            مشاهده بخش محافظ خانواده
          </button>
        </div>
      )}
    </div>
  );
}
