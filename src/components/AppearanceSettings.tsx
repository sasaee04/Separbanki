import React from 'react';
import { Monitor, Moon, RotateCcw, Sun } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { TextSize, ThemeMode } from '../utils/theme';
import { ToggleSwitch } from './ToggleSwitch';

interface ThemeOption {
  id: ThemeMode;
  title: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const THEME_OPTIONS: ThemeOption[] = [
  {
    id: 'light',
    title: 'حالت روز',
    subtitle: 'پس‌زمینه روشن با وضوح بالا برای محیط‌های پرنور',
    icon: Sun,
  },
  {
    id: 'dark',
    title: 'حالت شب',
    subtitle: 'سطوح تیره و کم‌خیرگی برای کاهش خستگی چشم در نور کم',
    icon: Moon,
  },
  {
    id: 'system',
    title: 'هماهنگ با سیستم',
    subtitle: 'تغییر خودکار مطابق تنظیمات نمایشگر دستگاه شما',
    icon: Monitor,
  },
];

const TEXT_SIZE_OPTIONS: { id: TextSize; label: string }[] = [
  { id: 'sm', label: 'فشرده' },
  { id: 'md', label: 'استاندارد' },
  { id: 'lg', label: 'درشت‌تر' },
];

function ThemePreviewGraphic({ mode }: { mode: ThemeMode }) {
  if (mode === 'light') {
    return (
      <div
        aria-hidden="true"
        className="h-20 w-full overflow-hidden rounded-lg border border-slate-200 bg-slate-50 p-2.5"
      >
        <div className="flex h-full gap-2">
          <div className="w-10 rounded bg-white border border-slate-200 p-1.5 space-y-1.5">
            <div className="h-1.5 w-full rounded bg-slate-300" />
            <div className="h-1.5 w-4/5 rounded bg-blue-500/80" />
            <div className="h-1.5 w-3/4 rounded bg-slate-200" />
          </div>
          <div className="flex-1 rounded bg-white border border-slate-200 p-2 space-y-2">
            <div className="flex items-center justify-between">
              <div className="h-2 w-16 rounded bg-slate-800/80" />
              <div className="h-2.5 w-6 rounded bg-blue-600" />
            </div>
            <div className="h-1.5 w-full rounded bg-slate-200" />
            <div className="h-1.5 w-2/3 rounded bg-slate-200" />
          </div>
        </div>
      </div>
    );
  }

  if (mode === 'dark') {
    return (
      <div
        aria-hidden="true"
        className="h-20 w-full overflow-hidden rounded-lg border border-slate-700 bg-[#0B1120] p-2.5"
      >
        <div className="flex h-full gap-2">
          <div className="w-10 rounded bg-[#131C2E] border border-slate-800 p-1.5 space-y-1.5">
            <div className="h-1.5 w-full rounded bg-slate-600" />
            <div className="h-1.5 w-4/5 rounded bg-blue-400" />
            <div className="h-1.5 w-3/4 rounded bg-slate-700" />
          </div>
          <div className="flex-1 rounded bg-[#131C2E] border border-slate-800 p-2 space-y-2">
            <div className="flex items-center justify-between">
              <div className="h-2 w-16 rounded bg-slate-200/90" />
              <div className="h-2.5 w-6 rounded bg-blue-500" />
            </div>
            <div className="h-1.5 w-full rounded bg-slate-700" />
            <div className="h-1.5 w-2/3 rounded bg-slate-700" />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      aria-hidden="true"
      className="h-20 w-full overflow-hidden rounded-lg border border-slate-300 dark:border-slate-700 flex"
    >
      <div className="w-1/2 bg-slate-50 p-2 space-y-2 border-l border-slate-200">
        <div className="h-2 w-10 rounded bg-slate-800/80" />
        <div className="h-1.5 w-full rounded bg-slate-300" />
        <div className="h-1.5 w-3/4 rounded bg-blue-500/80" />
      </div>
      <div className="w-1/2 bg-[#0B1120] p-2 space-y-2">
        <div className="h-2 w-10 rounded bg-slate-200/90" />
        <div className="h-1.5 w-full rounded bg-slate-700" />
        <div className="h-1.5 w-3/4 rounded bg-blue-400" />
      </div>
    </div>
  );
}

export function AppearanceSettings() {
  const {
    settings,
    effectiveTheme,
    systemPrefersDark,
    isScheduleActiveNow,
    lastSavedAt,
    setThemeMode,
    toggleDarkMode,
    setScheduleEnabled,
    setScheduleRange,
    setSoftContrast,
    setTextSize,
    setReduceMotion,
    resetAppearance,
  } = useTheme();

  const isDarkActive = effectiveTheme === 'dark';
  const isInvalidSchedule =
    settings.scheduleEnabled && settings.scheduleStart === settings.scheduleEnd;

  return (
    <div className="space-y-8">
      {/* Header Row */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            ظاهر و حالت شب
          </h2>
          <p className="mt-1.5 text-sm leading-6 text-slate-600 dark:text-slate-400">
            حالت نمایش برنامه را متناسب با نور محیط تنظیم کنید تا هنگام کار طولانی در فضاهای
            کم‌نور، چشمانتان کمتر خسته شود.
          </p>
        </div>

        <button
          type="button"
          onClick={resetAppearance}
          className="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#131C2E] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>بازنشانی پیش‌فرض</span>
        </button>
      </div>

      {/* Primary Settings Panel (Single-Elevation, Divided by Hairlines) */}
      <section
        aria-label="تنظیمات اصلی حالت شب"
        className="rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] divide-y divide-[var(--app-border)]"
      >
        {/* Quick Direct Switch for Dark Mode */}
        <div className="p-6">
          <ToggleSwitch
            id="dark-mode-switch"
            checked={isDarkActive}
            onChange={toggleDarkMode}
            label="فعال‌سازی حالت شب (Dark Mode)"
            description="با تغییر پس‌زمینه‌ها به طیف سرمه‌ای-تیره کم‌خیرگی و تنظیم کنتراست متن، فشار روی چشم در محیط‌های کم‌نور کاهش می‌یابد."
          />

          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
            <span>
              وضعیت فعلی:{' '}
              <strong className="font-semibold text-slate-800 dark:text-slate-200">
                {isDarkActive ? 'حالت شب فعال است' : 'حالت روز فعال است'}
              </strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              حالت انتخابی:{' '}
              {settings.mode === 'dark'
                ? 'شب'
                : settings.mode === 'light'
                ? 'روز'
                : `هماهنگ با سیستم (${systemPrefersDark ? 'تیره' : 'روشن'})`}
            </span>
            {isScheduleActiveNow ? (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-blue-700 dark:text-blue-400 font-medium">
                  فعال‌شده توسط زمان‌بندی شبانه
                </span>
              </>
            ) : null}
            {lastSavedAt ? (
              <>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">ذخیره‌شده در {lastSavedAt}</span>
              </>
            ) : null}
          </div>
        </div>

        {/* 3-Way Theme Mode Selector */}
        <div className="p-6">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              انتخاب حالت نمایش
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              یکی از سه الگوی زیر را برای نحوه نمایش رابط کاربری انتخاب کنید.
            </p>
          </div>

          <div
            role="radiogroup"
            aria-label="انتخاب حالت نمایش"
            className="grid grid-cols-1 gap-4 md:grid-cols-3"
          >
            {THEME_OPTIONS.map((option) => {
              const Icon = option.icon;
              const isSelected = settings.mode === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  role="radio"
                  aria-label={option.title}
                  aria-checked={isSelected}
                  onClick={() => setThemeMode(option.id)}
                  className={`group flex flex-col gap-3 rounded-lg border p-3.5 text-right transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:focus-visible:outline-blue-400 cursor-pointer ${
                    isSelected
                      ? 'border-blue-600 bg-blue-50/50 dark:border-blue-500 dark:bg-blue-500/10'
                      : 'border-slate-200 bg-transparent hover:border-slate-300 hover:bg-slate-50/70 dark:border-slate-700/80 dark:hover:border-slate-600 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <ThemePreviewGraphic mode={option.id} />

                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      <Icon
                        className={`h-4 w-4 ${
                          isSelected
                            ? 'text-blue-600 dark:text-blue-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                        aria-hidden="true"
                      />
                      {option.title}
                    </span>

                    <span
                      aria-hidden="true"
                      className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                        isSelected
                          ? 'border-blue-600 bg-blue-600 dark:border-blue-400 dark:bg-blue-500'
                          : 'border-slate-300 dark:border-slate-600'
                      }`}
                    >
                      {isSelected ? <span className="h-1.5 w-1.5 rounded-full bg-white" /> : null}
                    </span>
                  </div>

                  <p className="text-xs leading-5 text-slate-600 dark:text-slate-400">
                    {option.subtitle}
                  </p>
                </button>
              );
            })}
          </div>
        </div>

        {/* Scheduled Night Mode */}
        <div className="p-6 space-y-4">
          <ToggleSwitch
            id="schedule-dark-switch"
            checked={settings.scheduleEnabled}
            onChange={setScheduleEnabled}
            label="زمان‌بندی خودکار حالت شب"
            description="در بازه زمانی مشخص‌شده (مثلاً از غروب تا صبح)، حالت شب به‌صورت خودکار فعال می‌شود."
          />

          {settings.scheduleEnabled ? (
            <div className="pt-2">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 max-w-md">
                <div>
                  <label
                    htmlFor="schedule-start"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    شروع حالت شب
                  </label>
                  <input
                    id="schedule-start"
                    type="time"
                    value={settings.scheduleStart}
                    onChange={(e) => setScheduleRange(e.target.value, settings.scheduleEnd)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 tabular-nums focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20 dark:border-slate-700 dark:bg-[#0B1120] dark:text-slate-100 dark:focus:border-blue-400"
                  />
                </div>
                <div>
                  <label
                    htmlFor="schedule-end"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    پایان حالت شب
                  </label>
                  <input
                    id="schedule-end"
                    type="time"
                    value={settings.scheduleEnd}
                    onChange={(e) => setScheduleRange(settings.scheduleStart, e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 tabular-nums focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20 dark:border-slate-700 dark:bg-[#0B1120] dark:text-slate-100 dark:focus:border-blue-400"
                  />
                </div>
              </div>

              {isInvalidSchedule ? (
                <p role="alert" className="mt-2 text-xs text-red-600 dark:text-red-400">
                  ساعت شروع و پایان نمی‌تواند یکسان باشد. لطفاً بازه معتبری انتخاب کنید.
                </p>
              ) : (
                <p className="mt-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  بازه فعال: از {settings.scheduleStart} تا {settings.scheduleEnd}
                </p>
              )}
            </div>
          ) : null}
        </div>

        {/* Low-Light Eye Comfort Adjustments */}
        <div className="p-6 space-y-6">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              بهینه‌سازی راحتی چشم
            </h3>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              تنظیمات تکمیلی برای مطالعه طولانی و کاهش خستگی بصری در نور کم.
            </p>
          </div>

          <ToggleSwitch
            id="soft-contrast-switch"
            checked={settings.softContrast}
            onChange={setSoftContrast}
            label="کنتراست ملایم در حالت شب"
            description="شدت روشنایی متون سفید را اندکی کاهش می‌دهد تا در اتاق‌های کاملاً تاریک خیرگی ایجاد نشود."
          />

          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <span className="block text-sm font-semibold text-slate-900 dark:text-slate-100">
                اندازه نوشتار رابط کاربری
              </span>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                مقیاس خوانایی متون در تمام صفحات سامانه را تنظیم می‌کند.
              </p>
            </div>

            <div
              role="group"
              aria-label="اندازه نوشتار رابط کاربری"
              className="inline-flex items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-[#0B1120] shrink-0"
            >
              {TEXT_SIZE_OPTIONS.map((opt) => {
                const active = settings.textSize === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setTextSize(opt.id)}
                    className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-white text-slate-900 shadow-xs dark:bg-[#1B2740] dark:text-slate-100'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <ToggleSwitch
            id="reduce-motion-switch"
            checked={settings.reduceMotion}
            onChange={setReduceMotion}
            label="کاهش انیمیشن‌ها و جابه‌جایی‌ها"
            description="گذارهای حرکتی رابط کاربری را به حداقل می‌رساند تا تمرکز دیداری بیشتر شود."
          />
        </div>
      </section>

      {/* Live Readability Preview */}
      <section
        aria-label="پیش‌نمایش زنده خوانایی"
        className="rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 pb-4 border-b border-[var(--app-border)]">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            پیش‌نمایش زنده خوانایی
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {isDarkActive
              ? settings.softContrast
                ? 'حالت شب · کنتراست ملایم'
                : 'حالت شب · کنتراست استاندارد'
              : 'حالت روز · استاندارد'}
          </span>
        </div>

        <div className="mt-4 space-y-4">
          <p className="text-sm leading-7 text-slate-700 dark:text-slate-300 max-w-2xl">
            این متن نمونه برای بررسی راحتی چشم و وضوح نوشتار شما در تنظیمات فعلی نمایش داده شده
            است. در حالت شب، پس‌زمینه تیره و متن با کنتراست کنترل‌شده از خیرگی صفحه در محیط‌های
            کم‌نور جلوگیری می‌کند.
          </p>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-2 text-xs text-slate-600 dark:text-slate-400 border-t border-[var(--app-border)]">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
              <span className="font-medium text-slate-900 dark:text-slate-100">
                گزارش امنیتی سپر بانکی
              </span>
              <span aria-hidden="true">·</span>
              <span>به‌روزرسانی: ۲۱:۴۵</span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                خوانایی تاییدشده
              </span>
            </div>

            <div className="flex items-center gap-2">
              <span className="inline-flex items-center rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white dark:bg-blue-500">
                دکمه اصلی
              </span>
              <span className="inline-flex items-center rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 dark:border-slate-700 dark:text-slate-200">
                دکمه فرعی
              </span>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
