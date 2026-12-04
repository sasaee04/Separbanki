import React, { useState } from 'react';
import {
  CheckCircle2,
  Database,
  Download,
  FileText,
  Lock,
  Palette,
  Trash2,
} from 'lucide-react';
import { AppearanceSettings } from './AppearanceSettings';

type SettingsTab = 'appearance' | 'data';

interface SettingsViewProps {
  threatLogsCount: number;
  familyDevicesCount: number;
  onExportData: () => void;
  onClearAllData: () => void;
  onOpenLegalPage: (page: 'privacy' | 'terms') => void;
}

export function SettingsView({
  threatLogsCount,
  familyDevicesCount,
  onExportData,
  onClearAllData,
  onOpenLegalPage,
}: SettingsViewProps) {
  const [activeTab, setActiveTab] = useState<SettingsTab>('appearance');
  const [confirmClear, setConfirmClear] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const tabs: {
    id: SettingsTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    { id: 'appearance', label: 'ظاهر و حالت شب', icon: Palette },
    { id: 'data', label: 'داده‌ها و حریم خصوصی', icon: Database },
  ];

  const handleExportClick = () => {
    onExportData();
    setStatusNotice('فایل پشتیبان JSON داده‌های شما در مرورگر دانلود شد.');
  };

  const handleConfirmClear = () => {
    onClearAllData();
    setConfirmClear(false);
    setStatusNotice('تمامی داده‌های ذخیره‌شده شما در مرورگر پاک شد.');
  };

  return (
    <div className="mx-auto max-w-5xl">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">تنظیمات سپر بانکی</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          حالت شب، راحتی چشم و داده‌های ذخیره‌شده محلی در مرورگر خود را مدیریت کنید.
        </p>
      </div>

      <div className="flex flex-col gap-8 lg:flex-row lg:items-start">
        {/* Settings Section Tabs */}
        <nav
          aria-label="بخش‌های تنظیمات"
          className="grid grid-cols-2 gap-2 lg:flex lg:w-56 lg:shrink-0 lg:flex-col lg:gap-1"
        >
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center justify-center lg:justify-start gap-2 rounded-lg px-3 py-2.5 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:focus-visible:outline-blue-400 ${
                  active
                    ? 'bg-blue-600/10 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{tab.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Active Settings Content */}
        <div className="min-w-0 flex-1">
          {activeTab === 'appearance' ? (
            <AppearanceSettings />
          ) : (
            <div className="space-y-6">
              <div>
                <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">
                  مدیریت داده‌های محلی و حریم خصوصی
                </h2>
                <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
                  تاریخچه بررسی‌ها و فهرست پیش‌نمایش اعضای خانواده فقط در حافظه محلی مرورگر خودتان
                  (localStorage) ذخیره می‌شود و هیچ‌گاه بدون اجازه شما به سرور منتقل نمی‌گردد.
                </p>
              </div>

              {statusNotice && (
                <div
                  role="status"
                  className="flex items-center gap-2 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 px-4 py-3 text-xs sm:text-sm text-emerald-950 dark:text-emerald-100"
                >
                  <CheckCircle2
                    className="h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400"
                    aria-hidden="true"
                  />
                  <span>{statusNotice}</span>
                </div>
              )}

              <section className="rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] divide-y divide-[var(--app-border)]">
                {/* Summary of stored local records */}
                <div className="p-6 flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      حجم داده‌های ذخیره‌شده در این مرورگر
                    </h3>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {threatLogsCount} مورد در تاریخچه تحلیل‌ها · {familyDevicesCount} عضو در بخش
                      پیش‌نمایش خانواده
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleExportClick}
                    className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] px-4 py-2 text-xs sm:text-sm font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                  >
                    <Download className="h-4 w-4" aria-hidden="true" />
                    <span>خروجی گرفتن از داده‌ها (JSON)</span>
                  </button>
                </div>

                {/* Clear All Data with inline 2-step confirmation */}
                <div className="p-6 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <h3 className="text-sm font-semibold text-red-700 dark:text-red-400">
                        پاک کردن تمام داده‌های ذخیره‌شده
                      </h3>
                      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                        تاریخچه بررسی‌ها، اعضای ثبت‌شده خانواده و تنظیمات این مرورگر به‌طور کامل حذف
                        می‌شوند.
                      </p>
                    </div>
                    {!confirmClear ? (
                      <button
                        type="button"
                        onClick={() => setConfirmClear(true)}
                        className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-red-300 dark:border-red-800 bg-red-50/70 dark:bg-red-950/30 px-4 py-2 text-xs sm:text-sm font-semibold text-red-800 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-950/60 transition-colors cursor-pointer"
                      >
                        <Trash2 className="h-4 w-4" aria-hidden="true" />
                        <span>حذف تمام داده‌ها</span>
                      </button>
                    ) : (
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={handleConfirmClear}
                          className="min-h-[40px] rounded-xl bg-red-700 px-4 py-2 text-xs font-semibold text-white hover:bg-red-800 cursor-pointer"
                        >
                          بله، همه داده‌ها پاک شود
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmClear(false)}
                          className="min-h-[40px] rounded-xl border border-[var(--app-border)] px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                        >
                          انصراف
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                {/* Legal documents quick links */}
                <div className="p-6 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => onOpenLegalPage('privacy')}
                    className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-[var(--app-border)] px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <Lock className="h-4 w-4" aria-hidden="true" />
                    <span>سیاست حفظ حریم خصوصی</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenLegalPage('terms')}
                    className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-[var(--app-border)] px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <FileText className="h-4 w-4" aria-hidden="true" />
                    <span>شرایط استفاده از سامانه</span>
                  </button>
                </div>
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
