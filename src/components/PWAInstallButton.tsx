import { useState } from 'react';
import { Download, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

export function PWAInstallButton() {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-600"
      >
        <Download className="h-3.5 w-3.5" aria-hidden="true" />
        <span>نصب وب‌اپ</span>
      </button>
    );
  }

  if (isIOS) {
    return (
      <>
        <button
          type="button"
          onClick={() => setShowGuide(true)}
          className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#1B2740] dark:text-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
          <span>نصب در آیفون</span>
        </button>

        {showGuide && (
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="ios-install-title"
            className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
          >
            <div className="w-full max-w-sm rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2
                  id="ios-install-title"
                  className="text-base font-bold text-slate-900 dark:text-slate-100"
                >
                  نصب سپر بانکی روی آیفون (PWA)
                </h2>
                <button
                  type="button"
                  aria-label="بستن راهنمای نصب"
                  onClick={() => setShowGuide(false)}
                  className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
              <ol className="list-decimal pr-5 space-y-2 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                <li>در مرورگر Safari دکمه اشتراک‌گذاری (Share) را لمس کنید.</li>
                <li>به پایین بکشید و گزینه «Add to Home Screen» را انتخاب نمایید.</li>
                <li>پس از نصب، موتور تحلیل محلی حتی بدون اینترنت نیز در دسترس خواهد بود.</li>
              </ol>
              <button
                type="button"
                onClick={() => setShowGuide(false)}
                className="min-h-[42px] w-full rounded-xl bg-slate-900 py-2 text-sm font-semibold text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 cursor-pointer"
              >
                متوجه شدم
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
}
