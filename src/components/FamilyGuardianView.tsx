import { useState } from 'react';
import {
  BellRing,
  CheckCircle2,
  FlaskConical,
  Info,
  Plus,
  ShieldBan,
  Smartphone,
  Trash2,
  UserPlus,
  Volume2,
} from 'lucide-react';
import type { FamilyAlertItem, FamilyMemberDevice } from '../data/seedData';
import { getVerdictMeta, TrafficLightIndicator } from './TrafficLightStatus';

interface FamilyGuardianViewProps {
  devices: FamilyMemberDevice[];
  alerts: FamilyAlertItem[];
  demoMode: boolean;
  onToggleDemoMode: () => void;
  onResolveAlert: (id: string, decision: 'blocked' | 'allowed', note: string) => void;
  onSimulateParentThreat: () => void;
  onAddDevice: (
    device: Omit<FamilyMemberDevice, 'id' | 'lastChecked' | 'blockedThisMonth'>,
  ) => void;
  onRemoveDevice: (id: string) => void;
  onToggleDeviceShield: (id: string) => void;
  onGoToPlans: () => void;
}

export function FamilyGuardianView({
  devices,
  alerts,
  demoMode,
  onToggleDemoMode,
  onResolveAlert,
  onSimulateParentThreat,
  onAddDevice,
  onRemoveDevice,
  onToggleDeviceShield,
  onGoToPlans,
}: FamilyGuardianViewProps) {
  const [showAddForm, setShowAddForm] = useState(false);
  const [memberName, setMemberName] = useState('');
  const [relation, setRelation] = useState('والدین');
  const [phoneModel, setPhoneModel] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [os, setOs] = useState<'Android' | 'iOS'>('Android');
  const [formError, setFormError] = useState<string | null>(null);
  const [previewPairingCode, setPreviewPairingCode] = useState<string | null>(null);
  const [failedImages, setFailedImages] = useState<Record<string, boolean>>({});
  const [voiceSentId, setVoiceSentId] = useState<string | null>(null);

  const pendingAlerts = alerts.filter((a) => a.status === 'pending');
  const resolvedAlerts = alerts.filter((a) => a.status !== 'pending');

  const handleSubmitDevice = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (!memberName.trim()) {
      setFormError('نام عضو خانواده را وارد کنید.');
      return;
    }
    if (!phoneNumber.trim() || phoneNumber.trim().length < 7) {
      setFormError('شماره موبایل معتبر وارد کنید.');
      return;
    }

    onAddDevice({
      name: memberName.trim(),
      relation,
      phoneModel: phoneModel.trim() || (os === 'Android' ? 'گوشی اندرویدی' : 'آیفون'),
      phoneNumber: phoneNumber.trim(),
      avatarUrl: null,
      initials: memberName.trim().slice(0, 1),
      os,
      shieldActive: true,
    });

    const sampleCode = `PREVIEW-${Math.floor(100 + Math.random() * 900)}`;
    setPreviewPairingCode(sampleCode);
    setMemberName('');
    setPhoneModel('');
    setPhoneNumber('');
    setShowAddForm(false);
  };

  const handleSendVoiceGuidance = (alertItem: FamilyAlertItem) => {
    const text = `${alertItem.relation} عزیز، این مورد امن نیست و نباید روی آن کلیک کنید. لطفاً هیچ رمزی وارد نکنید.`;
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      utterance.lang = 'fa-IR';
      window.speechSynthesis.speak(utterance);
    }
    setVoiceSentId(alertItem.id);
  };

  return (
    <div className="space-y-8">
      {/* Honest Web Preview Notice */}
      <div className="flex items-start gap-3 rounded-2xl border border-blue-200 dark:border-blue-900/70 bg-blue-50/70 dark:bg-blue-950/30 p-4 text-xs sm:text-sm text-blue-950 dark:text-blue-100 leading-relaxed">
        <Info className="h-5 w-5 shrink-0 mt-0.5 text-blue-700 dark:text-blue-400" aria-hidden="true" />
        <div className="space-y-1">
          <p className="font-bold">بخش محافظ خانواده — پیش‌نمایش رابط کاربری (اتصال واقعی هنوز پیاده نشده)</p>
          <p className="text-xs text-blue-900/90 dark:text-blue-200/90">
            اتصال واقعی بین گوشی‌ها، کد اتصال یک‌بارمصرف و اعمال محدودیت تعداد دستگاه در طرح‌ها (۲، ۵ یا
            ۲۰ گوشی) نیازمند سرور است و در اپ‌های بومی آزمایشی هنوز پیاده نشده و هم‌اکنون به‌صورت پیش‌نمایش محلی در مرورگر
            ذخیره می‌شود. برای اطلاع از انتشار نسخه‌های موبایل می‌توانید در لیست انتظار ثبت‌نام کنید.
          </p>
        </div>
      </div>

      {/* Header Row */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
            محافظ خانواده (پیش‌نمایش)
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            فهرست اعضای خانواده خود را در مرورگر ذخیره کنید یا با دکمه شبیه‌سازی، تجربه دریافت هشدار در اپ بومی (نمایشی) را بررسی نمایید.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={onSimulateParentThreat}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-slate-900 dark:bg-blue-600 px-4 py-2.5 text-xs sm:text-sm font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <BellRing className="h-4 w-4" aria-hidden="true" />
            شبیه‌سازی هشدار نمونه
          </button>

          {!demoMode && (
            <button
              type="button"
              onClick={() => {
                setShowAddForm((prev) => !prev);
                setFormError(null);
              }}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] px-4 py-2.5 text-xs sm:text-sm font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <UserPlus className="h-4 w-4" aria-hidden="true" />
              افزودن عضو خانواده
            </button>
          )}
        </div>
      </div>

      {previewPairingCode && (
        <div
          role="status"
          className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between rounded-2xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/35 p-4 text-sm text-emerald-950 dark:text-emerald-100"
        >
          <div>
            <p className="font-bold">عضو جدید در فهرست محلی مرورگر شما ذخیره شد.</p>
            <p className="mt-0.5 text-xs text-emerald-800 dark:text-emerald-300">
              شناسه پیش‌نمایش:{' '}
              <span dir="ltr" className="inline-block font-mono font-bold">
                {previewPairingCode}
              </span>{' '}
              — توجه: کد اتصال واقعی پس از راه‌اندازی سرور محافظ خانواده و اتصال اپ‌های موبایل فعال خواهد شد.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setPreviewPairingCode(null)}
            className="text-xs font-semibold hover:underline self-end sm:self-auto cursor-pointer"
          >
            بستن
          </button>
        </div>
      )}

      {/* Add Family Device Form */}
      {showAddForm && !demoMode && (
        <section
          aria-labelledby="add-family-heading"
          className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2
              id="add-family-heading"
              className="text-base font-bold text-slate-900 dark:text-slate-100"
            >
              ثبت عضو خانواده در حافظه محلی مرورگر
            </h2>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              پیش‌نمایش بدون محدودیت سروری · سقف طرح‌ها (۲/۵/۲۰) پس از راه‌اندازی سرور اعمال می‌شود
            </span>
          </div>

          <form
            onSubmit={handleSubmitDevice}
            className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
          >
            <div>
              <label
                htmlFor="fam-name"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
              >
                نام عضو خانواده
              </label>
              <input
                id="fam-name"
                type="text"
                value={memberName}
                onChange={(e) => setMemberName(e.target.value)}
                placeholder="مثلاً مادربزرگ"
                className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="fam-relation"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
              >
                نسبت
              </label>
              <select
                id="fam-relation"
                value={relation}
                onChange={(e) => setRelation(e.target.value)}
                className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
              >
                <option value="مادر">مادر</option>
                <option value="پدر">پدر</option>
                <option value="والدین">والدین / سالمند</option>
                <option value="همسر">همسر</option>
                <option value="فرزند">فرزند</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="fam-phone"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
              >
                شماره موبایل (ذخیره صرفاً محلی)
              </label>
              <input
                id="fam-phone"
                type="tel"
                dir="ltr"
                value={phoneNumber}
                onChange={(e) => setPhoneNumber(e.target.value)}
                placeholder="09123456789"
                className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 font-mono text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="fam-model"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
              >
                مدل گوشی و سیستم‌عامل
              </label>
              <div className="flex gap-2">
                <input
                  id="fam-model"
                  type="text"
                  value={phoneModel}
                  onChange={(e) => setPhoneModel(e.target.value)}
                  placeholder="Samsung A34"
                  className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
                />
                <select
                  aria-label="سیستم‌عامل گوشی"
                  value={os}
                  onChange={(e) => setOs(e.target.value as 'Android' | 'iOS')}
                  className="min-h-[44px] rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-2 text-xs font-medium text-slate-800 dark:text-slate-200"
                >
                  <option value="Android">Android</option>
                  <option value="iOS">iOS</option>
                </select>
              </div>
            </div>

            {formError && (
              <div className="sm:col-span-2 lg:col-span-4">
                <p role="alert" className="text-sm font-medium text-red-700 dark:text-red-400">
                  {formError}
                </p>
              </div>
            )}

            <div className="sm:col-span-2 lg:col-span-4 flex flex-wrap items-center gap-3">
              <button
                type="submit"
                className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl bg-slate-900 dark:bg-blue-600 px-5 py-2 text-sm font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 cursor-pointer"
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
                ذخیره عضو (پیش‌نمایش)
              </button>
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="min-h-[42px] rounded-xl border border-[var(--app-border)] px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                انصراف
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Pending Family Approval Queue */}
      <section aria-labelledby="pending-alerts-heading" className="space-y-4">
        <h2
          id="pending-alerts-heading"
          className="text-lg font-bold text-slate-900 dark:text-slate-100"
        >
          هشدارهای شبیه‌سازی‌شده در انتظار بررسی ({pendingAlerts.length})
        </h2>

        {pendingAlerts.length === 0 ? (
          <div className="rounded-2xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/60 dark:bg-emerald-950/25 p-6 flex items-center gap-3">
            <CheckCircle2
              className="h-6 w-6 text-emerald-700 dark:text-emerald-400 shrink-0"
              aria-hidden="true"
            />
            <div>
              <p className="text-sm font-bold text-emerald-950 dark:text-emerald-100">
                هشدار بی‌پاسخی ثبت نشده است
              </p>
              <p className="text-xs text-emerald-800 dark:text-emerald-300 mt-0.5">
                برای مشاهده نحوه کارکرد هشدارهای اپ بومی (نمایشی)، دکمه «شبیه‌سازی هشدار نمونه» را
                بزنید.
              </p>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            {pendingAlerts.map((item) => {
              const meta = getVerdictMeta(item.verdict);
              return (
                <article
                  key={item.id}
                  className={`rounded-2xl border p-5 sm:p-6 space-y-4 ${meta.surfaceClass}`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <TrafficLightIndicator verdict={item.verdict} size="sm" />
                      <div className="text-xs text-slate-700 dark:text-slate-300">
                        <span className="font-bold text-slate-900 dark:text-slate-100">
                          {item.memberName}
                        </span>
                        <span className="mx-1.5" aria-hidden="true">
                          ·
                        </span>
                        <span>{item.deviceModel}</span>
                        <span className="mx-1.5" aria-hidden="true">
                          ·
                        </span>
                        <span>{item.timestamp}</span>
                      </div>
                    </div>
                    <span className={`text-xs font-bold ${meta.textClass}`}>سناریوی شبیه‌سازی‌شده</span>
                  </div>

                  <div className="space-y-1.5">
                    <h3 className="text-base sm:text-lg font-bold text-slate-900 dark:text-slate-100">
                      {item.title}
                    </h3>
                    <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                      {item.description}
                    </p>
                    <p
                      dir="ltr"
                      className="font-mono mt-2 rounded-lg border border-red-200 dark:border-red-900/70 bg-white/90 dark:bg-[#0B1120] px-3 py-2 text-xs text-red-900 dark:text-red-300 break-all"
                    >
                      {item.artifact}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 pt-1">
                    <button
                      type="button"
                      onClick={() =>
                        onResolveAlert(
                          item.id,
                          'blocked',
                          'در حالت پیش‌نمایش به‌عنوان تهدید مسدودشده ثبت شد.',
                        )
                      }
                      className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-red-700 px-4 py-2 text-xs sm:text-sm font-semibold text-white hover:bg-red-800 transition-colors cursor-pointer"
                    >
                      <ShieldBan className="h-4 w-4" aria-hidden="true" />
                      ثبت مسدودسازی (پیش‌نمایش)
                    </button>

                    <button
                      type="button"
                      onClick={() => handleSendVoiceGuidance(item)}
                      className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] px-4 py-2 text-xs sm:text-sm font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                    >
                      <Volume2 className="h-4 w-4" aria-hidden="true" />
                      {voiceSentId === item.id ? 'پیام صوتی پخش شد' : 'پخش پیام صوتی راهنما'}
                    </button>

                    <button
                      type="button"
                      onClick={() =>
                        onResolveAlert(item.id, 'allowed', 'توسط کاربر امن علامت‌گذاری شد.')
                      }
                      className="min-h-[44px] rounded-xl px-3 py-2 text-xs font-semibold text-slate-700 dark:text-slate-300 hover:underline underline-offset-4 cursor-pointer"
                    >
                      تأیید (امن است)
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Family Devices Grid */}
      <section aria-labelledby="family-devices-heading" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2
            id="family-devices-heading"
            className="text-lg font-bold text-slate-900 dark:text-slate-100"
          >
            {demoMode
              ? `فهرست نمونه نمایشی خانواده (${devices.length})`
              : `اعضای ثبت‌شده توسط شما (${devices.length})`}
          </h2>
          <button
            type="button"
            onClick={onGoToPlans}
            className="text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
          >
            ثبت‌نام در لیست انتظار نسخه‌های موبایل
          </button>
        </div>

        {devices.length === 0 ? (
          <div className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-8 text-center space-y-3">
            <p className="text-sm font-bold text-slate-900 dark:text-slate-100">
              هنوز عضوی به فهرست خانواده اضافه نکرده‌اید
            </p>
            <p className="text-xs text-slate-600 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
              می‌توانید اعضای خانواده خود را برای تست این بخش اضافه کنید (در مرورگر خودتان ذخیره
              می‌شود) یا حالت نمایشی را روشن کنید.
            </p>
            <div className="flex flex-wrap items-center justify-center gap-2.5 pt-1">
              <button
                type="button"
                onClick={() => setShowAddForm(true)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-slate-900 dark:bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 cursor-pointer"
              >
                <UserPlus className="h-4 w-4" aria-hidden="true" />
                افزودن عضو خانواده
              </button>
              <button
                type="button"
                onClick={onToggleDemoMode}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[var(--app-border)] px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                <FlaskConical className="h-4 w-4" aria-hidden="true" />
                مشاهده نسخه نمایشی
              </button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {devices.map((member) => (
              <article
                key={member.id}
                className="flex items-center justify-between gap-4 rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5"
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  {member.avatarUrl && !failedImages[member.id] ? (
                    <img
                      src={member.avatarUrl}
                      alt={`تصویر ${member.name}`}
                      referrerPolicy="no-referrer"
                      onError={() =>
                        setFailedImages((prev) => ({ ...prev, [member.id]: true }))
                      }
                      className="h-12 w-12 shrink-0 rounded-2xl object-cover border border-[var(--app-border)]"
                    />
                  ) : (
                    <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl bg-slate-900 dark:bg-blue-600 text-base font-bold text-white">
                      {member.initials}
                    </div>
                  )}

                  <div className="min-w-0 space-y-1">
                    <h3 className="text-sm sm:text-base font-bold text-slate-900 dark:text-slate-100 truncate">
                      {member.name}
                    </h3>
                    <div className="flex flex-wrap items-center gap-x-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="inline-flex items-center gap-1">
                        <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
                        {member.phoneModel}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{member.os}</span>
                      <span aria-hidden="true">·</span>
                      <span dir="ltr" className="font-mono">
                        {member.phoneNumber}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400">
                      {member.shieldActive ? 'پیش‌نمایش سپر: روشن' : 'پیش‌نمایش سپر: خاموش'} · اتصال
                      واقعی به‌زودی
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    role="switch"
                    dir="ltr"
                    aria-checked={member.shieldActive}
                    aria-label={`تغییر وضعیت پیش‌نمایش سپر ${member.name}`}
                    onClick={() => onToggleDeviceShield(member.id)}
                    className={`relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                      member.shieldActive ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`inline-block h-5 w-5 rounded-full bg-white shadow-sm transition-transform ${
                        member.shieldActive ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                  {!demoMode && (
                    <button
                      type="button"
                      aria-label={`حذف ${member.name}`}
                      onClick={() => onRemoveDevice(member.id)}
                      className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-950/40 dark:hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      {/* Resolved Alerts History */}
      {resolvedAlerts.length > 0 && (
        <section
          aria-labelledby="resolved-alerts-heading"
          className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)]"
        >
          <div className="border-b border-[var(--app-border)] px-5 py-4">
            <h2
              id="resolved-alerts-heading"
              className="text-base font-bold text-slate-900 dark:text-slate-100"
            >
              سابقه بررسی‌های پیش‌نمایش
            </h2>
          </div>
          <ul className="divide-y divide-[var(--app-border)]">
            {resolvedAlerts.map((item) => (
              <li
                key={item.id}
                className="px-5 py-4 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-0.5">
                  <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {item.title}
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {item.memberName} · {item.timestamp}
                    {item.guardianNote ? ` · ${item.guardianNote}` : ''}
                  </p>
                </div>
                <span
                  className={`text-xs font-bold shrink-0 ${
                    item.status === 'blocked'
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-emerald-700 dark:text-emerald-400'
                  }`}
                >
                  {item.status === 'blocked' ? 'مسدودشده (پیش‌نمایش)' : 'تأییدشده توسط شما'}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
