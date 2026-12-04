import { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Cloud,
  Copy,
  Cpu,
  FileUp,
  Flag,
  Globe,
  Loader2,
  Lock,
  MessageSquareWarning,
  PackageCheck,
  Share2,
  ShieldBan,
  Volume2,
  X,
} from 'lucide-react';
import {
  analyzeApkLocally,
  analyzeSmsLocally,
  analyzeUrlLocally,
  DANGEROUS_APK_PERMISSIONS,
  type LocalAnalysisResult,
  type ShieldLayerId,
  type ThreatChannel,
  type ThreatVerdict,
} from '../security/analyzer';
import { sha256FromFile } from '../security/hash';
import { redactPersonalData } from '../security/redact';
import { APK_PRESETS, SMS_PRESETS, URL_PRESETS, type ThreatLogEntry } from '../data/seedData';
import type { EducationTryPayload } from './EducationView';
import { getVerdictMeta, TrafficLightIndicator } from './TrafficLightStatus';

type ScanMode = 'sms' | 'url' | 'apk';

interface CloudAiResult {
  verdict: ThreatVerdict;
  riskScore: number;
  headline: string;
  summary: string;
  impersonatedEntity: string;
  redFlags: string[];
  recommendedAction: string;
  parseFallback?: boolean;
}

interface ThreatAnalyzerViewProps {
  onAddBlockedThreat: (entry: Omit<ThreatLogEntry, 'id' | 'timestamp'>) => void;
  draftPayload?: EducationTryPayload | null;
  onDraftConsumed?: () => void;
}

const PERMISSION_KEYS = Object.keys(DANGEROUS_APK_PERMISSIONS);

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} بایت`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} کیلوبایت`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} مگابایت`;
}

export function ThreatAnalyzerView({
  onAddBlockedThreat,
  draftPayload,
  onDraftConsumed,
}: ThreatAnalyzerViewProps) {
  const [mode, setMode] = useState<ScanMode>('sms');

  // SMS form state
  const [smsChannel, setSmsChannel] = useState<ThreatChannel>('پیامک');
  const [smsSender, setSmsSender] = useState(SMS_PRESETS[0].sender);
  const [smsMessage, setSmsMessage] = useState(SMS_PRESETS[0].message);

  // URL form state
  const [urlInput, setUrlInput] = useState(URL_PRESETS[0].url);

  // APK form state + real uploaded file SHA-256
  const [apkName, setApkName] = useState(APK_PRESETS[0].appName);
  const [apkPackage, setApkPackage] = useState(APK_PRESETS[0].packageName);
  const [selectedPermissions, setSelectedPermissions] = useState<string[]>(
    APK_PRESETS[0].permissions,
  );
  const [uploadedApkFileMeta, setUploadedApkFileMeta] = useState<{
    name: string;
    size: number;
    sha256: string;
  } | null>(null);
  const [hashingFile, setHashingFile] = useState(false);

  const [validationError, setValidationError] = useState<string | null>(null);
  const [localResult, setLocalResult] = useState<LocalAnalysisResult | null>(() =>
    analyzeSmsLocally(SMS_PRESETS[0].message, SMS_PRESETS[0].sender),
  );
  const [cloudResult, setCloudResult] = useState<CloudAiResult | null>(null);
  const [cloudLoading, setCloudLoading] = useState(false);
  const [cloudError, setCloudError] = useState<string | null>(null);
  const [showConsentModal, setShowConsentModal] = useState(false);

  const [savedToShield, setSavedToShield] = useState(false);
  const [voiceFeedback, setVoiceFeedback] = useState<string | null>(null);
  const [shareCopied, setShareCopied] = useState(false);
  const [showReportModal, setShowReportModal] = useState(false);
  const [reportCopied, setReportCopied] = useState(false);

  // Apply sample pushed from Education page
  useEffect(() => {
    if (!draftPayload) return;
    setValidationError(null);
    setCloudResult(null);
    setCloudError(null);
    setSavedToShield(false);
    setVoiceFeedback(null);
    setMode(draftPayload.mode);

    if (draftPayload.mode === 'sms') {
      const ch = draftPayload.smsChannel ?? 'پیامک';
      const sender = draftPayload.smsSender ?? '';
      const msg = draftPayload.smsMessage ?? '';
      setSmsChannel(ch);
      setSmsSender(sender);
      setSmsMessage(msg);
      if (msg.trim()) {
        setLocalResult(analyzeSmsLocally(msg, sender));
      }
    } else if (draftPayload.mode === 'url') {
      const u = draftPayload.url ?? '';
      setUrlInput(u);
      if (u.trim()) {
        setLocalResult(analyzeUrlLocally(u));
      }
    } else if (draftPayload.mode === 'apk') {
      const name = draftPayload.apkName ?? '';
      const pkg = draftPayload.apkPackage ?? '';
      const perms = draftPayload.apkPermissions ?? [];
      setApkName(name);
      setApkPackage(pkg);
      setSelectedPermissions(perms);
      setUploadedApkFileMeta(null);
      setLocalResult(analyzeApkLocally(name, pkg, perms));
    }

    onDraftConsumed?.();
  }, [draftPayload, onDraftConsumed]);

  // Compute redacted preview for consent dialog
  const redactedPreview = useMemo(() => {
    if (mode === 'sms') {
      return redactPersonalData(smsMessage, smsSender);
    }
    return null;
  }, [mode, smsMessage, smsSender]);

  const handleModeSwitch = (nextMode: ScanMode) => {
    setMode(nextMode);
    setValidationError(null);
    setCloudResult(null);
    setCloudError(null);
    setSavedToShield(false);
    setVoiceFeedback(null);

    if (nextMode === 'sms' && smsMessage.trim()) {
      setLocalResult(analyzeSmsLocally(smsMessage, smsSender));
    } else if (nextMode === 'url' && urlInput.trim()) {
      setLocalResult(analyzeUrlLocally(urlInput));
    } else if (nextMode === 'apk' && (apkName.trim() || selectedPermissions.length > 0)) {
      setLocalResult(analyzeApkLocally(apkName, apkPackage, selectedPermissions));
    } else {
      setLocalResult(null);
    }
  };

  const handleApkFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setHashingFile(true);
    setValidationError(null);
    try {
      const digest = await sha256FromFile(file);
      setUploadedApkFileMeta({
        name: file.name,
        size: file.size,
        sha256: digest,
      });
      setApkName(file.name);
      setLocalResult(analyzeApkLocally(file.name, apkPackage, selectedPermissions));
      setCloudResult(null);
      setSavedToShield(false);
    } catch {
      setValidationError('امکان محاسبه هش SHA-256 فایل در مرورگر فراهم نشد.');
    } finally {
      setHashingFile(false);
    }
  };

  const handleLocalAnalyze = (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);
    setCloudResult(null);
    setCloudError(null);
    setSavedToShield(false);
    setVoiceFeedback(null);

    if (mode === 'sms') {
      if (!smsMessage.trim()) {
        setValidationError('لطفاً متن پیامک یا پیام دریافتی را وارد کنید.');
        return;
      }
      setLocalResult(analyzeSmsLocally(smsMessage, smsSender));
    } else if (mode === 'url') {
      if (!urlInput.trim()) {
        setValidationError('لطفاً آدرس لینک یا درگاه پرداخت را وارد کنید.');
        return;
      }
      setLocalResult(analyzeUrlLocally(urlInput));
    } else {
      if (!apkName.trim() && selectedPermissions.length === 0 && !uploadedApkFileMeta) {
        setValidationError('لطفاً فایل APK بارگذاری کنید یا نام فایل و حداقل یک مجوز انتخاب کنید.');
        return;
      }
      setLocalResult(analyzeApkLocally(apkName, apkPackage, selectedPermissions));
    }
  };

  const executeConfirmedCloudAnalysis = async () => {
    if (!localResult) return;
    setShowConsentModal(false);
    setCloudLoading(true);
    setCloudError(null);

    try {
      const smsRedacted = mode === 'sms' ? redactPersonalData(smsMessage, smsSender) : null;
      const payload =
        mode === 'sms'
          ? {
              mode: 'sms' as const,
              content: smsRedacted?.redactedText ?? '',
              sender: smsRedacted?.redactedSender ?? '',
              channel: smsChannel,
              consentConfirmed: true as const,
            }
          : mode === 'url'
            ? {
                mode: 'url' as const,
                content: urlInput.trim(),
                consentConfirmed: true as const,
              }
            : {
                mode: 'apk' as const,
                apkName: apkName.trim(),
                packageName: apkPackage.trim(),
                permissions: selectedPermissions,
                ...(uploadedApkFileMeta?.sha256 ? { sha256: uploadedApkFileMeta.sha256 } : {}),
                consentConfirmed: true as const,
              };

      const res = await fetch('/api/analyze-threat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const data = (await res.json()) as CloudAiResult & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'خطا در برقراری ارتباط با موتور تحلیل عمیق ابری');
      }
      setCloudResult(data);
    } catch (err) {
      setCloudError(
        err instanceof Error
          ? err.message
          : 'امکان دریافت تحلیل ابری در این لحظه وجود نداشت. تحلیل محلی در مرورگر همچنان معتبر است.',
      );
    } finally {
      setCloudLoading(false);
    }
  };

  const handlePlayVoiceAlert = () => {
    if (!localResult) return;
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(localResult.voiceAlertText);
      utterance.lang = 'fa-IR';
      utterance.rate = 0.95;
      window.speechSynthesis.speak(utterance);
    }
    setVoiceFeedback(localResult.voiceAlertText);
  };

  const handleSaveToShield = () => {
    if (!localResult) return;
    const layerId: ShieldLayerId = mode === 'sms' ? 'sms' : mode === 'url' ? 'link' : 'apk';
    const channel: ThreatChannel =
      mode === 'sms' ? smsChannel : mode === 'url' ? 'مرورگر' : 'نصب APK';
    const redactedSms = mode === 'sms' ? redactPersonalData(smsMessage, smsSender) : null;
    const targetSnippet =
      mode === 'sms'
        ? `${redactedSms?.redactedSender || 'ناشناس'}: ${(redactedSms?.redactedText ?? '').slice(0, 80)}`
        : mode === 'url'
          ? urlInput.trim()
          : `${apkName}${uploadedApkFileMeta ? ` · sha256:${uploadedApkFileMeta.sha256.slice(0, 16)}...` : ''}`;

    onAddBlockedThreat({
      title: localResult.headline,
      channel,
      layerId,
      verdict: localResult.verdict,
      riskScore: localResult.riskScore,
      targetSnippet,
      detail: localResult.summary,
      actionTaken: localResult.verdict === 'safe' ? 'تأیید کاربر' : 'مسدود شد',
      deviceOwner: 'مرورگر شما',
    });
    setSavedToShield(true);
  };

  const buildShareSummary = (): string => {
    if (!localResult) return '';
    const verdictLabel = getVerdictMeta(localResult.verdict).label;
    const modeLabel = mode === 'sms' ? 'پیامک/پیام' : mode === 'url' ? 'لینک وب' : 'فایل APK';
    const targetInfo =
      mode === 'url'
        ? `آدرس بررسی‌شده: ${urlInput.trim()}`
        : mode === 'apk'
          ? `فایل بررسی‌شده: ${apkName}${uploadedApkFileMeta ? `\nهش SHA-256: ${uploadedApkFileMeta.sha256}` : ''}`
          : localResult.extractedUrls.length > 0
            ? `لینک‌های یافت‌شده: ${localResult.extractedUrls.join(' , ')}`
            : 'بدون لینک خروجی';
    return [
      `نتیجه بررسی امنیتی «سپر بانکی» (${modeLabel})`,
      `وضعیت: ${verdictLabel} (امتیاز ریسک: ${localResult.riskScore} از ۱۰۰)`,
      `عنوان: ${localResult.headline}`,
      targetInfo,
      `توصیه: ${localResult.recommendedAction}`,
    ].join('\n');
  };

  const buildFataBankReport = (): string => {
    if (!localResult) return '';
    const nowFa = new Intl.DateTimeFormat('fa-IR', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date());
    const redactedSms = mode === 'sms' ? redactPersonalData(smsMessage, smsSender) : null;
    const artifactLines =
      mode === 'sms'
        ? [
            `کانال دریافت: ${smsChannel}`,
            `فرستنده (سانسور‌شده در صورت شخصی بودن): ${redactedSms?.redactedSender || 'نامشخص'}`,
            `متن پیام (اطلاعات شخصی حذف شده): ${redactedSms?.redactedText || ''}`,
            localResult.extractedUrls.length > 0
              ? `لینک(های) استخراج‌شده: ${localResult.extractedUrls.join(' | ')}`
              : '',
          ].filter(Boolean)
        : mode === 'url'
          ? [`لینک/دامنه مشکوک: ${urlInput.trim()}`]
          : [
              `نام فایل APK: ${apkName || 'نامشخص'}`,
              `شناسه بسته: ${apkPackage || 'نامشخص'}`,
              uploadedApkFileMeta
                ? `هش واقعی SHA-256 فایل: ${uploadedApkFileMeta.sha256}`
                : 'هش فایل: بارگذاری نشده',
              `مجوزهای درخواستی: ${selectedPermissions.join(', ') || 'ندارد'}`,
            ];

    return [
      'موضوع: گزارش مورد مشکوک به فیشینگ بانکی / بدافزار',
      'خطاب به: پلیس فتا (fata.gov.ir · تلفن ۰۹۶۳۸۰) و واحد امنیت/پشتیبانی بانک',
      `زمان ثبت گزارش: ${nowFa}`,
      `ارزیابی اولیه (سپر بانکی): ${getVerdictMeta(localResult.verdict).label} — امتیاز ریسک ${localResult.riskScore}/100`,
      localResult.impersonatedEntity ? `نهاد/برند جعل‌شده: ${localResult.impersonatedEntity}` : '',
      ...artifactLines,
      'نشانه‌های شناسایی‌شده:',
      ...localResult.signals.map((s, idx) => `${idx + 1}. ${s.label}: ${s.detail}`),
      'درخواست: بررسی و مسدودسازی لینک/سرشماره مخرب جهت پیشگیری از سوءاستفاده از شهروندان.',
    ]
      .filter(Boolean)
      .join('\n');
  };

  const handleShareResult = async () => {
    const summary = buildShareSummary();
    if (!summary) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(summary);
      }
      setShareCopied(true);
      window.setTimeout(() => setShareCopied(false), 2500);
    } catch {
      setShareCopied(false);
    }
  };

  const handleCopyFataReport = async () => {
    const text = buildFataBankReport();
    if (!text) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setReportCopied(true);
      window.setTimeout(() => setReportCopied(false), 2500);
    } catch {
      setReportCopied(false);
    }
  };

  const togglePermission = (perm: string) => {
    setSelectedPermissions((prev) =>
      prev.includes(perm) ? prev.filter((p) => p !== perm) : [...prev, perm],
    );
  };

  const verdictMeta = localResult ? getVerdictMeta(localResult.verdict) : null;
  const VerdictIcon = verdictMeta?.Icon;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
            تحلیلگر محلی تهدید (پیامک، لینک و APK)
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            تحلیل پیش‌فرض کاملاً محلی در مرورگر شما انجام می‌شود. تحلیل عمیق ابری با هوش مصنوعی فقط با
            تأیید صریح شما و پس از سانسور خودکار اطلاعات شخصی ارسال می‌گردد.
          </p>
        </div>

        {/* Interactive Mode Segmented Control */}
        <div
          role="tablist"
          aria-label="نوع تهدید برای بررسی"
          className="grid w-full grid-cols-3 sm:inline-flex sm:w-auto items-center gap-1 rounded-xl bg-slate-200/70 dark:bg-[#0B1120] p-1"
        >
          {(
            [
              { id: 'sms', label: 'پیامک و پیام‌رسان', mobileLabel: 'پیامک', Icon: MessageSquareWarning },
              { id: 'url', label: 'بازرس لینک', mobileLabel: 'لینک', Icon: Globe },
              { id: 'apk', label: 'اسکنر APK', mobileLabel: 'فایل APK', Icon: PackageCheck },
            ] as const
          ).map(({ id, label, mobileLabel, Icon }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={mode === id}
              onClick={() => handleModeSwitch(id)}
              className={`inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-lg px-2 sm:px-3 py-2 text-xs sm:text-sm font-semibold transition-colors whitespace-nowrap cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 ${
                mode === id
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-[#1B2740] dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="sm:hidden">{mobileLabel}</span>
              <span className="hidden sm:inline">{label}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        {/* Input Form Column */}
        <section className="lg:col-span-6 rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-5">
          {/* Quick Iranian Scam / Safe Presets */}
          <div className="space-y-2">
            <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">
              نمونه‌های آموزشی برای آزمایش سریع:
            </p>
            <div className="flex flex-wrap gap-2">
              {mode === 'sms' &&
                SMS_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => {
                      setSmsChannel(preset.channel);
                      setSmsSender(preset.sender);
                      setSmsMessage(preset.message);
                      setValidationError(null);
                      setCloudResult(null);
                      setCloudError(null);
                      setSavedToShield(false);
                      setLocalResult(analyzeSmsLocally(preset.message, preset.sender));
                    }}
                    className="min-h-[36px] rounded-lg border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 transition-colors cursor-pointer"
                  >
                    {preset.label}
                  </button>
                ))}

              {mode === 'url' &&
                URL_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => {
                      setUrlInput(preset.url);
                      setValidationError(null);
                      setCloudResult(null);
                      setCloudError(null);
                      setSavedToShield(false);
                      setLocalResult(analyzeUrlLocally(preset.url));
                    }}
                    className="min-h-[36px] rounded-lg border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 transition-colors cursor-pointer"
                  >
                    {preset.label}
                  </button>
                ))}

              {mode === 'apk' &&
                APK_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => {
                      setApkName(preset.appName);
                      setApkPackage(preset.packageName);
                      setSelectedPermissions(preset.permissions);
                      setUploadedApkFileMeta(null);
                      setValidationError(null);
                      setCloudResult(null);
                      setCloudError(null);
                      setSavedToShield(false);
                      setLocalResult(
                        analyzeApkLocally(preset.appName, preset.packageName, preset.permissions),
                      );
                    }}
                    className="min-h-[36px] rounded-lg border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 transition-colors cursor-pointer"
                  >
                    {preset.label}
                  </button>
                ))}
            </div>
          </div>

          <form onSubmit={handleLocalAnalyze} className="space-y-4">
            {mode === 'sms' && (
              <>
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="sms-channel"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      کانال دریافت پیام
                    </label>
                    <select
                      id="sms-channel"
                      value={smsChannel}
                      onChange={(e) => setSmsChannel(e.target.value as ThreatChannel)}
                      className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
                    >
                      <option value="پیامک">پیامک (SMS)</option>
                      <option value="ایتا">ایتا</option>
                      <option value="روبیکا">روبیکا</option>
                      <option value="تلگرام">تلگرام</option>
                      <option value="واتساپ">واتساپ</option>
                    </select>
                  </div>
                  <div>
                    <label
                      htmlFor="sms-sender"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      شماره یا نام فرستنده
                    </label>
                    <input
                      id="sms-sender"
                      type="text"
                      value={smsSender}
                      onChange={(e) => setSmsSender(e.target.value)}
                      placeholder="مثلاً 09381249011 یا BankMellat"
                      className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="sms-body"
                    className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    متن پیامک یا پیام مشکوک
                  </label>
                  <textarea
                    id="sms-body"
                    rows={5}
                    value={smsMessage}
                    onChange={(e) => setSmsMessage(e.target.value)}
                    placeholder="متن پیامک دریافت‌شده را اینجا جای‌گذاری کنید..."
                    className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] p-3.5 text-sm leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
                  />
                </div>
              </>
            )}

            {mode === 'url' && (
              <div>
                <label
                  htmlFor="url-input"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  آدرس لینک یا درگاه پرداخت
                </label>
                <input
                  id="url-input"
                  type="text"
                  dir="ltr"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://shaparak-ir.xyz/pay"
                  className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3.5 font-mono text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
                />
                <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                  بازرس محلی تشابه اسمی دامنه را با فهرست رسمی بانک‌های ایران، شاپرک، ثنا (adliran.ir) و
                  my.gov.ir در مرورگر می‌سنجد.
                </p>
              </div>
            )}

            {mode === 'apk' && (
              <>
                {/* Real APK File Upload for Web Crypto SHA-256 */}
                <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-[#0B1120]/70 p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor="apk-file-upload"
                      className="inline-flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200 cursor-pointer"
                    >
                      <FileUp className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                      <span>انتخاب فایل APK برای محاسبه هش واقعی SHA-256 (کاملاً محلی)</span>
                    </label>
                    <input
                      id="apk-file-upload"
                      type="file"
                      accept=".apk,application/vnd.android.package-archive,*/*"
                      onChange={(e) => void handleApkFileSelect(e)}
                      className="text-xs text-slate-600 dark:text-slate-400 file:ml-2 file:rounded-lg file:border-0 file:bg-slate-900 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-white dark:file:bg-blue-600 cursor-pointer max-w-full"
                    />
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    فایل روی سرور آپلود نمی‌شود؛ بایت‌های فایل مستقیماً در مرورگر شما با استاندارد Web Crypto
                    هش SHA-256 می‌شوند.
                  </p>
                  {hashingFile && (
                    <p className="text-xs font-medium text-blue-700 dark:text-blue-400">
                      در حال محاسبه هش SHA-256 فایل...
                    </p>
                  )}
                  {uploadedApkFileMeta && (
                    <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 p-3 space-y-1 text-xs">
                      <p className="font-semibold text-emerald-900 dark:text-emerald-200">
                        فایل بارگذاری‌شده: {uploadedApkFileMeta.name} ({formatFileSize(uploadedApkFileMeta.size)})
                      </p>
                      <p dir="ltr" className="font-mono text-[11px] text-emerald-800 dark:text-emerald-300 break-all">
                        sha256:{uploadedApkFileMeta.sha256}
                      </p>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="apk-name"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      نام فایل اپلیکیشن (.apk)
                    </label>
                    <input
                      id="apk-name"
                      type="text"
                      value={apkName}
                      onChange={(e) => setApkName(e.target.value)}
                      placeholder="مثلاً استعلام یارانه.apk"
                      className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="apk-pkg"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      شناسه بسته (Package ID)
                    </label>
                    <input
                      id="apk-pkg"
                      type="text"
                      dir="ltr"
                      value={apkPackage}
                      onChange={(e) => setApkPackage(e.target.value)}
                      placeholder="com.example.app"
                      className="min-h-[44px] w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1120] px-3 font-mono text-sm text-slate-900 dark:text-slate-100 focus:border-blue-600 focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <p className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                    مجوزهای درخواستی اپلیکیشن (انتخاب کنید):
                  </p>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {PERMISSION_KEYS.map((perm) => {
                      const info = DANGEROUS_APK_PERMISSIONS[perm];
                      const checked = selectedPermissions.includes(perm);
                      return (
                        <label
                          key={perm}
                          className={`flex min-h-[44px] items-center gap-2.5 rounded-xl border px-3 py-2 text-xs cursor-pointer transition-colors ${
                            checked
                              ? info.critical
                                ? 'border-red-300 bg-red-50/70 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200'
                                : 'border-slate-900 bg-slate-50 text-slate-900 dark:border-blue-500 dark:bg-blue-950/30 dark:text-slate-100'
                              : 'border-[var(--app-border)] bg-transparent text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => togglePermission(perm)}
                            className="h-4 w-4 accent-blue-600"
                          />
                          <span className="font-medium leading-snug">{info.titleFa}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </>
            )}

            {validationError && (
              <p role="alert" className="text-sm font-medium text-red-700 dark:text-red-400">
                {validationError}
              </p>
            )}

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="submit"
                className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-slate-900 dark:bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 transition-colors cursor-pointer"
              >
                <Cpu className="h-4 w-4" aria-hidden="true" />
                تحلیل محلی در مرورگر
              </button>

              <button
                type="button"
                disabled={!localResult || cloudLoading}
                onClick={() => setShowConsentModal(true)}
                className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#1B2740] px-4 py-2.5 text-sm font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
              >
                {cloudLoading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Cloud className="h-4 w-4" aria-hidden="true" />
                )}
                {cloudLoading ? 'در حال تحلیل ابری...' : 'تحلیل عمیق ابری (اختیاری)'}
              </button>
            </div>
          </form>
        </section>

        {/* Results Column */}
        <section className="lg:col-span-6 space-y-4" aria-live="polite">
          {localResult && verdictMeta && VerdictIcon ? (
            <div className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] overflow-hidden">
              {/* Verdict Header */}
              <div className={`border-b p-5 sm:p-6 space-y-3 ${verdictMeta.surfaceClass}`}>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <TrafficLightIndicator verdict={localResult.verdict} size="sm" />
                    <span className={`text-sm font-bold ${verdictMeta.textClass}`}>
                      {verdictMeta.shortLabel}
                    </span>
                  </div>
                  <span className="text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                    موتور قوانین محلی (مرورگر) · امتیاز ریسک{' '}
                    <span dir="ltr" className="inline-block font-mono">
                      {localResult.riskScore}/100
                    </span>{' '}
                    ·{' '}
                    <span dir="ltr" className="inline-block font-mono">
                      {localResult.latencyMs}ms
                    </span>
                  </span>
                </div>

                <div className="flex items-start gap-2.5">
                  <VerdictIcon
                    className={`mt-0.5 h-6 w-6 shrink-0 ${verdictMeta.textClass}`}
                    aria-hidden="true"
                  />
                  <div>
                    <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                      {localResult.headline}
                    </h2>
                    <p className="mt-1 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                      {localResult.summary}
                    </p>
                  </div>
                </div>

                {/* Risk Progress Bar */}
                <div className="h-2 w-full rounded-full bg-slate-900/10 dark:bg-slate-100/10 overflow-hidden">
                  <div
                    className={`h-full transition-all duration-300 ${verdictMeta.barClass}`}
                    style={{ width: `${Math.max(6, localResult.riskScore)}%` }}
                  />
                </div>
              </div>

              {/* Signals & Action Body */}
              <div className="p-5 sm:p-6 space-y-5">
                {localResult.impersonatedEntity && (
                  <div className="text-sm text-slate-800 dark:text-slate-200">
                    <span className="font-semibold text-slate-600 dark:text-slate-400">
                      نهاد یا برند جعل‌شده:{' '}
                    </span>
                    <span className="font-bold text-red-800 dark:text-red-300">
                      {localResult.impersonatedEntity}
                    </span>
                  </div>
                )}

                <div className="space-y-2.5">
                  <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    نشانه‌های شناسایی‌شده در موتور محلی
                  </h3>
                  <ul className="divide-y divide-[var(--app-border)] border-t border-b border-[var(--app-border)]">
                    {localResult.signals.map((sig) => (
                      <li key={sig.code} className="py-2.5 flex items-start justify-between gap-4">
                        <div className="space-y-0.5">
                          <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                            {sig.label}
                          </p>
                          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                            {sig.detail}
                          </p>
                        </div>
                        {sig.weight > 0 && (
                          <span
                            dir="ltr"
                            className="inline-block text-xs font-mono font-semibold text-red-700 dark:text-red-400 tabular-nums shrink-0"
                          >
                            +{sig.weight}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="rounded-xl bg-slate-50 dark:bg-[#0B1120] p-4 space-y-1">
                  <p className="text-xs font-bold text-slate-900 dark:text-slate-100">
                    توصیه فوری سپر بانکی:
                  </p>
                  <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                    {localResult.recommendedAction}
                  </p>
                </div>

                {/* Honest Privacy & Digest Metadata */}
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span>
                    حریم خصوصی: این تحلیل کاملاً در مرورگر انجام شد (بدون ارسال به سرور)
                  </span>
                  <span dir="ltr" className="font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                    {mode === 'apk' && uploadedApkFileMeta
                      ? `sha256:${uploadedApkFileMeta.sha256.slice(0, 20)}...`
                      : localResult.localFingerprint}
                  </span>
                </div>

                {/* Actions Row: Save + Voice + Share + Report Threat */}
                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={handleSaveToShield}
                    disabled={savedToShield}
                    className={`inline-flex min-h-[42px] items-center gap-2 rounded-xl px-4 py-2 text-xs sm:text-sm font-semibold transition-colors cursor-pointer ${
                      savedToShield
                        ? 'bg-emerald-700 text-white'
                        : 'bg-red-700 text-white hover:bg-red-800'
                    }`}
                  >
                    {savedToShield ? (
                      <>
                        <Check className="h-4 w-4" aria-hidden="true" />
                        در تاریخچه شما ذخیره شد
                      </>
                    ) : (
                      <>
                        <ShieldBan className="h-4 w-4" aria-hidden="true" />
                        {localResult.verdict === 'safe'
                          ? 'ذخیره در تاریخچه بررسی‌ها'
                          : 'ثبت تهدید در تاریخچه'}
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    onClick={() => setShowReportModal(true)}
                    className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-amber-300 dark:border-amber-700/80 bg-amber-50/70 dark:bg-amber-950/30 px-3.5 py-2 text-xs sm:text-sm font-semibold text-amber-900 dark:text-amber-200 hover:bg-amber-100/70 dark:hover:bg-amber-950/50 transition-colors cursor-pointer"
                  >
                    <Flag className="h-4 w-4" aria-hidden="true" />
                    گزارش تهدید (فتا/بانک)
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleShareResult()}
                    className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] px-3.5 py-2 text-xs sm:text-sm font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                  >
                    {shareCopied ? (
                      <>
                        <Check className="h-4 w-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                        خلاصه کپی شد
                      </>
                    ) : (
                      <>
                        <Share2 className="h-4 w-4" aria-hidden="true" />
                        اشتراک‌گذاری نتیجه
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    onClick={handlePlayVoiceAlert}
                    className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[var(--app-border)] bg-[var(--app-surface)] px-3.5 py-2 text-xs sm:text-sm font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                  >
                    <Volume2 className="h-4 w-4" aria-hidden="true" />
                    هشدار صوتی
                  </button>
                </div>

                {voiceFeedback && (
                  <p className="text-xs text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-[#0B1120] rounded-lg px-3 py-2">
                    متن هشدار صوتی: «{voiceFeedback}»
                  </p>
                )}
              </div>
            </div>
          ) : (
            <div className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-8 text-center text-sm text-slate-500 dark:text-slate-400">
              یک پیامک، لینک یا فایل APK وارد کنید تا موتور محلی ظرف چند میلی‌ثانیه وضعیت آن را
              ارزیابی کند.
            </div>
          )}

          {/* Cloud AI Deep Analysis Card */}
          {cloudLoading && (
            <div className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-6 space-y-3 animate-pulse">
              <div className="h-4 w-48 rounded bg-slate-200 dark:bg-slate-700" />
              <div className="h-3 w-full rounded bg-slate-100 dark:bg-slate-800" />
              <div className="h-3 w-3/4 rounded bg-slate-100 dark:bg-slate-800" />
            </div>
          )}

          {cloudError && (
            <div
              role="alert"
              className="rounded-2xl border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 p-4 text-sm text-amber-900 dark:text-amber-200"
            >
              {cloudError}
            </div>
          )}

          {cloudResult && (
            <div className="rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Cloud className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                  <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    نتیجه تحلیل عمیق ابری (با رضایت شما و نسخه سانسورشده)
                  </h3>
                </div>
                <span
                  className={`text-xs font-bold tabular-nums ${
                    getVerdictMeta(cloudResult.verdict).textClass
                  }`}
                >
                  {getVerdictMeta(cloudResult.verdict).shortLabel} · امتیاز {cloudResult.riskScore}/100
                </span>
              </div>

              <div className="space-y-1.5">
                <p className="text-base font-bold text-slate-900 dark:text-slate-100">
                  {cloudResult.headline}
                </p>
                <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                  {cloudResult.summary}
                </p>
              </div>

              {cloudResult.impersonatedEntity && cloudResult.impersonatedEntity !== 'ندارد' && (
                <p className="text-xs text-slate-700 dark:text-slate-300">
                  <span className="font-semibold">هدف جعل‌شده: </span>
                  {cloudResult.impersonatedEntity}
                </p>
              )}

              {cloudResult.redFlags.length > 0 && (
                <ul className="space-y-1.5 text-sm text-slate-700 dark:text-slate-300 list-disc pr-5">
                  {cloudResult.redFlags.map((flag, idx) => (
                    <li key={idx}>{flag}</li>
                  ))}
                </ul>
              )}

              <div className="rounded-xl bg-slate-50 dark:bg-[#0B1120] px-4 py-3 text-xs sm:text-sm text-slate-800 dark:text-slate-200">
                <span className="font-bold">اقدام پیشنهادی: </span>
                {cloudResult.recommendedAction}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Explicit Consent Modal for Opt-In Cloud Deep Analysis */}
      {showConsentModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="cloud-consent-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2">
                <Lock className="h-5 w-5 text-blue-600 dark:text-blue-400 shrink-0" aria-hidden="true" />
                <h2
                  id="cloud-consent-title"
                  className="text-base font-bold text-slate-900 dark:text-slate-100"
                >
                  تأیید ارسال به تحلیل عمیق ابری (اختیاری)
                </h2>
              </div>
              <button
                type="button"
                aria-label="بستن پنجره رضایت"
                onClick={() => setShowConsentModal(false)}
                className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <p className="text-xs sm:text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
              تحلیل ابری کاملاً اختیاری است و داده زیر را برای بررسی هوشمند به سرور سپر بانکی و سرویس
              هوش مصنوعی Gemini ارسال می‌کند. سرور محتوای پیام شما را در لاگ یا پایگاه داده ذخیره نمی‌کند.
            </p>

            {mode === 'sms' && redactedPreview && (
              <div className="space-y-2.5">
                <div className="rounded-xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 p-3 text-xs text-emerald-900 dark:text-emerald-200 leading-relaxed">
                  <strong>سانسور خودکار سمت مرورگر فعال است:</strong> شماره کارت، شبا، شماره تلفن، کد
                  ملی، رمز پویا/کد تأیید، مبالغ و نام‌های قابل تشخیص پیش از ارسال حذف می‌شوند و لینک‌ها
                  برای تشخیص فیشینگ سالم باقی می‌مانند.
                  {redactedPreview.summary.totalRedactions > 0
                    ? ` (${redactedPreview.summary.totalRedactions} مورد حساس در این پیام حذف شد)`
                    : ' (در این پیام مورد حساس عددی/شخصی یافت نشد)'}
                </div>

                <div className="space-y-1">
                  <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                    متن دقیق که ارسال خواهد شد:
                  </p>
                  <div className="rounded-xl border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] p-3 text-xs text-slate-800 dark:text-slate-200 space-y-1 break-words">
                    <p>
                      <span className="text-slate-500">فرستنده: </span>
                      {redactedPreview.redactedSender || 'نامشخص'}
                    </p>
                    <p className="whitespace-pre-wrap leading-relaxed">
                      {redactedPreview.redactedText}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {mode === 'url' && (
              <div className="space-y-1">
                <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                  آدرس ارسالی برای بررسی دامنه:
                </p>
                <p
                  dir="ltr"
                  className="rounded-xl border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] p-3 font-mono text-xs text-slate-800 dark:text-slate-200 break-all"
                >
                  {urlInput.trim()}
                </p>
              </div>
            )}

            {mode === 'apk' && (
              <div className="rounded-xl border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] p-3 text-xs text-slate-800 dark:text-slate-200 space-y-1">
                <p>نام فایل: {apkName || 'نامشخص'}</p>
                <p>شناسه بسته: {apkPackage || 'نامشخص'}</p>
                <p>مجوزها: {selectedPermissions.join(', ') || 'ندارد'}</p>
                <p dir="ltr" className="font-mono text-[11px] break-all">
                  SHA-256: {uploadedApkFileMeta?.sha256 || 'ارسال نمی‌شود (فایل انتخاب نشده)'}
                </p>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setShowConsentModal(false)}
                className="min-h-[42px] rounded-xl border border-[var(--app-border)] px-4 py-2 text-xs sm:text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                انصراف (فقط تحلیل محلی)
              </button>
              <button
                type="button"
                onClick={() => void executeConfirmedCloudAnalysis()}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-blue-600 px-4 py-2 text-xs sm:text-sm font-semibold text-white hover:bg-blue-700 cursor-pointer"
              >
                <Cloud className="h-4 w-4" aria-hidden="true" />
                تأیید و ارسال به تحلیل ابری
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Report Threat to FATA & Bank Modal */}
      {showReportModal && localResult && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="report-threat-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl border border-[var(--app-border)] bg-[var(--app-surface)] p-5 sm:p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2">
                <Flag className="h-5 w-5 text-amber-600 dark:text-amber-400 shrink-0" aria-hidden="true" />
                <h2
                  id="report-threat-title"
                  className="text-base font-bold text-slate-900 dark:text-slate-100"
                >
                  متن آماده گزارش تهدید به پلیس فتا و بانک
                </h2>
              </div>
              <button
                type="button"
                aria-label="بستن پنجره گزارش تهدید"
                onClick={() => setShowReportModal(false)}
                className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              می‌توانید متن آماده زیر را کپی کرده و در سامانه گزارش مردمی پلیس فتا (fata.gov.ir · تلفن
              ۰۹۶۳۸۰) یا پشتیبانی بانک خود ثبت کنید. داده‌های شخصی شما به‌صورت خودکار از این متن سانسور
              شده‌اند.
            </p>

            <textarea
              readOnly
              rows={9}
              aria-label="متن آماده گزارش تهدید"
              value={buildFataBankReport()}
              className="w-full rounded-xl border border-[var(--app-border)] bg-slate-50 dark:bg-[#0B1120] p-3 text-xs leading-6 text-slate-800 dark:text-slate-200 focus:outline-none"
            />

            <div className="flex flex-wrap items-center justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setShowReportModal(false)}
                className="min-h-[42px] rounded-xl border border-[var(--app-border)] px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                بستن
              </button>
              <button
                type="button"
                onClick={() => void handleCopyFataReport()}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-slate-900 dark:bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:hover:bg-blue-500 cursor-pointer"
              >
                {reportCopied ? (
                  <>
                    <Check className="h-4 w-4" aria-hidden="true" />
                    متن گزارش کپی شد
                  </>
                ) : (
                  <>
                    <Copy className="h-4 w-4" aria-hidden="true" />
                    کپی متن گزارش فتا و بانک
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
