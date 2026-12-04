import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BookOpen,
  LayoutDashboard,
  Layers,
  Menu,
  Moon,
  ScanSearch,
  Settings,
  Shield,
  Smartphone,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { ThemeProvider, useTheme } from './context/ThemeContext';
import {
  DEMO_FAMILY_ALERTS,
  DEMO_FAMILY_DEVICES,
  DEMO_THREAT_LOGS,
  INITIAL_SHIELD_LAYERS,
  type FamilyAlertItem,
  type FamilyMemberDevice,
  type ThreatLogEntry,
} from './data/seedData';
import {
  clearPersistedAppState,
  EMPTY_USER_STATE,
  loadPersistedAppState,
  savePersistedAppState,
  serializeUserDataForExport,
  type PersistedAppState,
} from './security/storage';
import { refreshRulesInBackground } from './security/rulesLoader';
import { ShieldDashboardView } from './components/ShieldDashboardView';
import { ThreatAnalyzerView } from './components/ThreatAnalyzerView';
import { FamilyGuardianView } from './components/FamilyGuardianView';
import { PhoneSimulatorView } from './components/PhoneSimulatorView';
import { ArchitecturePlansView } from './components/ArchitecturePlansView';
import { EducationView, type EducationTryPayload } from './components/EducationView';
import { LegalPagesView } from './components/LegalPagesView';
import { SettingsView } from './components/SettingsView';
import { PWAInstallButton } from './components/PWAInstallButton';
import { OfflineIndicator } from './components/OfflineIndicator';

type NavTab =
  | 'dashboard'
  | 'analyzer'
  | 'education'
  | 'family'
  | 'simulator'
  | 'plans'
  | 'settings'
  | 'privacy'
  | 'terms';

function formatPersianTimeNow(): string {
  try {
    return new Intl.DateTimeFormat('fa-IR', {
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date());
  } catch {
    return 'هم‌اکنون';
  }
}

function SeparBankiShell() {
  const { effectiveTheme, toggleDarkMode } = useTheme();
  const isDark = effectiveTheme === 'dark';

  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [previousTab, setPreviousTab] = useState<NavTab>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Versioned persisted user data in localStorage (clean empty state on first visit)
  const [userState, setUserState] = useState<PersistedAppState>(() =>
    loadPersistedAppState(typeof window !== 'undefined' ? window.localStorage : null),
  );

  // Demo-mode-only alert resolution state (kept separate so real user data is never polluted)
  const [demoAlerts, setDemoAlerts] = useState<FamilyAlertItem[]>(DEMO_FAMILY_ALERTS);
  const [demoDevices, setDemoDevices] = useState<FamilyMemberDevice[]>(DEMO_FAMILY_DEVICES);

  // Payload pushed from Education view to Analyzer view
  const [analyzerDraft, setAnalyzerDraft] = useState<EducationTryPayload | null>(null);

  useEffect(() => {
    savePersistedAppState(typeof window !== 'undefined' ? window.localStorage : null, userState);
  }, [userState]);

  useEffect(() => {
    // Non-blocking background refresh of signed shared threat rules (/api/rules)
    void refreshRulesInBackground();
  }, []);

  const demoMode = userState.settings.demoMode;
  const simpleMode = userState.settings.simpleMode;

  const displayedLogs = demoMode ? DEMO_THREAT_LOGS : userState.threatLogs;
  const displayedDevices = demoMode ? demoDevices : userState.familyDevices;
  const displayedAlerts = demoMode ? demoAlerts : userState.familyAlerts;

  const pendingFamilyAlertsCount = useMemo(
    () => displayedAlerts.filter((a) => a.status === 'pending').length,
    [displayedAlerts],
  );

  const navigateTo = useCallback(
    (tab: NavTab) => {
      if (tab === 'privacy' || tab === 'terms') {
        if (activeTab !== 'privacy' && activeTab !== 'terms') {
          setPreviousTab(activeTab);
        }
      }
      setActiveTab(tab);
      setMobileMenuOpen(false);
    },
    [activeTab],
  );

  const handleToggleSimpleMode = () => {
    setUserState((prev) => ({
      ...prev,
      settings: { ...prev.settings, simpleMode: !prev.settings.simpleMode },
    }));
  };

  const handleToggleDemoMode = () => {
    setUserState((prev) => ({
      ...prev,
      settings: { ...prev.settings, demoMode: !prev.settings.demoMode },
    }));
  };

  const handleAddThreatLog = (entry: Omit<ThreatLogEntry, 'id' | 'timestamp'>) => {
    const newItem: ThreatLogEntry = {
      ...entry,
      id: `thr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: `امروز · ${formatPersianTimeNow()}`,
    };
    setUserState((prev) => ({
      ...prev,
      threatLogs: [newItem, ...prev.threatLogs].slice(0, 200),
    }));
  };

  const handleUpdateThreatAction = (id: string, action: ThreatLogEntry['actionTaken']) => {
    setUserState((prev) => ({
      ...prev,
      threatLogs: prev.threatLogs.map((item) =>
        item.id === id ? { ...item, actionTaken: action } : item,
      ),
    }));
  };

  const handleAddFamilyDevice = (
    device: Omit<FamilyMemberDevice, 'id' | 'lastChecked' | 'blockedThisMonth'>,
  ) => {
    const created: FamilyMemberDevice = {
      ...device,
      id: `fam-${Date.now()}`,
      lastChecked: 'ذخیره‌شده در مرورگر',
      blockedThisMonth: 0,
    };
    setUserState((prev) => ({
      ...prev,
      familyDevices: [...prev.familyDevices, created],
    }));
  };

  const handleRemoveFamilyDevice = (id: string) => {
    setUserState((prev) => ({
      ...prev,
      familyDevices: prev.familyDevices.filter((d) => d.id !== id),
    }));
  };

  const handleToggleFamilyDeviceShield = (id: string) => {
    if (demoMode) {
      setDemoDevices((prev) =>
        prev.map((d) => (d.id === id ? { ...d, shieldActive: !d.shieldActive } : d)),
      );
      return;
    }
    setUserState((prev) => ({
      ...prev,
      familyDevices: prev.familyDevices.map((d) =>
        d.id === id ? { ...d, shieldActive: !d.shieldActive } : d,
      ),
    }));
  };

  const handleResolveFamilyAlert = (
    id: string,
    decision: 'blocked' | 'allowed',
    note: string,
  ) => {
    if (demoMode) {
      setDemoAlerts((prev) =>
        prev.map((a) => (a.id === id ? { ...a, status: decision, guardianNote: note } : a)),
      );
      return;
    }
    setUserState((prev) => ({
      ...prev,
      familyAlerts: prev.familyAlerts.map((a) =>
        a.id === id ? { ...a, status: decision, guardianNote: note } : a,
      ),
    }));
  };

  const handleSimulateParentThreat = () => {
    const firstDevice = displayedDevices[0];
    const simulated: FamilyAlertItem = {
      id: `sim-${Date.now()}`,
      memberId: firstDevice?.id ?? 'preview-parent',
      memberName: firstDevice?.name ?? 'عضو خانواده (شبیه‌سازی)',
      relation: firstDevice?.relation ?? 'والدین',
      deviceModel: firstDevice?.phoneModel ?? 'گوشی اندرویدی',
      timestamp: `هم‌اکنون · ${formatPersianTimeNow()}`,
      layerId: 'link',
      title: 'شبیه‌سازی هشدار: لینک جعلی «ابلاغیه ثنا / هزینه ۲ هزار تومان»',
      description:
        'این یک سناریوی آزمایشی است برای نمایش نحوه اطلاع‌رسانی در اپلیکیشن بومی (اتصال واقعی بین گوشی‌ها هنوز پیاده نشده است).',
      artifact: 'https://adliran-sana.top/pay-2000',
      verdict: 'dangerous',
      status: 'pending',
    };
    if (demoMode) {
      setDemoAlerts((prev) => [simulated, ...prev]);
    } else {
      setUserState((prev) => ({
        ...prev,
        familyAlerts: [simulated, ...prev.familyAlerts].slice(0, 100),
      }));
    }
  };

  const handleTryFromEducation = (payload: EducationTryPayload) => {
    setAnalyzerDraft(payload);
    navigateTo('analyzer');
  };

  const handleExportUserData = () => {
    const json = serializeUserDataForExport(userState);
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `separ-banki-backup-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleClearAllUserData = () => {
    clearPersistedAppState(typeof window !== 'undefined' ? window.localStorage : null);
    setUserState({
      ...EMPTY_USER_STATE,
      settings: { ...EMPTY_USER_STATE.settings },
    });
  };

  const navItems: ReadonlyArray<{
    id: NavTab;
    label: string;
    Icon: typeof LayoutDashboard;
  }> = [
    { id: 'dashboard', label: 'داشبورد', Icon: LayoutDashboard },
    { id: 'analyzer', label: 'تحلیلگر تهدید', Icon: ScanSearch },
    { id: 'education', label: 'آموزش', Icon: BookOpen },
    { id: 'family', label: 'محافظ خانواده', Icon: Users },
    { id: 'simulator', label: 'شبیه‌ساز اندروید', Icon: Smartphone },
    { id: 'plans', label: 'معماری و طرح‌ها', Icon: Layers },
    { id: 'settings', label: 'تنظیمات', Icon: Settings },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[var(--app-canvas)] text-[var(--app-text-primary)]">
      {/* Persistent Top Header */}
      <header className="sticky top-0 z-30 border-b border-[var(--app-border)] bg-[var(--app-surface)]/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          {/* Brand + Persistent Web Preview Badge */}
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => navigateTo('dashboard')}
              className="flex items-center gap-2.5 text-right cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 rounded-lg"
            >
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-slate-900 dark:bg-blue-600 text-white">
                <Shield className="h-5 w-5" aria-hidden="true" />
              </span>
              <span className="min-w-0">
                <span className="flex flex-wrap items-center gap-2">
                  <span className="text-base font-bold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    سپر بانکی
                  </span>
                  <span className="inline-flex items-center rounded-md border border-amber-300 dark:border-amber-700/80 bg-amber-50 dark:bg-amber-950/50 px-2 py-0.5 text-[11px] font-bold text-amber-900 dark:text-amber-300 whitespace-nowrap">
                    نسخه پیش‌نمایش وب
                  </span>
                </span>
              </span>
            </button>
          </div>

          {/* Desktop Navigation */}
          <nav aria-label="ناوبری اصلی" className="hidden xl:flex items-center gap-1">
            {navItems.map(({ id, label, Icon }) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => navigateTo(id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-slate-900 text-white dark:bg-blue-600'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{label}</span>
                  {id === 'family' && pendingFamilyAlertsCount > 0 && (
                    <span className="inline-flex h-4 min-w-4 items-center justify-center rounded bg-red-600 px-1 text-[10px] font-bold text-white tabular-nums">
                      {pendingFamilyAlertsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Header Utility Actions */}
          <div className="flex items-center gap-2 shrink-0">
            <div className="hidden sm:block">
              <PWAInstallButton />
            </div>

            <button
              type="button"
              onClick={() => toggleDarkMode(!isDark)}
              aria-label={isDark ? 'تغییر به حالت روز' : 'تغییر به حالت شب'}
              title={isDark ? 'حالت روز' : 'حالت شب'}
              className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--app-border)] bg-[var(--app-surface)] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              {isDark ? (
                <Sun className="h-4 w-4 text-amber-400" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            <button
              type="button"
              aria-label={mobileMenuOpen ? 'بستن منو' : 'باز کردن منو'}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              className="inline-flex xl:hidden h-9 w-9 items-center justify-center rounded-lg border border-[var(--app-border)] bg-[var(--app-surface)] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {mobileMenuOpen ? (
                <X className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Menu className="h-5 w-5" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        {/* Persistent Honest Web Preview Notice Bar */}
        <div className="border-t border-[var(--app-border)] bg-slate-50/90 dark:bg-[#0D1526]">
          <div className="mx-auto max-w-7xl px-4 py-2 sm:px-6 text-[11px] sm:text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            <strong className="font-semibold text-slate-800 dark:text-slate-200">
              نسخه پیش‌نمایش وب:
            </strong>{' '}
            این نسخه پیامک، لینک و مشخصات/فایل APK را که خودتان وارد می‌کنید به‌صورت محلی در مرورگر
            تحلیل می‌کند. محافظت خودکار روی گوشی در نسخهٔ آزمایشی اپ اندروید (شنود اعلان، فیلتر محلی DNS با پشتیبانی IPv4/IPv6، هشدار و ممیزی پس‌ازنصب APK و یادآور محدود رمز پویا) و افزونهٔ فیلتر پیامک فرستندگان ناشناس iOS پیاده شده اما هنوز منتشر نشده‌اند؛ مسدودسازی پنهان نصب APK، قطع کامل شبکه در OTP، مدل TFLite/ONNX و SDK بانکی وجود ندارد.
          </div>
        </div>

        {/* Mobile & Tablet Drawer Navigation */}
        {mobileMenuOpen && (
          <nav
            aria-label="منوی موبایل"
            className="xl:hidden border-t border-[var(--app-border)] bg-[var(--app-surface)] px-4 py-3 space-y-1.5"
          >
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
              {navItems.map(({ id, label, Icon }) => {
                const active = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    onClick={() => navigateTo(id)}
                    className={`flex min-h-[42px] items-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold transition-colors cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-white dark:bg-blue-600'
                        : 'bg-slate-50 dark:bg-[#0B1120] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span className="truncate">{label}</span>
                  </button>
                );
              })}
            </div>
            <div className="pt-2 sm:hidden">
              <PWAInstallButton />
            </div>
          </nav>
        )}
      </header>

      {/* Main Content */}
      <main className="flex-1 mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 sm:py-8">
        {activeTab === 'dashboard' && (
          <ShieldDashboardView
            layers={INITIAL_SHIELD_LAYERS}
            threatLogs={displayedLogs}
            pendingFamilyAlertsCount={pendingFamilyAlertsCount}
            simpleMode={simpleMode}
            demoMode={demoMode}
            onToggleSimpleMode={handleToggleSimpleMode}
            onToggleDemoMode={handleToggleDemoMode}
            onGoToAnalyzer={() => navigateTo('analyzer')}
            onGoToFamily={() => navigateTo('family')}
            onGoToEducation={() => navigateTo('education')}
            onUpdateThreatAction={handleUpdateThreatAction}
          />
        )}

        {activeTab === 'analyzer' && (
          <ThreatAnalyzerView
            onAddBlockedThreat={handleAddThreatLog}
            draftPayload={analyzerDraft}
            onDraftConsumed={() => setAnalyzerDraft(null)}
          />
        )}

        {activeTab === 'education' && (
          <EducationView onTryInAnalyzer={handleTryFromEducation} />
        )}

        {activeTab === 'family' && (
          <FamilyGuardianView
            devices={displayedDevices}
            alerts={displayedAlerts}
            demoMode={demoMode}
            onToggleDemoMode={handleToggleDemoMode}
            onResolveAlert={handleResolveFamilyAlert}
            onSimulateParentThreat={handleSimulateParentThreat}
            onAddDevice={handleAddFamilyDevice}
            onRemoveDevice={handleRemoveFamilyDevice}
            onToggleDeviceShield={handleToggleFamilyDeviceShield}
            onGoToPlans={() => navigateTo('plans')}
          />
        )}

        {activeTab === 'simulator' && (
          <PhoneSimulatorView
            onLogIntercept={handleAddThreatLog}
            onGoToPlans={() => navigateTo('plans')}
          />
        )}

        {activeTab === 'plans' && (
          <ArchitecturePlansView onOpenPrivacy={() => navigateTo('privacy')} />
        )}

        {activeTab === 'settings' && (
          <SettingsView
            threatLogsCount={userState.threatLogs.length}
            familyDevicesCount={userState.familyDevices.length}
            onExportData={handleExportUserData}
            onClearAllData={handleClearAllUserData}
            onOpenLegalPage={(page) => navigateTo(page)}
          />
        )}

        {(activeTab === 'privacy' || activeTab === 'terms') && (
          <LegalPagesView
            page={activeTab}
            onBack={() => navigateTo(previousTab === 'privacy' || previousTab === 'terms' ? 'dashboard' : previousTab)}
          />
        )}
      </main>

      {/* Footer with Privacy Policy & Terms of Use Links */}
      <footer className="border-t border-[var(--app-border)] bg-[var(--app-surface)] mt-auto">
        <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-5 sm:flex-row sm:items-center sm:justify-between sm:px-6 text-xs text-slate-600 dark:text-slate-400">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              سپر بانکی — نسخه پیش‌نمایش وب
            </span>
            <span aria-hidden="true">·</span>
            <span>تحلیل پیش‌فرض محلی در مرورگر (تحلیل ابری اختیاری و سانسورشده)</span>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={() => navigateTo('privacy')}
              className="font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:underline cursor-pointer"
            >
              سیاست حفظ حریم خصوصی
            </button>
            <button
              type="button"
              onClick={() => navigateTo('terms')}
              className="font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:underline cursor-pointer"
            >
              شرایط استفاده
            </button>
            <span dir="ltr" className="text-[11px] text-slate-500 dark:text-slate-400">
              © 2026 Akbar Aghoch
            </span>
          </div>
        </div>
      </footer>

      <OfflineIndicator />
    </div>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <SeparBankiShell />
    </ThemeProvider>
  );
}
