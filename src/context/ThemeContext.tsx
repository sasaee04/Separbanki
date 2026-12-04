import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  AppearanceSettings,
  DEFAULT_APPEARANCE_SETTINGS,
  TextSize,
  ThemeMode,
  applyAppearanceToDocument,
  isTimeInScheduleWindow,
  loadAppearanceSettings,
  resolveEffectiveTheme,
  saveAppearanceSettings,
} from '../utils/theme';

interface ThemeContextValue {
  settings: AppearanceSettings;
  effectiveTheme: 'light' | 'dark';
  systemPrefersDark: boolean;
  isScheduleActiveNow: boolean;
  lastSavedAt: string | null;
  setThemeMode: (mode: ThemeMode) => void;
  toggleDarkMode: (enable: boolean) => void;
  setScheduleEnabled: (enabled: boolean) => void;
  setScheduleRange: (start: string, end: string) => void;
  setSoftContrast: (enabled: boolean) => void;
  setTextSize: (size: TextSize) => void;
  setReduceMotion: (enabled: boolean) => void;
  resetAppearance: () => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function getCurrentMinutes(): number {
  const now = new Date();
  return now.getHours() * 60 + now.getMinutes();
}

function formatSavedTime(): string {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [settings, setSettings] = useState<AppearanceSettings>(() =>
    loadAppearanceSettings(typeof window !== 'undefined' ? window.localStorage : null)
  );
  const [systemPrefersDark, setSystemPrefersDark] = useState<boolean>(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  });
  const [currentMinutes, setCurrentMinutes] = useState<number>(() => getCurrentMinutes());
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const handleChange = (event: MediaQueryListEvent) => {
      setSystemPrefersDark(event.matches);
    };
    media.addEventListener('change', handleChange);
    return () => media.removeEventListener('change', handleChange);
  }, []);

  useEffect(() => {
    if (!settings.scheduleEnabled) return;
    setCurrentMinutes(getCurrentMinutes());
    const interval = window.setInterval(() => {
      setCurrentMinutes(getCurrentMinutes());
    }, 30000);
    return () => window.clearInterval(interval);
  }, [settings.scheduleEnabled]);

  const isScheduleActiveNow = useMemo(
    () =>
      settings.scheduleEnabled &&
      isTimeInScheduleWindow(currentMinutes, settings.scheduleStart, settings.scheduleEnd),
    [settings.scheduleEnabled, settings.scheduleStart, settings.scheduleEnd, currentMinutes]
  );

  const effectiveTheme = useMemo(
    () => resolveEffectiveTheme(settings, systemPrefersDark, currentMinutes),
    [settings, systemPrefersDark, currentMinutes]
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    applyAppearanceToDocument(document, settings, effectiveTheme);
  }, [settings, effectiveTheme]);

  const commitSettings = useCallback(
    (updater: (prev: AppearanceSettings) => AppearanceSettings) => {
      setSettings((prev) => {
        const next = updater(prev);
        saveAppearanceSettings(typeof window !== 'undefined' ? window.localStorage : null, next);
        return next;
      });
      setLastSavedAt(formatSavedTime());
    },
    []
  );

  const setThemeMode = useCallback(
    (mode: ThemeMode) => {
      commitSettings((prev) => ({
        ...prev,
        mode,
        scheduleEnabled: mode === 'light' ? false : prev.scheduleEnabled,
      }));
    },
    [commitSettings]
  );

  const toggleDarkMode = useCallback(
    (enable: boolean) => {
      commitSettings((prev) => ({
        ...prev,
        mode: enable ? 'dark' : 'light',
        scheduleEnabled: enable ? prev.scheduleEnabled : false,
      }));
    },
    [commitSettings]
  );

  const setScheduleEnabled = useCallback(
    (enabled: boolean) => {
      commitSettings((prev) => ({ ...prev, scheduleEnabled: enabled }));
    },
    [commitSettings]
  );

  const setScheduleRange = useCallback(
    (start: string, end: string) => {
      commitSettings((prev) => ({
        ...prev,
        scheduleStart: start,
        scheduleEnd: end,
      }));
    },
    [commitSettings]
  );

  const setSoftContrast = useCallback(
    (enabled: boolean) => {
      commitSettings((prev) => ({ ...prev, softContrast: enabled }));
    },
    [commitSettings]
  );

  const setTextSize = useCallback(
    (textSize: TextSize) => {
      commitSettings((prev) => ({ ...prev, textSize }));
    },
    [commitSettings]
  );

  const setReduceMotion = useCallback(
    (reduceMotion: boolean) => {
      commitSettings((prev) => ({ ...prev, reduceMotion }));
    },
    [commitSettings]
  );

  const resetAppearance = useCallback(() => {
    commitSettings(() => ({ ...DEFAULT_APPEARANCE_SETTINGS }));
  }, [commitSettings]);

  const value = useMemo<ThemeContextValue>(
    () => ({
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
    }),
    [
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
    ]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return ctx;
}
