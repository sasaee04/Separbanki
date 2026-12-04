export type ThemeMode = 'light' | 'dark' | 'system';
export type TextSize = 'sm' | 'md' | 'lg';

export interface AppearanceSettings {
  mode: ThemeMode;
  scheduleEnabled: boolean;
  scheduleStart: string; // HH:MM (24h)
  scheduleEnd: string; // HH:MM (24h)
  softContrast: boolean;
  textSize: TextSize;
  reduceMotion: boolean;
}

export const APPEARANCE_STORAGE_KEY = 'nava_appearance_settings_v1';

export const DEFAULT_APPEARANCE_SETTINGS: AppearanceSettings = {
  mode: 'light',
  scheduleEnabled: false,
  scheduleStart: '19:00',
  scheduleEnd: '07:00',
  softContrast: false,
  textSize: 'md',
  reduceMotion: false,
};

export function parseTimeToMinutes(timeStr: string): number | null {
  if (typeof timeStr !== 'string') return null;
  const match = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(timeStr.trim());
  if (!match) return null;
  const hours = Number(match[1]);
  const minutes = Number(match[2]);
  return hours * 60 + minutes;
}

export function isTimeInScheduleWindow(
  currentMinutes: number,
  startStr: string,
  endStr: string
): boolean {
  const start = parseTimeToMinutes(startStr);
  const end = parseTimeToMinutes(endStr);
  if (start === null || end === null || start === end) {
    return false;
  }
  const normalizedCurrent = ((currentMinutes % 1440) + 1440) % 1440;
  if (start < end) {
    return normalizedCurrent >= start && normalizedCurrent < end;
  }
  // Overnight window (e.g., 19:00 -> 07:00)
  return normalizedCurrent >= start || normalizedCurrent < end;
}

export function resolveEffectiveTheme(
  settings: AppearanceSettings,
  systemPrefersDark: boolean,
  currentMinutes: number
): 'light' | 'dark' {
  if (
    settings.scheduleEnabled &&
    isTimeInScheduleWindow(currentMinutes, settings.scheduleStart, settings.scheduleEnd)
  ) {
    return 'dark';
  }
  if (settings.mode === 'dark') {
    return 'dark';
  }
  if (settings.mode === 'light') {
    return 'light';
  }
  return systemPrefersDark ? 'dark' : 'light';
}

export function sanitizeAppearanceSettings(raw: unknown): AppearanceSettings {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_APPEARANCE_SETTINGS };
  }
  const data = raw as Partial<AppearanceSettings>;
  const mode: ThemeMode =
    data.mode === 'light' || data.mode === 'dark' || data.mode === 'system'
      ? data.mode
      : DEFAULT_APPEARANCE_SETTINGS.mode;
  const textSize: TextSize =
    data.textSize === 'sm' || data.textSize === 'md' || data.textSize === 'lg'
      ? data.textSize
      : DEFAULT_APPEARANCE_SETTINGS.textSize;
  const scheduleStart =
    typeof data.scheduleStart === 'string' && parseTimeToMinutes(data.scheduleStart) !== null
      ? data.scheduleStart
      : DEFAULT_APPEARANCE_SETTINGS.scheduleStart;
  const scheduleEnd =
    typeof data.scheduleEnd === 'string' && parseTimeToMinutes(data.scheduleEnd) !== null
      ? data.scheduleEnd
      : DEFAULT_APPEARANCE_SETTINGS.scheduleEnd;

  return {
    mode,
    scheduleEnabled: Boolean(data.scheduleEnabled),
    scheduleStart,
    scheduleEnd,
    softContrast: Boolean(data.softContrast),
    textSize,
    reduceMotion: Boolean(data.reduceMotion),
  };
}

export function loadAppearanceSettings(
  storage: Pick<Storage, 'getItem'> | null | undefined
): AppearanceSettings {
  if (!storage) return { ...DEFAULT_APPEARANCE_SETTINGS };
  try {
    const raw = storage.getItem(APPEARANCE_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_APPEARANCE_SETTINGS };
    return sanitizeAppearanceSettings(JSON.parse(raw));
  } catch {
    return { ...DEFAULT_APPEARANCE_SETTINGS };
  }
}

export function saveAppearanceSettings(
  storage: Pick<Storage, 'setItem'> | null | undefined,
  settings: AppearanceSettings
): void {
  if (!storage) return;
  try {
    storage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // Ignore quota or privacy mode errors gracefully
  }
}

export function applyAppearanceToDocument(
  doc: Document,
  settings: AppearanceSettings,
  effectiveTheme: 'light' | 'dark'
): void {
  const root = doc.documentElement;
  if (effectiveTheme === 'dark') {
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
  }
  root.setAttribute('data-theme', effectiveTheme);
  root.setAttribute('data-soft-contrast', settings.softContrast ? 'true' : 'false');
  root.setAttribute('data-text-size', settings.textSize);
  root.setAttribute('data-reduce-motion', settings.reduceMotion ? 'true' : 'false');
}
