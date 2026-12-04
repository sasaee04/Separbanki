import { describe, expect, it } from 'vitest';
import {
  DEFAULT_APPEARANCE_SETTINGS,
  isTimeInScheduleWindow,
  loadAppearanceSettings,
  parseTimeToMinutes,
  resolveEffectiveTheme,
  sanitizeAppearanceSettings,
  saveAppearanceSettings,
} from './theme';

describe('Appearance & Dark Mode logic (theme.ts)', () => {
  it('parseTimeToMinutes validates 24-hour HH:MM strings', () => {
    expect(parseTimeToMinutes('00:00')).toBe(0);
    expect(parseTimeToMinutes('07:30')).toBe(450);
    expect(parseTimeToMinutes('19:00')).toBe(1140);
    expect(parseTimeToMinutes('23:59')).toBe(1439);
    expect(parseTimeToMinutes('24:00')).toBeNull();
    expect(parseTimeToMinutes('9:00')).toBeNull();
    expect(parseTimeToMinutes('invalid')).toBeNull();
  });

  it('isTimeInScheduleWindow handles overnight windows (19:00 to 07:00)', () => {
    expect(isTimeInScheduleWindow(22 * 60 + 30, '19:00', '07:00')).toBe(true);
    expect(isTimeInScheduleWindow(2 * 60 + 15, '19:00', '07:00')).toBe(true);
    expect(isTimeInScheduleWindow(19 * 60, '19:00', '07:00')).toBe(true);
    expect(isTimeInScheduleWindow(7 * 60, '19:00', '07:00')).toBe(false);
    expect(isTimeInScheduleWindow(13 * 60, '19:00', '07:00')).toBe(false);
  });

  it('isTimeInScheduleWindow handles same-day windows (09:00 to 17:00)', () => {
    expect(isTimeInScheduleWindow(12 * 60, '09:00', '17:00')).toBe(true);
    expect(isTimeInScheduleWindow(8 * 60 + 59, '09:00', '17:00')).toBe(false);
    expect(isTimeInScheduleWindow(17 * 60, '09:00', '17:00')).toBe(false);
  });

  it('resolveEffectiveTheme respects mode, system preference, and active night schedule', () => {
    expect(
      resolveEffectiveTheme({ ...DEFAULT_APPEARANCE_SETTINGS, mode: 'light' }, true, 12 * 60),
    ).toBe('light');
    expect(
      resolveEffectiveTheme({ ...DEFAULT_APPEARANCE_SETTINGS, mode: 'dark' }, false, 12 * 60),
    ).toBe('dark');
    expect(
      resolveEffectiveTheme({ ...DEFAULT_APPEARANCE_SETTINGS, mode: 'system' }, true, 12 * 60),
    ).toBe('dark');
    expect(
      resolveEffectiveTheme({ ...DEFAULT_APPEARANCE_SETTINGS, mode: 'system' }, false, 12 * 60),
    ).toBe('light');

    expect(
      resolveEffectiveTheme(
        {
          ...DEFAULT_APPEARANCE_SETTINGS,
          mode: 'light',
          scheduleEnabled: true,
          scheduleStart: '19:00',
          scheduleEnd: '07:00',
        },
        false,
        21 * 60,
      ),
    ).toBe('dark');

    expect(
      resolveEffectiveTheme(
        {
          ...DEFAULT_APPEARANCE_SETTINGS,
          mode: 'light',
          scheduleEnabled: true,
          scheduleStart: '19:00',
          scheduleEnd: '07:00',
        },
        false,
        14 * 60,
      ),
    ).toBe('light');
  });

  it('sanitizeAppearanceSettings and storage helpers handle valid and corrupted data', () => {
    const store = new Map<string, string>();
    const mockStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
    };

    const custom = {
      ...DEFAULT_APPEARANCE_SETTINGS,
      mode: 'dark' as const,
      softContrast: true,
      textSize: 'lg' as const,
    };
    saveAppearanceSettings(mockStorage, custom);
    expect(loadAppearanceSettings(mockStorage)).toEqual(custom);

    store.set('nava_appearance_settings_v1', '{not-json');
    expect(loadAppearanceSettings(mockStorage)).toEqual(DEFAULT_APPEARANCE_SETTINGS);

    const sanitized = sanitizeAppearanceSettings({
      mode: 'neon',
      scheduleStart: '99:99',
      softContrast: 1,
      textSize: 'huge',
    });
    expect(sanitized.mode).toBe('light');
    expect(sanitized.scheduleStart).toBe('19:00');
    expect(sanitized.softContrast).toBe(true);
    expect(sanitized.textSize).toBe('md');
  });
});
