import type { FamilyAlertItem, FamilyMemberDevice, ThreatLogEntry } from '../data/seedData';

export const APP_STORAGE_KEY = 'separ_banki_user_data_v1';
export const APP_STORAGE_SCHEMA_VERSION = 1;

export interface PersistedUserSettings {
  simpleMode: boolean;
  demoMode: boolean;
}

export interface PersistedAppState {
  schemaVersion: number;
  threatLogs: ThreatLogEntry[];
  familyDevices: FamilyMemberDevice[];
  familyAlerts: FamilyAlertItem[];
  settings: PersistedUserSettings;
}

export const EMPTY_USER_STATE: PersistedAppState = {
  schemaVersion: APP_STORAGE_SCHEMA_VERSION,
  threatLogs: [],
  familyDevices: [],
  familyAlerts: [],
  settings: {
    simpleMode: false,
    demoMode: false,
  },
};

export function sanitizePersistedState(raw: unknown): PersistedAppState {
  if (!raw || typeof raw !== 'object') {
    return {
      ...EMPTY_USER_STATE,
      settings: { ...EMPTY_USER_STATE.settings },
    };
  }
  const obj = raw as Partial<PersistedAppState>;
  if (obj.schemaVersion !== APP_STORAGE_SCHEMA_VERSION) {
    return {
      ...EMPTY_USER_STATE,
      settings: { ...EMPTY_USER_STATE.settings },
    };
  }

  return {
    schemaVersion: APP_STORAGE_SCHEMA_VERSION,
    threatLogs: Array.isArray(obj.threatLogs) ? obj.threatLogs.slice(0, 200) : [],
    familyDevices: Array.isArray(obj.familyDevices) ? obj.familyDevices.slice(0, 50) : [],
    familyAlerts: Array.isArray(obj.familyAlerts) ? obj.familyAlerts.slice(0, 100) : [],
    settings: {
      simpleMode: Boolean(obj.settings?.simpleMode),
      demoMode: Boolean(obj.settings?.demoMode),
    },
  };
}

export function loadPersistedAppState(
  storage: Pick<Storage, 'getItem'> | null | undefined,
): PersistedAppState {
  if (!storage) {
    return { ...EMPTY_USER_STATE, settings: { ...EMPTY_USER_STATE.settings } };
  }
  try {
    const raw = storage.getItem(APP_STORAGE_KEY);
    if (!raw) {
      return { ...EMPTY_USER_STATE, settings: { ...EMPTY_USER_STATE.settings } };
    }
    return sanitizePersistedState(JSON.parse(raw));
  } catch {
    return { ...EMPTY_USER_STATE, settings: { ...EMPTY_USER_STATE.settings } };
  }
}

export function savePersistedAppState(
  storage: Pick<Storage, 'setItem'> | null | undefined,
  state: PersistedAppState,
): void {
  if (!storage) return;
  try {
    storage.setItem(
      APP_STORAGE_KEY,
      JSON.stringify({
        ...state,
        schemaVersion: APP_STORAGE_SCHEMA_VERSION,
      }),
    );
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function clearPersistedAppState(
  storage: Pick<Storage, 'removeItem'> | null | undefined,
): void {
  if (!storage) return;
  try {
    storage.removeItem(APP_STORAGE_KEY);
  } catch {
    // Ignore errors
  }
}

export function serializeUserDataForExport(state: PersistedAppState): string {
  return JSON.stringify(
    {
      exportedAt: new Date().toISOString(),
      product: 'سپر بانکی (نسخه پیش‌نمایش وب)',
      ...state,
      schemaVersion: APP_STORAGE_SCHEMA_VERSION,
    },
    null,
    2,
  );
}
