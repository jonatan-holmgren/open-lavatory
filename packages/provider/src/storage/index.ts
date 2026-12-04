import { type Observable, observable } from "@openlv/core";

import { DEFAULT_SETTINGS } from "./default.js";
import { parseProviderStorage, type ProviderStorage, serializeProviderStorage } from "./version.js";

const DEFAULT_STORAGE_KEY = "@openlv/connector/settings";

export type {
  ProviderStorage,
  SignalingProtocol,
  TurnServer,
  UserThemePreference,
  WebRTCSettings,
} from "./version.js";

export type ProviderStorageParameters = {
  storage?: Storage;
  defaultAutoReconnect?: boolean;
};

const createPassthrough = () => {
  const map = new Map<string, string>();

  return {
    getItem: (key: string) => map.get(key),
    setItem: (key: string, value: string) => {
      map.set(key, value);
    },
  };
};

const getStorage = () => {
  if (globalThis.window === undefined) return;

  if (!("localStorage" in globalThis)) return;

  return globalThis.localStorage;
};

export type ProviderStorageR = {
  settings: Observable<ProviderStorage>;
  getSettings: () => ProviderStorage;
  setSettings: (update: ProviderStorage) => void;
};

export const createProviderStorage = ({
  storage,
  defaultAutoReconnect = DEFAULT_SETTINGS.autoReconnect,
}: ProviderStorageParameters): ProviderStorageR => {
  const io = storage ?? getStorage() ?? createPassthrough();
  const getSettings = () => {
    const stored = io.getItem(DEFAULT_STORAGE_KEY);

    return stored ? parseProviderStorage(stored) : { ...DEFAULT_SETTINGS, autoReconnect: defaultAutoReconnect };
  };
  const [settings, setSettings] = observable<ProviderStorage>(getSettings());

  return {
    settings,
    getSettings,
    setSettings: (update: ProviderStorage) => {
      io.setItem(DEFAULT_STORAGE_KEY, serializeProviderStorage(update));
      setSettings(update);
    },
  };
};
