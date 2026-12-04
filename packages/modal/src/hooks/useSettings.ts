import type {
  ProviderStorage,
  SignalingProtocol,
  UserThemePreference,
  WebRTCSettings,
} from "@openlv/provider/storage";
import { createSignal, onCleanup } from "solid-js";

import { useModalContext } from "../context.js";
import type { LanguageTag } from "../utils/i18n.jsx";

export const useSettings = () => {
  const { provider } = useModalContext();
  const [settings, setLocalSettings] = createSignal<ProviderStorage>(provider.storage.settings.get());

  // Several components hold their own useSettings(); without this a write
  // through one leaves the others showing the value it replaced.
  onCleanup(provider.storage.settings.subscribe(setLocalSettings));

  const setSettings = (update: Partial<ProviderStorage>) => {
    provider.storage.setSettings({ ...provider.storage.getSettings(), ...update });
  };

  const setLanguage = (language: LanguageTag) => {
    setSettings({ language });
  };

  const setThemeMode = (themeMode: UserThemePreference) => {
    setSettings({ theme: themeMode });
  };

  const setSignalingProtocol = (p: SignalingProtocol) => {
    setSettings({ signaling: { p, s: provider.storage.getSettings().signaling?.s ?? {} } });
  };

  const setSignalingOptions = (options: { url: string; }) => {
    const signaling = provider.storage.getSettings().signaling;

    if (signaling) setSettings({ signaling: { ...signaling, s: { ...signaling.s, [signaling.p]: options.url } } });
  };

  const setTransportOptions = (webrtc: WebRTCSettings) => {
    const p = provider.storage.getSettings().transport?.p ?? "webrtc";

    setSettings({ transport: { p, s: { webrtc } } });
  };

  const setRetainSessionHistory = (shouldRetain: boolean) => {
    setSettings({ retainHistory: shouldRetain });
  };

  const setAutoReconnect = (shouldReconnect: boolean) => {
    setSettings({ autoReconnect: shouldReconnect });
  };

  return {
    settings,
    setSettings,
    setLanguage,
    setThemeMode,
    setSignalingProtocol,
    setSignalingOptions,
    setTransportOptions,
    setRetainSessionHistory,
    setAutoReconnect,
  };
};
