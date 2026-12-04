import {
  createScope,
  type Observable,
  observable,
  type SessionLinkParameters,
} from "@openlv/core";
import { hashPublicKey } from "@openlv/core/encryption";
import {
  createSession,
  type Session,
  SessionStatus,
} from "@openlv/session";
import type { PeerInfo } from "@openlv/signaling";
import type { TransportProtocol } from "@openlv/transport";
import { webrtc, type WebRTCConfig } from "@openlv/transport/webrtc";
import { Provider as OxProvider } from "ox";
import type { Address } from "ox/Address";
import type { EventMap } from "ox/Provider";
import type { ExtractReturnType } from "ox/RpcSchema";

import {
  createWalletRpcClient,
  jsonRpcRequest,
  type RpcSchema,
  walletNotification,
} from "./rpc.js";
import { DEFAULT_SETTINGS } from "./storage/default.js";
import {
  createProviderStorage,
  type ProviderStorageParameters,
  type ProviderStorageR,
} from "./storage/index.js";
import type { SignalingProtocol } from "./storage/version.js";
import { log } from "./utils/log.js";

export type OpenLVProviderConfig = {
  /** Shared with the wallet during the handshake and shown in its UI. */
  info?: PeerInfo;
  signaling?: {
    p?: SignalingProtocol;
    s?: Record<SignalingProtocol, string>;
  };
  transport?: {
    p?: TransportProtocol;
    s?: Record<TransportProtocol, WebRTCConfig>;
  };
  /** Default for Auto reconnect. A saved user setting takes precedence. */
  resume?: boolean;
  /** Automatically replace an interrupted live transport. */
  restart?: boolean;
};

export type OpenLVProviderParameters = {
  config?: OpenLVProviderConfig;
  openModal?: (provider: OpenLVProvider) => Promise<void>;
} & Pick<ProviderStorageParameters, "storage">;

export const ProviderStatus = {
  STANDBY: "standby",
  CREATING: "creating",
  CONNECTING: "connecting",
  CONNECTED: "connected",
  ERROR: "error",
} as const;
export type ProviderStatus = (typeof ProviderStatus)[keyof typeof ProviderStatus];

export type ProviderConfig = {
  schema: RpcSchema;
};

export type ProviderBase = {
  storage: ProviderStorageR;
  createSession: (parameters?: SessionLinkParameters) => Promise<Session>;
  closeSession: (options?: { emitDisconnect?: boolean; }) => Promise<void>;
  getAccounts: () => Promise<Address[]>;
  status: Observable<ProviderStatus>;
  error: Observable<string | undefined>;
  session: Observable<Session | undefined>;
};

export type OpenLVProvider = OxProvider.Provider<
  { schema: RpcSchema; },
  EventMap
>
& ProviderBase;

/**
 * OpenLV Provider
 *
 * https://openlv.sh/api/provider
 */
export const createProvider = (
  parameters: OpenLVProviderParameters,
): OpenLVProvider => {
  const { openModal, config, storage } = parameters;

  const store = createProviderStorage({ storage, defaultAutoReconnect: config?.resume });
  const [session, setSession] = observable<Session | undefined>(undefined);
  const [status, setStatus] = observable<ProviderStatus>(ProviderStatus.STANDBY);
  const [error, setError] = observable<string | undefined>(undefined);
  const [starting, setStarting] = observable<SessionLinkParameters | undefined>(undefined);

  const oxEmitter = OxProvider.createEmitter<EventMap>();

  const walletRpc = createWalletRpcClient(async (payload) => {
    const current = session.get();

    if (!current) throw new Error("No session");

    return await current.send(payload);
  });

  const getAccounts = async () => [...await walletRpc.call({ method: "eth_accounts" })];

  // For debug purposes
  status.subscribe(current => log("status", current));

  const onMessage = async (message: unknown, owner: SessionLinkParameters): Promise<unknown> => {
    log("onMessage received from remote peer", message);

    const notification = walletNotification.safeParse(message).data;

    if (notification && starting.get() !== owner) return null;

    switch (notification?.method) {
      case "accountsChanged": {
        oxEmitter.emit("accountsChanged", notification.params[0]);

        return null;
      }
      case "chainChanged": {
        oxEmitter.emit("chainChanged", notification.params[0]);

        return null;
      }
    }

    const requestIdentifier = jsonRpcRequest.safeParse(message).data?.["id"] ?? null;

    return {
      jsonrpc: "2.0",
      ["id"]: requestIdentifier,
      error: {
        code: -32_601,
        message: "Method not found",
      },
    };
  };

  const defaultLinkParameters = (): SessionLinkParameters | undefined => {
    const signaling: { p?: string; s?: Partial<Record<string, string>>; } | undefined
      = store.settings.get().signaling ?? config?.signaling;
    const p = signaling?.p;

    return p ? { p, s: signaling?.s?.[p] ?? DEFAULT_SETTINGS.signaling?.s[p] ?? "" } : undefined;
  };

  const revokeSavedPairing = (sessionId: string | undefined) => {
    const settings = store.getSettings();

    if (sessionId !== undefined && settings.sessions?.sessionId === sessionId) {
      store.setSettings({ ...settings, sessions: undefined });
    }
  };

  const activeSessionId = () => {
    const pending = starting.get();

    return session.get()?.getHandshakeParameters().sessionId
      ?? (pending && "peerKey" in pending ? pending.sessionId : undefined);
  };

  const start = async (parameters?: SessionLinkParameters): Promise<Session> => {
    const linkParameters = parameters ?? defaultLinkParameters();

    if (!linkParameters) {
      throw new Error("No link parameters provided and no signaling defaults configured");
    }

    const resumed = parameters && "peerKey" in parameters ? parameters : undefined;

    if (resumed && starting.get()) throw new Error("Cannot resume a pairing while a session is active");

    const own = { ...linkParameters };
    const lifetime = createScope();

    revokeSavedPairing(activeSessionId());
    setStarting(own);
    setSession(undefined);
    setError(undefined);
    setStatus(ProviderStatus.CREATING);

    const stored = store.settings.get().transport?.s?.webrtc;
    const iceServers = [
      ...stored?.stun?.map(urls => ({ urls })) ?? [],
      ...stored?.turn ?? [],
    ];
    const transportOptions = resumed
      ? resumed.transport.s
      : (iceServers.length > 0 ? { iceServers } : config?.transport?.s?.webrtc ?? {});
    const previousPairing = resumed ?? store.getSettings().sessions;

    try {
      if (resumed && resumed.h !== await hashPublicKey(resumed.keyPair.publicKey) && resumed.h !== await hashPublicKey(resumed.peerKey)) {
        revokeSavedPairing(resumed.sessionId);

        throw new Error("The saved pairing does not match its host identity");
      }

      const next = await createSession(
        own,
        [webrtc(transportOptions)],
        async message => await onMessage(message, own),
        { info: config?.info, restart: config?.restart },
      );

      void starting.until(value => value !== own)
        .then(async () => {
          await lifetime.close();

          if (next.status.get() !== SessionStatus.DISCONNECTED) await next.close();
        })
        .catch(error => log("failed to close session", error));

      if (starting.get() !== own) throw new Error("Session start was replaced");

      setSession(next);
      setStatus(ProviderStatus.CONNECTING);

      await next.connect();

      const settled = await next.status.until(
        state => state === SessionStatus.CONNECTED
          || state === SessionStatus.DISCONNECTED,
      );

      if (settled !== SessionStatus.CONNECTED) {
        throw new Error(next.error.get() ?? "Session failed to connect");
      }

      const accounts = await getAccounts();
      const chainId = await walletRpc.call({ method: "eth_chainId" });

      if (starting.get() !== own) throw new Error("Session start was replaced");

      const { pairing } = next.getHandshakeParameters();

      if (pairing) {
        const saved = { ...pairing, transport: { p: pairing.transport.p, s: transportOptions } };
        let lastAutoReconnect: boolean | undefined;

        lifetime.add(store.settings.subscribe(() => {
          const settings = store.getSettings();

          if (starting.get() !== own || settings.autoReconnect === lastAutoReconnect) return;

          lastAutoReconnect = settings.autoReconnect;

          if (!settings.autoReconnect) {
            revokeSavedPairing(saved.sessionId);

            return;
          }

          const stored = settings.sessions;

          if (!stored || stored.sessionId === previousPairing?.sessionId) {
            store.setSettings({ ...settings, sessions: saved });
          }
        }));
      }

      lifetime.add(next.status.subscribe((state) => {
        if (state !== SessionStatus.DISCONNECTED || starting.get() !== own) return;

        const reason = next.error.get();

        if (reason === undefined) revokeSavedPairing(pairing?.sessionId ?? resumed?.sessionId);

        setStarting(undefined);
        setSession(undefined);
        setStatus(ProviderStatus.STANDBY);
        oxEmitter.emit("disconnect", new OxProvider.ProviderRpcError(4900, reason ?? "Session closed by peer"));
      }));

      if (starting.get() !== own) throw new Error("Session start was replaced");

      if (next.status.get() !== SessionStatus.CONNECTED) {
        throw new Error(next.error.get() ?? "Session failed to connect");
      }

      setStatus(ProviderStatus.CONNECTED);
      oxEmitter.emit("connect", { chainId });
      oxEmitter.emit("accountsChanged", accounts);

      return next;
    }
    catch (error_) {
      if (starting.get() !== own) throw error_;

      const current = session.get();
      const reason = current?.error.get();

      if (reason === undefined && current?.status.get() === SessionStatus.DISCONNECTED) {
        revokeSavedPairing(resumed?.sessionId);
      }

      setStarting(undefined);
      void current?._internal.teardown().catch(error => log("failed to tear down session", error));
      setSession(undefined);
      setError(reason ?? (error_ instanceof Error ? error_.message : "Connection failed"));
      setStatus(ProviderStatus.ERROR);
      throw error_;
    }
  };

  const closeSession: ProviderBase["closeSession"] = async ({ emitDisconnect: shouldEmitDisconnect = true } = {}) => {
    const closing = session.get();
    const wasActive = status.get() !== ProviderStatus.STANDBY;

    revokeSavedPairing(activeSessionId());
    setStarting(undefined);

    await closing?.status.until(state => state === SessionStatus.DISCONNECTED);

    if (starting.get() !== undefined) return;

    setSession(undefined);
    setError(undefined);
    setStatus(ProviderStatus.STANDBY);

    if (wasActive && shouldEmitDisconnect) {
      oxEmitter.emit("disconnect", new OxProvider.ProviderRpcError(4900, "Session closed by provider"));
    }
  };

  const request: OxProvider.from.Value<ProviderConfig>["request"] = async (
    request,
  ) => {
    log("ox request", request.method, request.params);

    if (request.method === "eth_chainId" && !session.get()) return "0x1";

    if (request.method === "wallet_revokePermissions") {
      const isActive = starting.get() !== undefined;
      const revoked = isActive ? activeSessionId() : store.getSettings().sessions?.sessionId;

      if (!isActive) revokeSavedPairing(revoked);

      await closeSession();

      if (revoked && store.getSettings().sessions?.sessionId === revoked) throw new Error("The saved pairing could not be deleted");

      return;
    }

    if (request.method === "eth_requestAccounts") {
      log("eth_requestAccounts");

      if (openModal) {
        await openModal(oxProvider as OpenLVProvider);

        const waiting = createScope();

        await new Promise<void>((resolve) => {
          waiting.listen(oxEmitter, "connect", () => resolve());
          waiting.listen(oxEmitter, "disconnect", () => resolve());
        });
        await waiting.close();
      }
      else {
        await start();
      }

      return await getAccounts();
    }

    if (!session.get()) throw new Error(`Method ${request.method} not supported`);

    log("sending request to session", request);
    const result = await walletRpc.call(request);

    log("result from session", result);

    return result as ExtractReturnType<RpcSchema, typeof request.method>;
  };

  const oxProvider = OxProvider.from<
    ProviderConfig,
    OxProvider.from.Value<ProviderConfig>
    & ProviderBase
    & OxProvider.Emitter<EventMap>
  >({
    ...oxEmitter,
    storage: store,
    request,
    getAccounts,
    createSession: start,
    closeSession,
    status,
    error,
    session,
  });

  return oxProvider as OpenLVProvider;
};
