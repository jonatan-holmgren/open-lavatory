import {
  createScope,
  decodeConnectionURL,
  type Observable,
  observable,
  OPENLV_PROTOCOL_VERSION,
  type Scope,
  type SessionConnectionParameters,
  type SessionHandshakeParameters,
  type SessionLinkParameters,
} from "@openlv/core";
import {
  type Cipher,
  createHandshakeCipher,
  generateHandshakeKey,
  generateKeyPair,
  generateSessionId,
  hashPublicKey,
} from "@openlv/core/encryption";
import {
  type PeerCapabilities,
  type PeerInfo,
  type SignalingLayer,
  Status as SignalStatus,
  validatePeerInfo,
} from "@openlv/signaling";
import {
  Status as TransportStatus,
  type TransportLayer,
  type TransportLayerFunction,
} from "@openlv/transport";
import { EventEmitter } from "eventemitter3";
import { isMatching, P } from "ts-pattern";

import { loadSignaling } from "./dynamic.js";
import type { SessionEvents } from "./events.js";
import { awaitCorrelatedResponse, type CorrelationEvents } from "./messages/correlate.js";
import { isSessionMessage, type SessionMessage, type SessionMessageRequest } from "./messages/index.js";
import { log } from "./utils/log.js";

export { loadSignaling, loadTransport } from "./dynamic.js";
export { RequestFailedError } from "./messages/correlate.js";
export type { SessionMessage } from "./messages/index.js";

// `peerInfo` is part of the session's surface, so consumers must be able to
// name its type without reaching into @openlv/signaling.
export type { PeerInfo } from "@openlv/signaling";

export const SessionStatus = {
  CREATED: "created",
  SIGNALING: "signaling",
  READY: "ready",
  LINKING: "linking",
  CONNECTED: "connected",
  DISCONNECTED: "disconnected",
} as const;
export type SessionStatus = (typeof SessionStatus)[keyof typeof SessionStatus];

export type SessionOptions = {
  info?: PeerInfo;
  /** Automatically replace an interrupted live transport. Defaults to false. */
  restart?: boolean;
};

export type SessionParameters = SessionHandshakeParameters & Pick<SessionConnectionParameters, "keyPair"> & {
  pairing?: SessionConnectionParameters;
};

/**
 * an OpenLV Session
 *
 * https://openlv.sh/api/session
 */
export type Session = {
  status: Observable<SessionStatus>;
  signalStatus: Observable<SignalStatus>;
  error: Observable<string | undefined>;
  peerInfo: Observable<PeerInfo | undefined>;
  /** Includes private key material. Use encodeConnectionURL to produce a shareable URL. */
  getHandshakeParameters(): SessionParameters;
  connect(): Promise<void>;
  close(): Promise<void>;
  send(
    message: unknown,
    ackTimeout?: number,
    responseTimeout?: number,
  ): Promise<unknown>;
  emitter: EventEmitter<SessionEvents>;
  _internal: {
    signal: SignalingLayer;
    /** Releases local resources after a failed start without ending the pairing. */
    teardown: () => Promise<void>;
    /** Instantiated when signaling reaches ENCRYPTED and a transport is selected. */
    transport: TransportLayer | undefined;
  };
};

/**
 * OpenLV Session
 *
 * https://openlv.sh/api/session
 */
export const createSession = async (
  initParameters: SessionLinkParameters,
  transportLayers: TransportLayerFunction[],
  onMessage: (message: unknown) => Promise<unknown>,
  options?: SessionOptions,
): Promise<Session> => {
  if (transportLayers.length === 0) {
    throw new Error("At least one transport is required");
  }

  if (options?.info) {
    const problem = validatePeerInfo(options.info);

    if (problem) throw new Error(`Invalid session info: ${problem}`);
  }

  const emitter = new EventEmitter<SessionEvents>();
  const messages = new EventEmitter<CorrelationEvents>();
  const sessionId
    = "sessionId" in initParameters
      ? initParameters.sessionId
      : generateSessionId();
  const savedPairing = "peerKey" in initParameters ? initParameters : undefined;
  const keyPair = savedPairing?.keyPair ?? generateKeyPair();
  const k = "k" in initParameters ? initParameters.k : generateHandshakeKey();
  const ownHash = await hashPublicKey(keyPair.publicKey);
  const hash = ("h" in initParameters && initParameters.h) || ownHash;
  const isHost = hash === ownHash;
  const protocol = initParameters.p;
  const server = initParameters.s;
  const capabilities: PeerCapabilities = {
    transports: transportLayers.map(layer => layer.transportId),
    ...(options?.info && { info: options.info }),
  };
  const handshakeParameters: SessionHandshakeParameters = { version: OPENLV_PROTOCOL_VERSION, sessionId, h: hash, k, p: protocol, s: server };

  const [status, setStatus] = observable<SessionStatus>(SessionStatus.CREATED);
  const [lastError, setLastError] = observable<string | undefined>(undefined);
  const [peerInfo, setPeerInfo] = observable<PeerInfo | undefined>(undefined);
  const updateStatus = (newStatus: SessionStatus) => {
    const previous = status.get();

    if (previous === newStatus) return;

    log("updateStatus", newStatus);
    setStatus(newStatus);

    if (previous === SessionStatus.CONNECTED && newStatus === SessionStatus.LINKING) {
      messages.emit("ended", lastError.get() ?? "Transport interrupted");
    }
    else if (newStatus === SessionStatus.DISCONNECTED) {
      messages.emit("ended", lastError.get() ?? "Session closed");
    }
  };

  const failLink = (reason: string) => {
    setLastError(lastError.get() ?? reason);
    updateStatus(SessionStatus.DISCONNECTED);
  };

  const signalLayer = await loadSignaling(protocol);
  const signaling = await signalLayer({
    topic: sessionId,
    url: server,
  });
  const signal = await signaling({
    h: hash,
    handshakeCipher: await createHandshakeCipher(k),
    keyPair,
    capabilities,
    isHost,
    peerKey: savedPairing?.peerKey,
  });

  const scope = createScope();

  scope.add(signal.teardown);
  scope.add(signal.peerCapabilities.subscribe(received => setPeerInfo(received?.info)));

  let active: { transport: TransportLayer; scope: Scope; } | undefined;
  let selectedTransportId = savedPairing?.transport.p;

  scope.closeWhen(status, value => value === SessionStatus.DISCONNECTED);

  const createTransport = (layer: TransportLayerFunction, cipher: Cipher, isCurrent: () => boolean): TransportLayer => layer.create({
    cipher,
    isHost,
    onmessage: async (message) => {
      if (!isCurrent()) return;

      if (!isSessionMessage(message)) {
        log("dropping invalid session message", message);

        return;
      }

      if (message["type"] === "close") {
        await teardown();

        return;
      }

      if (message["type"] === "request") {
        const messageId = message["messageId"];
        const source = active?.transport;

        try {
          // Immediately acknowledge receipt so the sender's ack-timeout does
          // not fire while the handler (which may await user interaction) runs.
          await source?.send({ type: "ack", messageId } satisfies SessionMessage);

          let answer: SessionMessage;

          try {
            // Notify observers before processing (e.g. wallet UI can show a
            // pending indicator before the handler resolves).
            emitter.emit("request", message["payload"]);

            answer = {
              type: "response",
              messageId,
              payload: await onMessage(message["payload"]),
            };
          }
          catch (error) {
            // Only the fact of failure goes to the peer; the thrown value
            // may carry wallet-private details and stays in the local log.
            log("request handler threw", error);
            answer = { type: "failed", messageId };
          }

          await source?.send(answer);
        }
        catch (error) {
          log("failed to respond to peer request", error);
        }
      }

      else {
        // What is left is an ack, a response or a failure: the send() correlator takes all three.
        messages.emit("message", message);
      }
    },
    async subsend(message) {
      if (!isCurrent()) return;

      const sessionMessage: SessionMessageRequest = {
        type: "request",
        messageId: message.messageId ?? crypto.randomUUID(),
        payload: message,
      };

      await signal.send(sessionMessage);
    },
  });

  const selectTransportLayer = (): TransportLayerFunction | undefined => {
    if (selectedTransportId) return transportLayers.find(layer => layer.transportId === selectedTransportId);

    const peerCaps = signal.peerCapabilities.get();

    if (!peerCaps) return transportLayers[0];

    const hostPreference = isHost ? capabilities.transports : peerCaps.transports;
    const clientSupported = new Set(isHost ? peerCaps.transports : capabilities.transports);
    const selected = hostPreference.find(transportId => clientSupported.has(transportId));

    return transportLayers.find(layer => layer.transportId === selected);
  };

  const beginLink = () => {
    updateStatus(SessionStatus.LINKING);
    const linking = scope.child();

    linking.closeWhen(status, value => value === SessionStatus.CONNECTED || value === SessionStatus.DISCONNECTED);
    linking.timeout(45_000, () => failLink("Timed out establishing the peer-to-peer connection"));

    return linking;
  };

  const onTransportStateChange = async (transportStatus: TransportStatus) => {
    if (transportStatus === TransportStatus.CONNECTED) {
      setLastError(undefined);
      updateStatus(SessionStatus.CONNECTED);
    }

    if (transportStatus !== TransportStatus.ERROR) return;

    if (!options?.restart || status.get() !== SessionStatus.CONNECTED) return failLink("Peer-to-peer transport failed");

    await recoverTransport();
  };

  const startTransport = async () => {
    if (active || status.get() !== SessionStatus.LINKING) return;

    const layer = selectTransportLayer();
    const peer = signal.peer.get();

    if (!layer || !peer) return failLink("No common transport or peer key");

    selectedTransportId = layer.transportId;
    const transportScope = scope.child();
    const current: TransportLayer = createTransport(layer, peer.cipher, () => active?.transport === current);

    active = { transport: current, scope: transportScope };
    transportScope.add(current.teardown);
    transportScope.add(current.status.subscribe(value => void onTransportStateChange(value)));
    transportScope.listen(current.emitter, "error", (reason) => {
      if (reason) setLastError(reason);
    });
    transportScope.add(() => {
      if (active?.transport === current) active = undefined;
    });

    try {
      await current.setup();
    }
    catch (error) {
      if (active?.transport !== current) return;

      log("transport setup failed", error);
      failLink(error instanceof Error ? error.message : "Transport setup failed");
    }
  };

  const recoverTransport = async (isPeerReady = false) => {
    const linking = beginLink();

    try {
      await active?.scope.close();

      if (status.get() !== SessionStatus.LINKING) return;

      if (!isHost) await startTransport();

      if (status.get() !== SessionStatus.LINKING) return;

      signal.announceCapabilities(linking);

      if (isHost && isPeerReady) await startTransport();
    }
    catch (error) {
      failLink(error instanceof Error ? error.message : "Transport recovery failed");
    }
  };

  const onPeerCapabilities = async () => {
    if (status.get() === SessionStatus.CONNECTED && options?.restart) {
      setLastError("Peer restarted its transport");
      await recoverTransport(true);
    }
    else if (isHost && status.get() === SessionStatus.LINKING) await startTransport();
  };

  const onSignalMessage = async (sessionMessage: object) => {
    if (!isSessionMessage(sessionMessage)) return;

    if (sessionMessage.type === "response") {
      messages.emit("message", sessionMessage);
    }
    else if (sessionMessage.type === "request") {
      const received = sessionMessage.payload;

      if (!isMatching({ type: P.string, payload: P.string, messageId: P.optional(P.string) }, received)) return;

      const transport = active?.transport;

      if (!transport || status.get() !== SessionStatus.LINKING) return log("dropping negotiation message: no transport, or transport open");

      try {
        await transport.handle(received, sessionMessage.messageId);
      }
      catch (error) {
        log("failed to handle negotiation message", error);
      }
    }
  };

  const onSignalStateChange = (signalStatus: SignalStatus) => {
    log("signal state change", signalStatus);

    if (signalStatus === SignalStatus.READY) {
      updateStatus(SessionStatus.READY);
    }

    if (signalStatus === SignalStatus.HANDSHAKE || signalStatus === SignalStatus.HANDSHAKE_PARTIAL) {
      updateStatus(SessionStatus.LINKING);
    }

    if (signalStatus === SignalStatus.ENCRYPTED) {
      if (savedPairing) void recoverTransport();
      else {
        beginLink();
        void startTransport();
      }
    }

    if (signalStatus === SignalStatus.ERROR) {
      log("signaling error -- marking session disconnected");
      failLink("Signaling failed or timed out");
    }
  };

  const teardown = async () => {
    updateStatus(SessionStatus.DISCONNECTED);
    await scope.close();
  };

  return {
    connect: async () => {
      updateStatus(SessionStatus.SIGNALING);
      scope.listen(signal, "message", onSignalMessage);
      scope.listen(signal, "capabilities", onPeerCapabilities);
      scope.add(signal.status.subscribe(onSignalStateChange));

      await signal.setup();
    },
    async close() {
      try {
        await active?.transport.send({ type: "close" } satisfies SessionMessage);
      }
      catch (error) {
        log("failed to send close to peer", error);
      }

      await teardown();
    },
    status,
    signalStatus: signal.status,
    error: lastError,
    peerInfo,
    getHandshakeParameters() {
      const peer = signal.peer.get();
      const transport = active?.transport;
      const parameters = {
        ...handshakeParameters,
        keyPair: { publicKey: keyPair.publicKey.slice(), secretKey: keyPair.secretKey.slice() },
      };

      if (!peer || !transport || status.get() !== SessionStatus.CONNECTED) return parameters;

      return {
        ...parameters,
        pairing: { ...parameters, peerKey: peer.peerKey.slice(), transport: { p: transport.type } },
      };
    },
    async send(
      message: unknown,
      ackTimeout: number = 10_000,
      responseTimeout: number = 60 * 60_000,
    ) {
      const transport = active?.transport;

      if (!transport || status.get() !== SessionStatus.CONNECTED) {
        throw new Error("Session not ready");
      }

      const messageId = crypto.randomUUID();
      const sessionMessage: SessionMessage = {
        type: "request",
        messageId,
        payload: message,
      };

      await transport.send(sessionMessage);

      if (active?.transport !== transport || status.get() !== SessionStatus.CONNECTED) {
        throw new Error(lastError.get() ?? "Session interrupted");
      }

      return awaitCorrelatedResponse(messages, messageId, ackTimeout, responseTimeout);
    },
    _internal: {
      signal,
      teardown,
      get transport() {
        return active?.transport;
      },
    },
    emitter,
  };
};

/**
 * Connect to a session from its openlv:// URL
 */
export const connectSession = async (
  connectionUrl: string,
  onMessage: (message: unknown) => Promise<unknown>,
  transports: TransportLayerFunction[],
  options?: SessionOptions,
): Promise<Session> => {
  const initParameters = decodeConnectionURL(connectionUrl);

  return createSession(initParameters, transports, onMessage, options);
};
