import { createScope, make, type Observable, observable, type Scope } from "@openlv/core";
import type { AcceptedPeer, Cipher, KeyPair, PublicKey } from "@openlv/core/encryption";
import {
  acceptPeer,
  createPeerCipher,
  hashPublicKey,
  parsePublicKey,
  toBase64,
} from "@openlv/core/encryption";
import { EventEmitter } from "eventemitter3";
import { match } from "ts-pattern";

import {
  composeFrame,
  HANDSHAKE_RESEND_INTERVAL_MS,
  HANDSHAKE_TIMEOUT_MS,
  parseFrame,
  RESUME_CAPABILITIES_MAX_AGE_MS,
  type SignalingPrefix,
  XR_H_PREFIX,
  XR_PREFIX,
} from "./handshake.js";
import {
  parseSignalMessage,
  type PeerCapabilities,
  type SignalMessage,
} from "./messages.js";
import type { SignalingChannel } from "./protocol.js";
import { log } from "./utils/log.js";

export * from "./messages.js";
export * from "./protocol.js";

export const Status = {
  STANDBY: "standby",
  CONNECTING: "connecting",
  READY: "ready",
  HANDSHAKE: "handshake",
  HANDSHAKE_PARTIAL: "handshake-partial",
  ENCRYPTED: "encrypted",
  ERROR: "error",
} as const;
export type Status = (typeof Status)[keyof typeof Status];

export type SignalEventMap = {
  message: (message: object) => void;
  capabilities: () => void;
};

export type SignalingHooks = {
  isHost: boolean;
  h: string;
  handshakeCipher: Cipher;
  keyPair: KeyPair;
  capabilities: PeerCapabilities;
  peerKey?: PublicKey;
};

export type Peer = {
  peerKey: PublicKey;
  cipher: Cipher;
};

export type SignalingContext = {
  type: string;

  send: (message: object) => Promise<void>;
  announceCapabilities: (linking: Scope) => void;
  setup: () => Promise<void>;
  teardown: () => Promise<void>;

  status: Observable<Status>;
  peer: Observable<Peer | undefined>;
  peerCapabilities: Observable<PeerCapabilities | undefined>;
};
export type SignalingLayer = EventEmitter<SignalEventMap> & SignalingContext;
export type SignalingLayerFunction = (
  hooks: SignalingHooks,
) => Promise<SignalingLayer>;

export type CreateSignalingLayerFunction = (
  base: SignalingChannel,
) => SignalingLayerFunction;

/**
 * Base Signaling Layer implementation
 *
 * https://openlv.sh/api/signaling
 */
export const createSignalingLayer: CreateSignalingLayerFunction = channel => async (hooks: SignalingHooks) => {
  const {
    capabilities,
    h,
    handshakeCipher,
    keyPair,
    isHost,
  } = hooks;

  const [status, setStatus] = observable<Status>(Status.STANDBY);
  const [peer, setPeer] = observable<Peer | undefined>(
    hooks.peerKey && { peerKey: hooks.peerKey, cipher: await createPeerCipher(keyPair, hooks.peerKey) },
  );
  const [peerCapabilities, setPeerCapabilities] = observable<PeerCapabilities | undefined>(undefined);
  let initialPeerTimestamp: number | undefined;
  let peerTimestamp = 0;
  let localTimestamp = 0;

  const emitter = new EventEmitter<SignalEventMap>();
  const scope = createScope();

  scope.add(channel.teardown);
  scope.add(() => {
    setStatus(Status.STANDBY);
  });

  const handshake = scope.child();

  handshake.closeWhen(status, value => value === Status.ENCRYPTED || value === Status.ERROR);

  const publish = async (prefix: SignalingPrefix, message: SignalMessage) => {
    const cipher = prefix === XR_H_PREFIX ? handshakeCipher : peer.get()?.cipher;

    if (!cipher) throw new Error("Cannot encrypt message before keys are exchanged");

    const ciphertext = await cipher.encrypt(JSON.stringify(message));

    if (status.get() === Status.STANDBY) return;

    await channel.publish(composeFrame(prefix, isHost ? "c" : "h", ciphertext));
  };

  const enterStep = (from: Status, next: Status, prefix: SignalingPrefix, message: SignalMessage, nextPeer = peer.get()) => {
    if (status.get() !== from) return;

    setPeer(nextPeer);
    setStatus(next);

    const step = handshake.child();

    step.closeWhen(status, value => value !== next);
    step.repeat(HANDSHAKE_RESEND_INTERVAL_MS, () => publish(prefix, message));
  };

  const capabilitiesMessage = (): SignalMessage => {
    localTimestamp = Math.max(Date.now(), localTimestamp + 1);

    return { type: "capabilities", payload: capabilities, timestamp: localTimestamp };
  };
  const initialCapabilities = capabilitiesMessage();
  const pubkeyMessage = (): SignalMessage => ({
    type: "pubkey",
    payload: { publicKey: toBase64(keyPair.publicKey) },
    timestamp: Date.now(),
  });

  const handleHandshakeFrame = async (message: SignalMessage) => {
    await match({ msg: message, status: status.get(), isHost })
      .with({ msg: { type: "flash" }, status: Status.READY, isHost: true }, async () => {
        handshake.timeout(HANDSHAKE_TIMEOUT_MS, () => setStatus(Status.ERROR));
        enterStep(Status.READY, Status.HANDSHAKE, XR_H_PREFIX, pubkeyMessage());
      })
      .with({ msg: { type: "pubkey" }, status: Status.HANDSHAKE, isHost: false }, async ({ msg: { payload: messagePayload } }) => {
        const peerKey = parsePublicKey(messagePayload.publicKey);

        if (!peerKey || await hashPublicKey(peerKey) !== h) {
          setStatus(Status.ERROR);
          log("Received host public key is malformed or does not match expected hash -- possible tampering");

          return;
        }

        const cipher = await createPeerCipher(keyPair, peerKey);

        enterStep(Status.HANDSHAKE, Status.HANDSHAKE_PARTIAL, XR_PREFIX, pubkeyMessage(), { peerKey, cipher });
      })
      .otherwise(() => {
        log("Ignoring handshake frame", message.type, "in status", status.get());
      });
  };

  /**
   * The host has no peer key yet when the joining peer's `pubkey` arrives, so
   * the key in the frame is the only one it can check the announced key against.
   */
  const handleAcceptedPeer = async ({ peerKey, cipher, message }: AcceptedPeer) => {
    const signalMessage = parseSignalMessage(message);

    if (!isHost || status.get() !== Status.HANDSHAKE || signalMessage?.type !== "pubkey") {
      log("Ignoring first peer-key frame in status", status.get());

      return;
    }

    if (signalMessage.payload.publicKey !== toBase64(peerKey)) {
      log("Ignoring pubkey that differs from the frame key");

      return;
    }

    enterStep(Status.HANDSHAKE, Status.HANDSHAKE_PARTIAL, XR_PREFIX, initialCapabilities, { peerKey, cipher });
  };

  const handleEncryptedFrame = async (message: SignalMessage) => {
    await match({ msg: message, status: status.get() })
      .with(
        { msg: { type: "capabilities" }, status: Status.HANDSHAKE_PARTIAL },
        async ({ msg }) => {
          if (!Number.isFinite(msg.timestamp)) return;

          initialPeerTimestamp = peerTimestamp = msg.timestamp;
          setPeerCapabilities(msg.payload);
          setStatus(Status.ENCRYPTED);

          if (isHost) return;

          await publish(XR_PREFIX, initialCapabilities);
        },
      )
      .with(
        { msg: { type: "capabilities" }, status: Status.ENCRYPTED },
        async ({ msg: { payload, timestamp } }) => {
          if (timestamp <= peerTimestamp) {
            if (!isHost && timestamp === initialPeerTimestamp && timestamp === peerTimestamp) await publish(XR_PREFIX, initialCapabilities);

            return;
          }

          if (!Number.isFinite(timestamp) || Math.abs(Date.now() - timestamp) > RESUME_CAPABILITIES_MAX_AGE_MS) return;

          peerTimestamp = timestamp;
          setPeerCapabilities(payload);
          emitter.emit("capabilities");
        },
      )
      .with({ msg: { type: "data" }, status: Status.ENCRYPTED }, ({ msg }) => {
        if (msg.timestamp >= peerTimestamp) emitter.emit("message", msg.payload);
      })
      .otherwise(() => {
        log("Ignoring encrypted frame", message.type, "in status", status.get());
      });
  };

  const onReceive = async (frame: string) => {
    try {
      const parsed = parseFrame(frame);

      if (parsed?.recipient !== (isHost ? "h" : "c")) return;

      const { prefix, ciphertext } = parsed;

      if (prefix === XR_H_PREFIX) {
        const message = parseSignalMessage(await handshakeCipher.decrypt(ciphertext));

        if (message) await handleHandshakeFrame(message);

        return;
      }

      const current = peer.get();

      if (!current) return await handleAcceptedPeer(await acceptPeer(keyPair, ciphertext));

      const message = parseSignalMessage(await current.cipher.decrypt(ciphertext));

      if (message) await handleEncryptedFrame(message);
    }
    catch (error) {
      log("Dropping undecryptable or malformed frame", error);
    }
  };

  const announceCapabilities = (linking: Scope) => {
    const message = capabilitiesMessage();
    const announce = async (retries: number) => {
      try {
        await publish(XR_PREFIX, message);
      }
      catch (error) {
        log("failed to announce capabilities", error);
      }

      if (retries > 0) linking.timeout(2000 * 2 ** (4 - retries) + Math.random() * 400, () => void announce(retries - 1));
    };

    void announce(4);
  };

  const setup = async () => {
    setStatus(Status.CONNECTING);
    await channel.setup();

    if (status.get() !== Status.CONNECTING) return;

    await channel.subscribe(onReceive);

    if (status.get() !== Status.CONNECTING) return;

    setStatus(Status.READY);

    if (hooks.peerKey) {
      setStatus(Status.ENCRYPTED);

      return;
    }

    if (!isHost) {
      handshake.timeout(HANDSHAKE_TIMEOUT_MS, () => setStatus(Status.ERROR));
      enterStep(Status.READY, Status.HANDSHAKE, XR_H_PREFIX, { type: "flash", payload: {}, timestamp: Date.now() });
    }
  };

  return make(emitter, {
    type: channel.type,
    setup,
    teardown: () => scope.close(),
    send: (message: object) => publish(XR_PREFIX, { type: "data", payload: message, timestamp: Date.now() }),
    announceCapabilities,
    status,
    peer,
    peerCapabilities,
  });
};
