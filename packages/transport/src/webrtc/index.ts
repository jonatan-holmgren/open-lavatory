import { observable } from "@openlv/core";
import { match } from "ts-pattern";

import {
  createTransportBase,
  type Transport,
  type TransportMessage,
} from "../index.js";
import { log } from "../utils/log.js";

export type WebRTCConfig = {
  iceServers?: RTCConfiguration["iceServers"];
};

// Deliberately STUN-only: TURN relays all traffic through a third party, so
// operators should opt in explicitly with their own infrastructure.
// (The previously bundled openrelay.metered.ca TURN service is discontinued.)
const defaultConfig: WebRTCConfig = {
  iceServers: [
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" },
    { urls: "stun:stun.services.mozilla.com:3478" },
    {
      urls: ["turn:openrelay.metered.ca:80", "turn:openrelay.metered.ca:443"],
      username: "openrelayproject",
      credential: "openrelayproject",
    },
  ],
};

export const webrtc: Transport = (
  config: WebRTCConfig = defaultConfig,
) => {
  const { iceServers = defaultConfig.iceServers } = config;

  return createTransportBase("wrtc", ({ emitter, isHost }) => {
    const rtcConfig: RTCConfiguration = { iceServers };
    let connection: RTCPeerConnection | undefined;
    let channel: RTCDataChannel | undefined;
    const [pendingOffer, setPendingOffer] = observable<string | undefined>(undefined);
    let sentAnswer: { message: TransportMessage; requestId: string; } | undefined;
    // Candidates can arrive over signaling before the offer/answer has been
    // applied; addIceCandidate would reject, so they are buffered until a
    // remote description exists.
    let pendingCandidates: RTCIceCandidateInit[] = [];

    const flushPendingCandidates = async () => {
      const queued = pendingCandidates;

      pendingCandidates = [];

      for (const candidate of queued) {
        await connection?.addIceCandidate(new RTCIceCandidate(candidate));
      }
    };

    const onConnectionStateChange = () => {
      const state = connection?.connectionState;

      log("onConnectionStateChange", state);

      match(state)
        // "disconnected" is transient and may recover on its own; only
        // "failed"/"closed" are terminal.
        .with("failed", () => emitter.emit("error", "WebRTC connection failed"))
        .with("closed", () => emitter.emit("error", "WebRTC connection closed"))
        .otherwise(() => {});
    };
    let localCandidates = 0;

    const onIceCandidate = (c: RTCPeerConnectionIceEvent) => {
      if (channel?.readyState === "open") return;

      // End-of-candidates (null) needs no relay; the peer simply stops
      // receiving candidates.
      if (!c.candidate) return;

      localCandidates += 1;
      log("local ICE candidate", c.candidate.type, c.candidate.protocol);
      emitter.emit("negotiate", {
        type: "candidate",
        payload: JSON.stringify(c.candidate.toJSON()),
      });
    };
    const onIceGatheringStateChange = () => {
      log("iceGatheringState", connection?.iceGatheringState);

      if (connection?.iceGatheringState === "complete" && localCandidates === 0) {
        // Deliberately not debug-gated: without a single local candidate the
        // connection can never establish, and the cause is environmental
        // (blocked UDP, no usable interface, unreachable STUN/TURN).
        console.warn(
          "[openlv] WebRTC gathered zero local ICE candidates -- "
          + "the peer-to-peer connection cannot establish. "
          + "Check network/UDP access or configure reachable STUN/TURN servers.",
        );
        emitter.emit("error", "no local ICE candidates");
      }
    };
    const onDataChannel = (event: RTCDataChannelEvent) => {
      channel = event.channel;
      hookChannel(channel);
      log("onDataChannel");
    };
    const onDataChannelOpen = () => {
      log("onDataChannelOpen");
      setPendingOffer(undefined);
      emitter.emit("connected");
    };
    const onDataChannelMessage = (event: MessageEvent<string>) => {
      emitter.emit("message", event.data);
    };
    const onDataChannelClose = () => {
      emitter.emit("error", "Data channel closed");
    };
    const onNegotiationNeeded = async () => {
      log("onNegotiationNeeded");

      const rtc = connection;

      if (!isHost || !rtc) return;

      await rtc.setLocalDescription();

      if (connection !== rtc || !rtc.localDescription) return;

      const messageId = crypto.randomUUID();

      setPendingOffer(messageId);
      emitter.emit(
        "negotiate",
        { type: "offer", payload: JSON.stringify(rtc.localDescription) },
        { messageId, repeatUntil: pendingOffer.until(current => current !== messageId) },
      );
    };

    const hookChannel = (channel: RTCDataChannel) => {
      channel.addEventListener("open", onDataChannelOpen);
      channel.addEventListener("message", onDataChannelMessage);
      channel.addEventListener("close", onDataChannelClose);
    };

    const handle = async (message: TransportMessage, requestId?: string): Promise<void> => {
      log("webrtc handle", message.type);

      const rtc = connection;

      if (!rtc) throw new Error("Connection not found");

      return match(message)
        .with({ type: "offer" }, async ({ payload, messageId }) => {
          const offerId = requestId ?? messageId;

          if (offerId !== undefined && sentAnswer?.message.messageId === offerId) {
            emitter.emit("negotiate", sentAnswer.message, { messageId: sentAnswer.requestId });

            return;
          }

          const offer = JSON.parse(payload) as RTCSessionDescriptionInit;

          await rtc.setRemoteDescription(
            new RTCSessionDescription(offer),
          );
          await flushPendingCandidates();

          const answer = await rtc.createAnswer();

          await rtc.setLocalDescription(answer);

          if (connection !== rtc) return;

          const response = { type: "answer", messageId: offerId, payload: JSON.stringify(answer) };
          const answerId = crypto.randomUUID();

          sentAnswer = { message: response, requestId: answerId };
          emitter.emit("negotiate", response, { messageId: answerId });
        })
        .with({ type: "answer" }, async ({ payload, messageId }) => {
          const offerId = pendingOffer.get();

          if (!offerId) return;

          // Direct transport callers can relay messages without signaling envelopes.
          if (messageId !== offerId && (requestId !== undefined || messageId !== undefined)) {
            return log("dropping an answer to another offer");
          }

          const answer = JSON.parse(payload) as RTCSessionDescriptionInit;

          await rtc.setRemoteDescription(
            new RTCSessionDescription(answer),
          );
          await flushPendingCandidates();

          if (pendingOffer.get() === offerId) setPendingOffer(undefined);
        })
        .with({ type: "candidate" }, async ({ payload }) => {
          if (!payload) return;

          const candidate = JSON.parse(payload) as RTCIceCandidateInit;

          if (!rtc.remoteDescription) {
            log("buffering remote ICE candidate until remote description is set");
            pendingCandidates.push(candidate);

            return;
          }

          log("applying remote ICE candidate");
          await rtc.addIceCandidate(new RTCIceCandidate(candidate));
        })
        .otherwise(() => {
          log("received unknown transport message type", message);
        });
    };

    const send = async (message: string) => {
      if (!channel) throw new Error("Channel not found");

      channel.send(message);
    };

    const setup = async () => {
      log("webrtc setup");

      connection = new RTCPeerConnection(rtcConfig);
      connection.onconnectionstatechange = onConnectionStateChange;
      connection.onicecandidate = onIceCandidate;
      connection.onicegatheringstatechange = onIceGatheringStateChange;
      connection.ondatachannel = onDataChannel;
      connection.onnegotiationneeded = onNegotiationNeeded;

      if (isHost) {
        channel = connection.createDataChannel("openlv-data");
        hookChannel(channel);
      }
    };

    const teardown = async () => {
      log("webrtc teardown");
      pendingCandidates = [];
      setPendingOffer(undefined);
      sentAnswer = undefined;

      if (channel) {
        // Detach the close listener first: a deliberate teardown must not
        // surface as a transport error.
        channel.removeEventListener("close", onDataChannelClose);
        channel.close();
        channel = undefined;
      }

      if (connection) {
        connection.onconnectionstatechange = null;
        connection.close();
        connection = undefined;
      }
    };

    return {
      setup,
      teardown,
      handle,
      send,
    };
  });
};
