import type { EventEmitter } from "eventemitter3";

import type { NegotiationSendOptions, TransportMessage } from "./index.js";

export type TransportLayerImpl = {
  setup: () => Promise<void>;
  teardown: () => Promise<void>;
  handle: (message: TransportMessage, requestId?: string) => Promise<void>;
  send: (message: string) => Promise<void>;
};
export type TransportLayerBaseEventMap = {
  negotiate: (message: TransportMessage, options?: NegotiationSendOptions) => void;
  connected: () => void;
  message: (message: string) => void;
  error: (reason?: string) => void;
};
export type TransportLayerBaseEmitter
  = EventEmitter<TransportLayerBaseEventMap>;
export type TransportLayerBaseParameters = {
  emitter: TransportLayerBaseEmitter;
  isHost: boolean;
};
export type TransportLayerImplFunction = (
  parameters: TransportLayerBaseParameters,
) => TransportLayerImpl;
