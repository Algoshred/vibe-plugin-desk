/**
 * Live view and takeover over the agent bridge (S-16552a, desk contract v3
 * section 10).
 *
 * An own machine has no inbound port the platform can reach: it only has the
 * agent's outbound bridge to wspace-vibecontrols-svc. So a live view of it is
 * driven by three bridge commands, which the agent hands to this module
 * through the `desk` / `remote` service:
 *
 *   desk.stream.start  { streamId, sessionKey, viewer: { holderKind, holderRef },
 *                        maxFps?, maxWidth?, quality?, provider? }
 *   desk.stream.stop   { streamId }
 *   desk.input         { streamId, sessionKey, fencingToken, events: DeskInputEvent[] }
 *
 * Frames go up as binary `desk.stream.frame` messages through the agent's
 * `agent` / `bridge` service (`publishFrame`), which adds the frame header,
 * caps the rate per agent and drops a frame while the socket is backed up.
 *
 * The rules this module keeps:
 *
 * - The screen is captured only while a stream the server started is running
 *   (DR12), and a stream starts only while someone the person approved (a
 *   Steward or a FluidGrids subject) is in control of the machine: the bridge
 *   never shows a screen that no approved session is working on (DR22). A
 *   stream ends when that session ends for any reason but idleness: the kill
 *   switch, consent withdrawn, the person taking the machine back, or another
 *   subject taking over. Every frame checks again that a session is in
 *   control. When none is (the session went idle), the stream lives on only
 *   while takeover input keeps reaching the desk, at most 5 minutes after the
 *   last input: a person's takeover can outlast the session's idle window, a
 *   view alone cannot. Such a takeover still answers to the person at the
 *   machine (BOFF-19310): every frame and every input checks that the
 *   approval the stream was opened under still holds, so a revocation ends
 *   it, and with pause on input on for the session's holder kind, the
 *   person's own input ends it too. A stream stops on `desk.stream.stop`, when the bridge closes, on
 *   the kill switch, when remote control is turned off, after repeated
 *   capture failures and at a hard ceiling. Nothing about a stream survives a
 *   bridge reconnect: the server's stream lived on the pod that held the old
 *   socket.
 * - Frames are JPEG, at most 5 a second, at most 1,280 px wide (4,096 px
 *   high), quality at most 60 and at most 256 KiB (decision OD-10). An
 *   unchanged screen is not sent again, except as a keyframe every few
 *   seconds so a viewer that joins a running stream sees the screen.
 * - Input is accepted only on a running stream of the same session, and only
 *   when its fencing token equals the desk's current (highest) fence: a
 *   takeover raises the fence first (`desk.fence` from the lease authority),
 *   so the person holds the highest token and any other token is refused
 *   `STALE_FENCING_TOKEN` (DR3, DR9). Input runs through the manager's
 *   `input`, so the kill switch, remote control and the provider's own
 *   checks apply, and system shortcuts stay refused on an own machine.
 * - What the person types during a takeover (it can be a password) goes to
 *   the provider and nowhere else: it is never logged, audited or kept. The
 *   audit records a stream's ids, its viewer's holder kind and counts only.
 * - While a stream runs, the providers that draw it show "being viewed"
 *   (`DeskManager.showViewing`).
 */
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import type { DeskAction } from "@vibecontrols/plugin-sdk/desk";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import { parseDeskAction } from "./actions.js";
import {
  type DeskAppScope,
  DeskManagerError,
  type DeskManager,
} from "./manager.js";
import {
  firstSystemShortcut,
  printableCombo,
  shortcutPlatform,
} from "./shortcuts.js";
import type { HolderKind } from "./consent.js";
import type { LiveViewConsent } from "./safety.js";
import { pngSize } from "./stream.js";

/** Limits of the bridge stream (desk contract v3 sections 10 and 13). */
export const BRIDGE_STREAM_LIMITS = {
  maxFps: 5,
  maxWidth: 1280,
  maxHeight: 4096,
  maxQuality: 60,
  /** Lowest quality tried before a frame over the size cap is dropped. */
  minQuality: 20,
  maxJpegBytes: 256 * 1024,
  /** Streams running at once on this machine (the server allows 2 viewers an agent). */
  maxStreams: 2,
  maxEvents: 100,
  maxTextLength: 1000,
  maxKeyLength: 32,
  /** Frame pixel coordinates; a frame is at most 1,280 by 4,096. */
  maxCoordinate: 8192,
  maxWheelDelta: 10_000,
  /** One screenshot. */
  captureTimeoutMs: 4_000,
  /** One input action; the server waits 5 s for a whole `desk.input`. */
  inputTimeoutMs: 4_000,
  /** Capture failures in a row that end a stream. */
  maxCaptureFailures: 5,
  /** An unchanged screen is sent again this often, for a viewer that joins late. */
  keyframeMs: 5_000,
  /** Hard ceiling on one stream; the server starts a new one for a longer view. */
  maxStreamMs: 4 * 60 * 60_000,
  /**
   * With no approved session in control, a stream lives on only this long
   * after the last input that reached the desk: a person's takeover can
   * outlast the session's idle window, a view alone cannot.
   */
  takeoverIdleMs: 5 * 60_000,
  /**
   * Least time between two frames handed to the agent, over all streams: the
   * 5 a second of the agent's pacer, plus a margin for timer jitter.
   */
  publishGapMs: 205,
} as const;

/** The limits as numbers, so tests and callers can tighten them. */
export type BridgeStreamLimits = {
  readonly [K in keyof typeof BRIDGE_STREAM_LIMITS]: number;
};

/** Codes a stream command fails with; the agent passes them to the server. */
export type DeskStreamErrorCode =
  | "BAD_REQUEST"
  | "DESK_OFFLINE"
  | "UNSUPPORTED_ON_DESK"
  | "KILL_SWITCH"
  | "LOCAL_CONSENT_OFF"
  | "STALE_FENCING_TOKEN"
  | "TOO_MANY_REQUESTS"
  | "STREAM_CLOSED"
  | "DESK_UNAVAILABLE";

export const DESK_STREAM_ERROR_CODES: ReadonlySet<DeskStreamErrorCode> =
  new Set<DeskStreamErrorCode>([
    "BAD_REQUEST",
    "DESK_OFFLINE",
    "UNSUPPORTED_ON_DESK",
    "KILL_SWITCH",
    "LOCAL_CONSENT_OFF",
    "STALE_FENCING_TOKEN",
    "TOO_MANY_REQUESTS",
    "STREAM_CLOSED",
    "DESK_UNAVAILABLE",
  ]);

export class DeskStreamError extends Error {
  constructor(
    readonly code: DeskStreamErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "DeskStreamError";
  }
}

export type ViewerHolderKind = "workflow" | "steward" | "person";

export interface StreamViewer {
  holderKind: ViewerHolderKind;
  holderRef: string;
}

/** A parsed `desk.stream.start`. */
export interface BridgeStreamStart {
  streamId: string;
  sessionKey: string;
  viewer: StreamViewer;
  fps: number;
  maxWidth: number;
  quality: number;
  provider?: string;
}

/** Input from the viewer (desk contract v3 section 10). */
export type DeskInputEvent =
  | { kind: "pointer_move"; x: number; y: number }
  | {
      kind: "pointer_down" | "pointer_up";
      x: number;
      y: number;
      button: "left" | "right" | "middle";
    }
  | { kind: "wheel"; x: number; y: number; dx: number; dy: number }
  | { kind: "key_down" | "key_up"; key: string }
  | { kind: "text"; text: string };

/** A parsed `desk.input`. */
export interface BridgeStreamInput {
  streamId: string;
  sessionKey: string;
  fencingToken: string;
  events: DeskInputEvent[];
}

/** One frame for the agent to send. */
export interface BridgeFrame {
  streamId: string;
  seq: number;
  /** Epoch ms of the capture. */
  ts: number;
  w: number;
  h: number;
  jpeg: Uint8Array;
}

/** What the agent did with a frame. */
export type FrameSendResult = "sent" | "dropped" | "closed";

/** The part of the agent's `agent` / `bridge` service the stream uses. */
export interface BridgeFrameSink {
  publishFrame(frame: BridgeFrame): FrameSendResult;
  isConnected(): boolean;
  /**
   * Identifies the bridge connection: it changes on every reconnect, and a
   * stream started on one connection ends when it changes.
   */
  connectionEpoch(): number;
}

/**
 * The agent's `agent` / `bridge` service as a frame sink, or null when the
 * agent is too old to send frames (it has no `publishFrame`).
 */
export function bridgeFrameSink(
  host: HostServices | undefined,
): BridgeFrameSink | null {
  const service = host?.serviceRegistry?.getService?.<unknown>(
    "agent",
    "bridge",
  );
  if (!isRecord(service)) return null;
  const { publishFrame, isConnected, connectionEpoch } = service;
  if (
    typeof publishFrame !== "function" ||
    typeof isConnected !== "function" ||
    typeof connectionEpoch !== "function"
  ) {
    return null;
  }
  return {
    publishFrame: (frame) => {
      const result: unknown = publishFrame.call(service, frame);
      // Anything but a known answer is read as a closed bridge: stop streaming.
      return result === "sent" || result === "dropped" ? result : "closed";
    },
    isConnected: () => isConnected.call(service) === true,
    connectionEpoch: () => {
      const epoch: unknown = connectionEpoch.call(service);
      return typeof epoch === "number" ? epoch : -1;
    },
  };
}

/** Encodes a PNG screenshot as a JPEG of exactly `width` by `height`. */
export type FrameEncoder = (
  png: Uint8Array,
  out: { width: number; height: number; quality: number },
) => Promise<Uint8Array>;

/**
 * The runtime's encoder: `Bun.Image` (Bun 1.4+, libjpeg-turbo on a worker
 * thread). Null on a runtime without it; a stream then cannot start, since
 * the server accepts only JPEG frames.
 */
export function runtimeFrameEncoder(): FrameEncoder | null {
  const image = typeof Bun === "undefined" ? undefined : Bun.Image;
  if (typeof image !== "function") return null;
  return (png, { width, height, quality }) =>
    new image(png).resize(width, height).jpeg({ quality }).bytes();
}

/** A content hash of a captured image, to skip unchanged frames. */
function frameHash(bytes: Uint8Array): string {
  return String(Bun.hash(bytes));
}

/** Frame size for a screen: at most `maxWidth` wide and the height cap, aspect kept. */
export function frameSize(
  screen: { width: number; height: number },
  maxWidth: number,
  maxHeight: number = BRIDGE_STREAM_LIMITS.maxHeight,
): { width: number; height: number } {
  const scale = Math.min(1, maxWidth / screen.width, maxHeight / screen.height);
  return {
    width: Math.max(1, Math.min(maxWidth, Math.round(screen.width * scale))),
    height: Math.max(1, Math.min(maxHeight, Math.round(screen.height * scale))),
  };
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const PROVIDER = /^[A-Za-z0-9._:@/-]{1,256}$/;
const TOKEN = /^\d{1,30}$/;
const isViewerKind = (v: unknown): v is ViewerHolderKind =>
  v === "workflow" || v === "steward" || v === "person";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const bad = (message: string) => new DeskStreamError("BAD_REQUEST", message);

/** An optional whole number from 1 to `max`; `max` when absent. */
function bounded(value: unknown, max: number, field: string): number {
  if (value === undefined) return max;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw bad(`${field} must be a whole number from 1`);
  }
  return Math.min(value, max);
}

/** Parse a `desk.stream.start` payload. */
export function parseStreamStart(
  payload: unknown,
  limits: BridgeStreamLimits = BRIDGE_STREAM_LIMITS,
): BridgeStreamStart {
  if (!isRecord(payload)) throw bad("body must be a JSON object");
  const { streamId, sessionKey, viewer, provider } = payload;
  if (typeof streamId !== "string" || !ID.test(streamId)) {
    throw bad("streamId is invalid");
  }
  if (typeof sessionKey !== "string" || !ID.test(sessionKey)) {
    throw bad("sessionKey is invalid");
  }
  if (
    !isRecord(viewer) ||
    !isViewerKind(viewer["holderKind"]) ||
    typeof viewer["holderRef"] !== "string" ||
    !ID.test(viewer["holderRef"])
  ) {
    throw bad("viewer must name a holderKind and a holderRef");
  }
  if (
    provider !== undefined &&
    (typeof provider !== "string" || !PROVIDER.test(provider))
  ) {
    throw bad("provider must be a plugin name");
  }
  return {
    streamId,
    sessionKey,
    viewer: {
      holderKind: viewer["holderKind"],
      holderRef: viewer["holderRef"],
    },
    fps: bounded(payload["maxFps"], limits.maxFps, "maxFps"),
    maxWidth: bounded(payload["maxWidth"], limits.maxWidth, "maxWidth"),
    quality: bounded(payload["quality"], limits.maxQuality, "quality"),
    ...(typeof provider === "string" ? { provider } : {}),
  };
}

const isCoordinate = (v: unknown, max: number): v is number =>
  typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= max;

const isDelta = (v: unknown, max: number): v is number =>
  typeof v === "number" && Number.isFinite(v) && Math.abs(v) <= max;

/** One input event rebuilt from its known fields; null when it is not valid. */
function readEvent(
  value: unknown,
  limits: BridgeStreamLimits,
): DeskInputEvent | null {
  if (!isRecord(value)) return null;
  const { kind, x, y } = value;
  const point = isCoordinate(x, limits.maxCoordinate) &&
    isCoordinate(y, limits.maxCoordinate) && { x, y };
  switch (kind) {
    case "pointer_move":
      return point ? { kind, ...point } : null;
    case "pointer_down":
    case "pointer_up": {
      const button = value["button"];
      return point &&
        (button === "left" || button === "right" || button === "middle")
        ? { kind, ...point, button }
        : null;
    }
    case "wheel": {
      const { dx, dy } = value;
      return point &&
        isDelta(dx, limits.maxWheelDelta) &&
        isDelta(dy, limits.maxWheelDelta)
        ? { kind, ...point, dx, dy }
        : null;
    }
    case "key_down":
    case "key_up": {
      const key = value["key"];
      return typeof key === "string" &&
        key.length > 0 &&
        key.length <= limits.maxKeyLength
        ? { kind, key }
        : null;
    }
    case "text": {
      const text = value["text"];
      return typeof text === "string" &&
        text.length > 0 &&
        text.length <= limits.maxTextLength
        ? { kind, text }
        : null;
    }
    default:
      return null;
  }
}

/** Parse a `desk.input` payload. The error never repeats typed text. */
export function parseStreamInput(
  payload: unknown,
  limits: BridgeStreamLimits = BRIDGE_STREAM_LIMITS,
): BridgeStreamInput {
  if (!isRecord(payload)) throw bad("body must be a JSON object");
  const { streamId, sessionKey, fencingToken, events } = payload;
  if (typeof streamId !== "string" || !ID.test(streamId)) {
    throw bad("streamId is invalid");
  }
  if (typeof sessionKey !== "string" || !ID.test(sessionKey)) {
    throw bad("sessionKey is invalid");
  }
  if (typeof fencingToken !== "string" || !TOKEN.test(fencingToken)) {
    throw bad("fencingToken must be a decimal string");
  }
  if (
    !Array.isArray(events) ||
    events.length === 0 ||
    events.length > limits.maxEvents
  ) {
    throw bad(`events must hold 1 to ${limits.maxEvents} input events`);
  }
  const parsed: DeskInputEvent[] = [];
  for (const raw of events) {
    const event = readEvent(raw, limits);
    if (!event) throw bad("an input event is not valid");
    parsed.push(event);
  }
  return { streamId, sessionKey, fencingToken, events: parsed };
}

/** Modifier keys, by the names a browser reports. */
const MODIFIERS: ReadonlySet<string> = new Set([
  "Shift",
  "Control",
  "Alt",
  "Meta",
]);
const MODIFIER_ORDER = ["Control", "Alt", "Shift", "Meta"] as const;

/** What the translator remembers between input messages of one stream. */
export interface StreamInputState {
  pressed: { button: "left" | "right" | "middle" } | null;
  modifiers: Set<string>;
}

/** Frame pixels to screen pixels, from the last frame sent. */
export interface FrameGeometry {
  frame: { width: number; height: number };
  screen: { width: number; height: number };
}

function toScreen(
  geometry: FrameGeometry,
  x: number,
  y: number,
): { by: "point"; x: number; y: number } {
  const { frame, screen } = geometry;
  const sx = Math.round((x * screen.width) / frame.width);
  const sy = Math.round((y * screen.height) / frame.height);
  return {
    by: "point",
    x: Math.max(0, Math.min(screen.width - 1, sx)),
    y: Math.max(0, Math.min(screen.height - 1, sy)),
  };
}

/**
 * Turn one input event into a desk action, or null for an event that only
 * changes state (a pointer move or press, a modifier, a key release). The
 * typed text is in the returned action only; callers must not log it.
 */
export function translateEvent(
  event: DeskInputEvent,
  state: StreamInputState,
  geometry: FrameGeometry,
): DeskAction | null {
  switch (event.kind) {
    case "pointer_move":
      return null;
    case "pointer_down":
      state.pressed = { button: event.button };
      return null;
    case "pointer_up": {
      const pressed = state.pressed;
      state.pressed = null;
      // A click is a press and a release of the same button. The desk
      // vocabulary has the left and right buttons only.
      if (!pressed || pressed.button !== event.button) return null;
      if (event.button === "middle") return null;
      return {
        type: "click",
        target: toScreen(geometry, event.x, event.y),
        ...(event.button === "right" ? { button: "right" as const } : {}),
      };
    }
    case "wheel": {
      const dx = Math.round(event.dx);
      const dy = Math.round(event.dy);
      if (dx === 0 && dy === 0) return null;
      return {
        type: "scroll",
        target: toScreen(geometry, event.x, event.y),
        dx,
        dy,
      };
    }
    case "key_down": {
      if (MODIFIERS.has(event.key)) {
        state.modifiers.add(event.key);
        return null;
      }
      const chord = ["Control", "Alt", "Meta"].some((m) =>
        state.modifiers.has(m),
      );
      // A printable character without a command modifier is text: the
      // browser already applied Shift to it.
      if (!chord && [...event.key].length === 1) {
        return { type: "type", text: event.key };
      }
      const held = MODIFIER_ORDER.filter((m) => state.modifiers.has(m));
      return { type: "key", keys: [[...held, event.key].join("+")] };
    }
    case "key_up":
      state.modifiers.delete(event.key);
      return null;
    case "text":
      return { type: "type", text: event.text };
  }
}

interface RunningStream {
  start: BridgeStreamStart;
  provider: string;
  /** The session in control when the stream started; another one ends it. */
  controller: string;
  /** The approval that session ran under; once withdrawn, the stream ends. */
  consent: LiveViewConsent;
  /** Stops listening to the person's own input (see `watchPersonInput`). */
  unwatch: (() => void) | null;
  /** The apps the frames may show; undefined shows the whole screen. */
  appScope: DeskAppScope | undefined;
  /** The bridge connection the stream was started on. */
  epoch: number;
  startedAt: number;
  seq: number;
  frames: number;
  skipped: number;
  dropped: number;
  inputs: number;
  /** When the last input reached the desk; 0 before any. */
  lastInputAt: number;
  failures: number;
  lastHash: string | null;
  lastSentAt: number;
  lastFrame: Uint8Array | null;
  geometry: FrameGeometry | null;
  input: StreamInputState;
  inputChain: Promise<void>;
  /** Aborts the input action in flight when the stream ends. */
  abort: AbortController;
  timer: ReturnType<typeof setTimeout> | null;
  capturing: boolean;
  closed: boolean;
}

export type StreamStopReason =
  | "stopped"
  | "bridge_closed"
  | "kill_switch"
  | "remote_control_off"
  | "desk_offline"
  | "capture_failed"
  | "max_duration"
  | "session_ended"
  /** The approval the stream was opened under was withdrawn (BOFF-19310). */
  | "consent_revoked"
  /** The person's own input ended a takeover that outlived its session (BOFF-19310). */
  | "preempted"
  | "plugin_stopped";

export interface DeskBridgeStreamsDeps {
  /** The agent's `agent` / `bridge` service, looked up per use; null when absent. */
  sink(): BridgeFrameSink | null;
  encoder?: FrameEncoder | null;
  now?: () => number;
  log?: BoundLogger;
  limits?: BridgeStreamLimits;
  /**
   * The session in control now, if any: an opaque key that changes with
   * every new session, the apps its approval allows (null: every app) and
   * the approval itself.
   */
  liveView(): LiveViewTerms | null;
  /**
   * Whether the approval a stream was opened under still holds, also after
   * its session went idle (BOFF-19310).
   */
  consentHolds(consent: LiveViewConsent): boolean;
  /**
   * Run `onInput` when the person at the machine uses it while no session is
   * in control and pause on input is on for `holderKind` (BOFF-19310).
   * Returns the function that stops listening.
   */
  watchPersonInput(holderKind: HolderKind, onInput: () => void): () => void;
}

/** What the session in control allows a live view of it. */
export interface LiveViewTerms {
  key: string;
  apps: readonly string[] | null;
  consent: LiveViewConsent;
}

/** Session ends that end every stream: all but idleness and the plugin stopping. */
const STREAM_ENDING_SESSION_ENDS: ReadonlySet<string> = new Set([
  "kill_switch",
  "consent_revoked",
  "preempted",
  "superseded",
]);

/** Stop reasons for a capture refusal; null for a refusal worth retrying. */
function stopReasonFor(code: string | undefined): StreamStopReason | null {
  switch (code) {
    case "KILL_SWITCH":
      return "kill_switch";
    case "LOCAL_CONSENT_OFF":
      return "remote_control_off";
    case "DESK_OFFLINE":
      return "desk_offline";
    default:
      return null;
  }
}

/** The input refusals a desk result may carry, passed on as they are. */
type InputRefusal =
  "KILL_SWITCH" | "LOCAL_CONSENT_OFF" | "STALE_FENCING_TOKEN" | "DESK_OFFLINE";

const isInputRefusal = (code: string | undefined): code is InputRefusal =>
  code === "KILL_SWITCH" ||
  code === "LOCAL_CONSENT_OFF" ||
  code === "STALE_FENCING_TOKEN" ||
  code === "DESK_OFFLINE";

/** A manager failure (no provider, not ready) as the stream's DESK_OFFLINE. */
async function offlineOnManagerError<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof DeskManagerError) {
      throw new DeskStreamError("DESK_OFFLINE", err.message);
    }
    throw err;
  }
}

/** The bridge streams of this machine (see the module comment). */
export class DeskBridgeStreams {
  private readonly streams = new Map<string, RunningStream>();
  /** Frames go to the agent one at a time (see `publish`). */
  private publishChain: Promise<void> = Promise.resolve();
  private lastPublishAt = 0;
  private readonly limits: BridgeStreamLimits;
  private readonly now: () => number;
  private readonly encoder: FrameEncoder | null;

  constructor(
    private readonly manager: DeskManager,
    private readonly deps: DeskBridgeStreamsDeps,
  ) {
    this.limits = deps.limits ?? BRIDGE_STREAM_LIMITS;
    this.now = deps.now ?? Date.now;
    this.encoder =
      deps.encoder === undefined ? runtimeFrameEncoder() : deps.encoder;
  }

  /** Number of running streams. */
  get size(): number {
    return this.streams.size;
  }

  /**
   * `desk.stream.start`: start (or keep) a stream and send its first frame.
   * `signal` is the bridge request's: once it aborts (the server gave up, or
   * the socket closed) no stream is registered.
   */
  async start(
    payload: unknown,
    signal: AbortSignal = new AbortController().signal,
  ): Promise<Record<string, unknown>> {
    const start = parseStreamStart(payload, this.limits);
    const existing = this.streams.get(start.streamId);
    if (existing) {
      // The same stream asked for again (a retried command): same session only.
      if (existing.start.sessionKey !== start.sessionKey) {
        throw bad("streamId is already used by another session");
      }
      return this.started(existing);
    }
    if (this.streams.size >= this.limits.maxStreams) {
      throw new DeskStreamError(
        "TOO_MANY_REQUESTS",
        `at most ${this.limits.maxStreams} desk streams run at once`,
      );
    }
    const sink = this.deps.sink();
    if (!sink) {
      throw new DeskStreamError(
        "UNSUPPORTED_ON_DESK",
        "this agent cannot send desk frames; update the agent",
      );
    }
    if (!this.encoder) {
      throw new DeskStreamError(
        "UNSUPPORTED_ON_DESK",
        "this runtime cannot encode JPEG frames",
      );
    }
    const terms = this.deps.liveView();
    if (!terms) {
      throw new DeskStreamError(
        "LOCAL_CONSENT_OFF",
        "a live view starts only while someone the person approved is in control of this machine",
      );
    }
    const health = await this.manager.health();
    if (health.killSwitch) {
      throw new DeskStreamError("KILL_SWITCH", "the kill switch was pressed");
    }
    if (!health.remoteControl) {
      throw new DeskStreamError(
        "LOCAL_CONSENT_OFF",
        "remote control is off on this machine",
      );
    }
    let provider: string;
    try {
      provider = await this.manager.resolveProviderName(start.provider);
    } catch (err) {
      if (err instanceof DeskManagerError) {
        throw new DeskStreamError("DESK_OFFLINE", err.message);
      }
      throw err;
    }
    const info = this.manager
      .listProviders()
      .find((p) => p.pluginName === provider);
    if (!info?.actions.includes("screenshot")) {
      throw new DeskStreamError(
        "UNSUPPORTED_ON_DESK",
        `desk provider '${provider}' cannot take screenshots`,
      );
    }
    // The viewer sees what the session's own screenshots may show: on a
    // desktop desk with an app allow list, the provider blacks out other
    // apps. A provider that cannot do that does not stream (BOFF-18156).
    let appScope: DeskAppScope | undefined;
    if (terms.apps !== null && info.kind !== "browser") {
      if (!this.manager.enforcesAppScope(provider)) {
        throw new DeskStreamError(
          "UNSUPPORTED_ON_DESK",
          `desk provider '${provider}' cannot hide apps outside the allow list; update it`,
        );
      }
      appScope = { apps: [...terms.apps] };
    }
    if (signal.aborted) {
      throw new DeskStreamError(
        "DESK_UNAVAILABLE",
        "the stream request ended before the stream started",
      );
    }
    // Checked again after the awaits: another start may have filled the slots.
    const raced = this.streams.get(start.streamId);
    if (raced) return this.started(raced);
    if (this.streams.size >= this.limits.maxStreams) {
      throw new DeskStreamError(
        "TOO_MANY_REQUESTS",
        `at most ${this.limits.maxStreams} desk streams run at once`,
      );
    }
    const stream: RunningStream = {
      start,
      provider,
      controller: terms.key,
      consent: terms.consent,
      unwatch: null,
      appScope,
      epoch: sink.connectionEpoch(),
      startedAt: this.now(),
      seq: 0,
      frames: 0,
      skipped: 0,
      dropped: 0,
      inputs: 0,
      lastInputAt: 0,
      failures: 0,
      lastHash: null,
      lastSentAt: 0,
      lastFrame: null,
      geometry: null,
      input: { pressed: null, modifiers: new Set() },
      inputChain: Promise.resolve(),
      abort: new AbortController(),
      timer: null,
      capturing: false,
      closed: false,
    };
    this.streams.set(start.streamId, stream);
    stream.unwatch = this.deps.watchPersonInput(terms.consent.holderKind, () =>
      this.end(stream, "preempted"),
    );
    this.manager.audit("desk.stream.started", {
      transport: "bridge",
      streamId: start.streamId,
      sessionKey: start.sessionKey,
      provider,
      viewerKind: start.viewer.holderKind,
      viewerRef: start.viewer.holderRef,
    });
    this.deps.log?.info(
      `desk stream ${start.streamId} started (${start.viewer.holderKind} viewer, ${start.fps} fps)`,
    );
    this.showViewing();
    // The first frame now, so the viewer sees the screen at once.
    void this.tick(stream);
    return this.started(stream);
  }

  private started(stream: RunningStream): Record<string, unknown> {
    const { streamId, fps, maxWidth, quality } = stream.start;
    return { ok: true, streamId, maxFps: fps, maxWidth, quality };
  }

  /** `desk.stream.stop`. Idempotent: an unknown stream is already stopped. */
  stop(payload: unknown): Record<string, unknown> {
    if (!isRecord(payload)) throw bad("body must be a JSON object");
    const streamId = payload["streamId"];
    if (typeof streamId !== "string" || !ID.test(streamId)) {
      throw bad("streamId is invalid");
    }
    const stream = this.streams.get(streamId);
    if (stream) this.end(stream, "stopped");
    return { ok: true, streamId, stopped: stream !== undefined };
  }

  /** A desk session ended: every stream ends with it, unless it only went idle. */
  sessionEnded(reason: string | undefined): void {
    if (reason !== undefined && STREAM_ENDING_SESSION_ENDS.has(reason)) {
      this.stopAll("session_ended");
      return;
    }
    if (reason === "script_ended") {
      // Close view-only streams immediately when a workflow script ends; keep
      // active person takeovers alive under their takeover idle window.
      for (const stream of [...this.streams.values()]) {
        if (
          stream.lastInputAt === 0 ||
          this.now() - stream.lastInputAt >= this.limits.takeoverIdleMs
        ) {
          this.end(stream, "session_ended");
        }
      }
    }
  }

  /** Stop every stream (the plugin is stopping). */
  stopAll(reason: StreamStopReason): void {
    for (const stream of [...this.streams.values()]) this.end(stream, reason);
  }

  /**
   * `desk.input`: run a viewer's input on the desk, in order. Resolves when
   * every event ran; refuses the whole message, before any event runs, when
   * the stream, the session or the fencing token does not match.
   */
  async input(
    payload: unknown,
    context: { signal: AbortSignal },
  ): Promise<Record<string, unknown>> {
    const input = parseStreamInput(payload, this.limits);
    const stream = this.streams.get(input.streamId);
    if (!stream || stream.closed) {
      throw new DeskStreamError("STREAM_CLOSED", "no such desk stream");
    }
    if (stream.start.sessionKey !== input.sessionKey) {
      throw new DeskStreamError(
        "STREAM_CLOSED",
        "the desk stream belongs to another session",
      );
    }
    // Snapshot any armed pick generation (or explicit "none") synchronously at
    // ingress before queueing on `stream.inputChain` and before `fenceOf` so a
    // pick-intended click is still swallowed if the pick settles while queued,
    // and an ordinary click is never claimed by a pick armed later (Finding #4).
    const ingressPickId: number | "none" =
      this.manager.capturePickId(
        stream.provider,
        { type: "click", target: { by: "point", x: 0, y: 0 } },
        stream.start.sessionKey,
      ) ?? "none";
    // One message at a time per stream, in the order they came.
    const run = stream.inputChain.then(() =>
      this.runInput(stream, input, context.signal, ingressPickId),
    );
    stream.inputChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async runInput(
    stream: RunningStream,
    input: BridgeStreamInput,
    signal: AbortSignal,
    ingressPickId: number | "none",
  ): Promise<Record<string, unknown>> {
    if (stream.closed) {
      throw new DeskStreamError("STREAM_CLOSED", "the desk stream ended");
    }
    this.requireConsent(stream);
    const fence = await offlineOnManagerError(() =>
      this.manager.fenceOf(stream.start.sessionKey, stream.provider),
    );
    // Only the holder of the highest fence (a takeover raised it) may type.
    if (fence === null || BigInt(input.fencingToken) !== fence) {
      throw new DeskStreamError(
        "STALE_FENCING_TOKEN",
        "input needs the desk's current fencing token",
      );
    }
    const geometry = stream.geometry;
    if (!geometry) {
      throw new DeskStreamError(
        "DESK_UNAVAILABLE",
        "no frame has been sent on this stream yet",
      );
    }
    const kind = this.manager.kindOf(stream.provider);
    const actions: DeskAction[] = [];
    // Translated against a copy: a refused message leaves no key held.
    const state: StreamInputState = {
      pressed: stream.input.pressed,
      modifiers: new Set(stream.input.modifiers),
    };
    for (const event of input.events) {
      const action = translateEvent(event, state, geometry);
      if (!action) continue;
      const parsed = parseDeskAction(action);
      if (!parsed.ok) throw bad("an input event is out of range");
      if (parsed.value.type === "key" && kind !== "browser") {
        const hit = firstSystemShortcut(
          parsed.value.keys,
          shortcutPlatform(kind),
        );
        if (hit) {
          throw new DeskStreamError(
            "LOCAL_CONSENT_OFF",
            `key combination '${printableCombo(hit.combo)}' is ${hit.reason} that the system handles; it may not be pressed from a live view`,
          );
        }
      }
      actions.push(parsed.value);
    }
    stream.input = state;
    const stop = AbortSignal.any([signal, stream.abort.signal]);
    let applied = 0;
    for (let i = 0; i < actions.length; i += 1) {
      const action = actions[i]!;
      const armedPickId: number | "none" =
        action.type === "click" ? ingressPickId : "none";
      if (stream.closed || stream.abort.signal.aborted) {
        throw new DeskStreamError("STREAM_CLOSED", "the desk stream ended");
      }
      // The person may withdraw the approval while a long message runs.
      this.requireConsent(stream);
      if (signal.aborted) {
        throw new DeskStreamError(
          "DESK_UNAVAILABLE",
          "the input request timed out before it reached the desk",
        );
      }
      let preflightRefusal: {
        code: "STREAM_CLOSED" | "LOCAL_CONSENT_OFF";
        reason: StreamStopReason;
        message: string;
      } | null = null;
      const result = await offlineOnManagerError(() =>
        this.manager.input(
          stream.start.sessionKey,
          input.fencingToken,
          action,
          {
            provider: stream.provider,
            timeoutMs: this.limits.inputTimeoutMs,
            signal: stop,
            armedPickId,
            ...(stream.appScope ? { appScope: stream.appScope } : {}),
            admit: () => {
              if (stream.closed || stream.abort.signal.aborted) {
                preflightRefusal = {
                  code: "STREAM_CLOSED",
                  reason: "stopped",
                  message: "the desk stream ended",
                };
                return preflightRefusal.message;
              }
              const refusal = this.consentRefusal(stream);
              if (!refusal) return null;
              preflightRefusal = refusal;
              this.end(stream, refusal.reason);
              return refusal.message;
            },
          },
        ),
      );
      if (preflightRefusal !== null) {
        const refused: {
          code: "STREAM_CLOSED" | "LOCAL_CONSENT_OFF";
          message: string;
        } = preflightRefusal;
        throw new DeskStreamError(refused.code, refused.message);
      }
      stream.inputs += 1;
      if (result.ok) stream.lastInputAt = this.now();
      if (!result.ok) {
        const code = result.error?.code;
        if (isInputRefusal(code)) {
          throw new DeskStreamError(code, result.error?.message ?? code);
        }
        throw new DeskStreamError(
          "DESK_UNAVAILABLE",
          code === "DESK_UNAVAILABLE"
            ? `pausing: ${result.error?.message ?? "try again"}`
            : `the desk did not take the input (${code ?? "failed"})`,
        );
      }
      applied += 1;
    }
    return { ok: true, applied };
  }

  /**
   * Synchronous live-view controller, app-scope, and consent check shared
   * between `requireConsent` and `DeskManager.input`'s pre-dispatch `admit`.
   */
  private consentRefusal(stream: RunningStream): {
    code: "STREAM_CLOSED" | "LOCAL_CONSENT_OFF";
    reason: StreamStopReason;
    message: string;
  } | null {
    const terms = this.deps.liveView();
    if (terms !== null && terms.key !== stream.controller) {
      return {
        code: "STREAM_CLOSED",
        reason: "session_ended",
        message: "another session is now in control of this desk",
      };
    }
    if (
      terms !== null &&
      this.manager.kindOf(stream.provider) !== "browser" &&
      JSON.stringify(terms.apps) !==
        JSON.stringify(stream.appScope?.apps ?? null)
    ) {
      return {
        code: "LOCAL_CONSENT_OFF",
        reason: "consent_revoked",
        message: "the app allow list for this live view changed",
      };
    }
    if (!this.deps.consentHolds(stream.consent)) {
      return {
        code: "LOCAL_CONSENT_OFF",
        reason: "consent_revoked",
        message:
          "the person withdrew the approval this live view was opened under",
      };
    }
    return null;
  }

  /**
   * End the stream and refuse with LOCAL_CONSENT_OFF when the approval it was
   * opened under no longer holds (BOFF-19310), or with STREAM_CLOSED when a
   * different session took control. Input checks this itself: the desk's own
   * input path checks the fence, remote control and the kill switch, not the
   * approval or narrowed app scope.
   */
  private requireConsent(stream: RunningStream): void {
    const refusal = this.consentRefusal(stream);
    if (!refusal) return;
    this.end(stream, refusal.reason);
    throw new DeskStreamError(refusal.code, refusal.message);
  }

  private schedule(stream: RunningStream, elapsedMs: number): void {
    if (stream.closed) return;
    const interval = Math.ceil(1000 / stream.start.fps);
    stream.timer = setTimeout(
      () => void this.tick(stream),
      Math.max(0, interval - elapsedMs),
    );
  }

  private async tick(stream: RunningStream): Promise<void> {
    stream.timer = null;
    if (stream.closed || stream.capturing) return;
    stream.capturing = true;
    const began = this.now();
    try {
      await this.frameOnce(stream);
    } catch (err) {
      // Never let a frame failure escape the timer; count it instead.
      stream.failures += 1;
      this.deps.log?.warn(
        `desk stream ${stream.start.streamId}: frame failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      if (stream.failures >= this.limits.maxCaptureFailures) {
        this.end(stream, "capture_failed");
      }
    } finally {
      stream.capturing = false;
      this.schedule(stream, this.now() - began);
    }
  }

  private async frameOnce(stream: RunningStream): Promise<void> {
    const sink = this.deps.sink();
    if (
      !sink ||
      !sink.isConnected() ||
      sink.connectionEpoch() !== stream.epoch
    ) {
      // The server's stream lived on the old connection's pod.
      this.end(stream, "bridge_closed");
      return;
    }
    const terms = this.deps.liveView();
    if (terms !== null && terms.key !== stream.controller) {
      // Someone else is in control now: this viewer was not let in for them.
      this.end(stream, "session_ended");
      return;
    }
    if (
      terms !== null &&
      this.manager.kindOf(stream.provider) !== "browser" &&
      JSON.stringify(terms.apps) !==
        JSON.stringify(stream.appScope?.apps ?? null)
    ) {
      this.end(stream, "consent_revoked");
      return;
    }
    if (!this.deps.consentHolds(stream.consent)) {
      // Withdrawn, also after the session went idle (BOFF-19310).
      this.end(stream, "consent_revoked");
      return;
    }
    if (
      terms === null &&
      this.now() - stream.lastInputAt >= this.limits.takeoverIdleMs
    ) {
      this.end(stream, "session_ended");
      return;
    }
    if (this.now() - stream.startedAt >= this.limits.maxStreamMs) {
      this.end(stream, "max_duration");
      return;
    }
    // Suppress live-view frames during and right after a secret step (DR4).
    if (
      this.manager.isCaptureSuppressed(stream.provider, stream.start.sessionKey)
    ) {
      stream.skipped += 1;
      stream.lastHash = null;
      stream.lastFrame = null;
      return;
    }
    const captureEpoch = this.manager.captureEpochOf(
      stream.provider,
      stream.start.sessionKey,
    );
    const result = await this.manager.capture(stream.start.sessionKey, null, {
      provider: stream.provider,
      timeoutMs: this.limits.captureTimeoutMs,
      ...(stream.appScope ? { appScope: stream.appScope } : {}),
    });
    if (stream.closed) return;
    if (
      result.error?.detail?.["reason"] === "secret_capture_suppressed" ||
      this.manager.isCaptureSuppressed(
        stream.provider,
        stream.start.sessionKey,
      ) ||
      this.manager.captureEpochOf(stream.provider, stream.start.sessionKey) !==
        captureEpoch
    ) {
      stream.skipped += 1;
      stream.lastHash = null;
      stream.lastFrame = null;
      return;
    }
    const png = result.ok ? result.screenshotPng : undefined;
    const screen = png ? pngSize(png) : null;
    if (!png || !screen) {
      const reason = stopReasonFor(result.error?.code);
      if (reason) {
        this.end(stream, reason);
        return;
      }
      stream.failures += 1;
      if (stream.failures >= this.limits.maxCaptureFailures) {
        this.end(stream, "capture_failed");
      }
      return;
    }
    const hash = frameHash(png);
    const unchanged = hash === stream.lastHash;
    const keyframeDue =
      this.now() - stream.lastSentAt >= this.limits.keyframeMs;
    if (unchanged && !keyframeDue) {
      stream.failures = 0;
      stream.skipped += 1;
      return;
    }
    const size = frameSize(
      screen,
      stream.start.maxWidth,
      this.limits.maxHeight,
    );
    const jpeg =
      unchanged && stream.lastFrame
        ? stream.lastFrame
        : await this.encode(png, size, stream.start.quality);
    if (stream.closed) return;
    // Discard frames if a secret step began while encoding was in flight.
    if (
      this.manager.isCaptureSuppressed(
        stream.provider,
        stream.start.sessionKey,
      ) ||
      this.manager.captureEpochOf(stream.provider, stream.start.sessionKey) !==
        captureEpoch
    ) {
      stream.skipped += 1;
      stream.lastHash = null;
      stream.lastFrame = null;
      return;
    }
    // A frame was made (or the screen is too busy to fit): capture works.
    stream.failures = 0;
    if (!jpeg) {
      // Over the size cap even at the lowest quality: skip this screen.
      stream.skipped += 1;
      return;
    }
    const sent = await this.publish(
      stream,
      sink,
      {
        streamId: stream.start.streamId,
        seq: stream.seq,
        ts: this.now(),
        w: size.width,
        h: size.height,
        jpeg,
      },
      captureEpoch,
    );
    if (sent === null) return;
    if (sent === "suppressed") {
      stream.skipped += 1;
      stream.lastHash = null;
      stream.lastFrame = null;
      return;
    }
    if (sent === "closed") {
      this.end(stream, "bridge_closed");
      return;
    }
    if (sent === "dropped") {
      // Not seen by the viewer: send this screen again next time.
      stream.dropped += 1;
      stream.lastHash = null;
      return;
    }
    stream.seq += 1;
    stream.frames += 1;
    stream.lastHash = hash;
    stream.lastSentAt = this.now();
    stream.lastFrame = jpeg;
    // Input coordinates are in the pixels of the frame the viewer sees.
    stream.geometry = { frame: size, screen };
  }

  /**
   * Hand a frame to the agent, one at a time for all streams and at least
   * {@link BridgeStreamLimits.publishGapMs} after the last one: the agent and
   * the server allow 5 frames a second per agent, whatever the number of
   * streams. Null when the stream ended while it waited; `"suppressed"` if
   * secret capture suppression toggled while waiting to publish.
   */
  private publish(
    stream: RunningStream,
    sink: BridgeFrameSink,
    frame: BridgeFrame,
    captureEpoch: number,
  ): Promise<FrameSendResult | "suppressed" | null> {
    const turn = this.publishChain.then(async () => {
      const gap = this.limits.publishGapMs - (this.now() - this.lastPublishAt);
      if (gap > 0) await new Promise((resolve) => setTimeout(resolve, gap));
      if (stream.closed) return null;
      if (
        this.manager.isCaptureSuppressed(
          stream.provider,
          stream.start.sessionKey,
        ) ||
        this.manager.captureEpochOf(
          stream.provider,
          stream.start.sessionKey,
        ) !== captureEpoch
      ) {
        return "suppressed" as const;
      }
      this.lastPublishAt = this.now();
      return sink.publishFrame(frame);
    });
    this.publishChain = turn.then(
      () => undefined,
      () => undefined,
    );
    return turn;
  }

  /** JPEG at the stream's quality, lowered until it fits; null if it never does. */
  private async encode(
    png: Uint8Array,
    size: { width: number; height: number },
    quality: number,
  ): Promise<Uint8Array | null> {
    const encoder = this.encoder;
    if (!encoder) return null;
    let q = quality;
    for (;;) {
      const jpeg = await encoder(png, { ...size, quality: q });
      if (jpeg.byteLength <= this.limits.maxJpegBytes) return jpeg;
      if (q <= this.limits.minQuality) return null;
      q = Math.max(this.limits.minQuality, Math.floor(q * 0.6));
    }
  }

  private end(stream: RunningStream, reason: StreamStopReason): void {
    if (stream.closed) return;
    stream.closed = true;
    if (stream.timer) clearTimeout(stream.timer);
    stream.timer = null;
    stream.lastFrame = null;
    // An input already running for this stream must not land after it ended.
    stream.abort.abort();
    this.streams.delete(stream.start.streamId);
    const unwatch = stream.unwatch;
    stream.unwatch = null;
    unwatch?.();
    // Ids, holder kind and counts only: never a frame or what was typed.
    this.manager.audit("desk.stream", {
      transport: "bridge",
      streamId: stream.start.streamId,
      sessionKey: stream.start.sessionKey,
      provider: stream.provider,
      viewerKind: stream.start.viewer.holderKind,
      frames: stream.frames,
      framesSkipped: stream.skipped,
      framesDropped: stream.dropped,
      inputs: stream.inputs,
      reason,
    });
    this.deps.log?.info(
      `desk stream ${stream.start.streamId} ended (${reason}, ${stream.frames} frames, ${stream.inputs} inputs)`,
    );
    this.showViewing();
  }

  private showViewing(): void {
    const running = [...this.streams.values()];
    if (running.length === 0) {
      this.manager.showViewing(null);
      return;
    }
    const since = Math.min(...running.map((s) => s.startedAt));
    const viewers = [...new Set(running.map((s) => s.start.viewer.holderKind))];
    this.manager.showViewing({
      since: new Date(since).toISOString(),
      viewers,
    });
  }
}
