/**
 * The desktop recorder and the element picker (P2-04b; desk contract v3
 * sections 5, 12 and 13; spec 18 section 3; threat review DR10).
 *
 * **Recording** (`desk.record.start`, `desk.record.stop`). A recording hears
 * the input of the person showing the task, from two sources:
 *
 * - takeover input on the live view (S-16552a): what a person sends through
 *   `desk.input` after the desk's checks passed (`DeskManager.tapInput`).
 *   Every desk that streams its screen has it;
 * - the person at the machine, from a provider that reports its input in
 *   detail (`DeskSafetyHooks.onRecordInput`).
 *
 * For each click it captures the element under the pointer with several
 * target methods: the strict selector from the provider's `find` at the
 * point, and an image crop of at most 64 by 64 pixels taken from a
 * screenshot the desk vouches is masked. Typed text is grouped, then masked
 * with the UI engine's capture rules (`record-mask.ts`). Events go up as
 * `desk.record.event { recordingId, seq, event }` through the agent's
 * bridge, at most 10 a second and each under the agent's 128 KiB cap.
 *
 * Event shapes (`event.kind`, contract section 12, with the fields this desk
 * adds; every string from the screen is untrusted, DR11):
 *
 *   pointer  { at, point: {x, y}, button, count?, target?, cropPngBase64? }
 *   key      { at, keys }                      e.g. ["Enter"], ["ctrl", "s"]
 *   text     { at, target?, text } or { at, target?, masked: true }
 *   window   { at, window: { app, title? } }   the app in front changed
 *
 * **Picking** (`desk.pick`). The person points at one element; the answer is
 * its masked `DeskMatch` (with the selector the recorder would store), the
 * point and the crop, and the element is highlighted on the screen. In
 * `click` mode (the default) the point is the next click of a takeover on
 * the live view, which never reaches the app, or a provider's own
 * `pickPoint`. In `point` mode the caller names the point.
 *
 * **Safety.** Recording and picking need what any remote request needs:
 * remote control on, the kill switch off, the requester approved on this
 * machine, nobody else in control, and a fencing token not below the
 * desk's fence. They watch only apps on the requester's allow list: input
 * while another app is in front is dropped, and an app-scoped provider
 * refuses to `find` or show anything outside the list. A recording ends at
 * once when the kill switch is pressed, remote control is turned off, the
 * approval is withdrawn or replaced, or another holder takes control. One
 * recording and one pick run on a machine at a time. Nothing is recorded in
 * the audit trail but ids, kinds and counts.
 */
import {
  type DeskAction,
  type DeskActResult,
  type DeskBackend,
  type DeskBounds,
  type DeskMatch,
  type DeskProviderRecordInput,
  type DeskRecordingState,
  resolveDeskFieldSecret,
} from "@vibecontrols/plugin-sdk/desk";
import type { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import type { StewardRef } from "./consent.js";
import type {
  DeskAppInfo,
  DeskAppScope,
  DeskManager,
  DeskPoint,
} from "./manager.js";
import {
  boxAround,
  cropRaster,
  decodePng,
  encodePng,
  SCREEN_PNG_LIMITS,
} from "./png.js";
import { RecordingMask, type TypedField } from "./record-mask.js";
import { DeskRemoteError, ID, isRecord, parseRequester } from "./requester.js";
import { SELF_MASKING_KINDS } from "./run.js";
import { appAllowed, type DeskRequester, type DeskSafety } from "./safety.js";
import type { SubjectRef } from "./subjects.js";

export const RECORDER_LIMITS = {
  /** Contract section 13: 10 recorder events a second per agent. */
  eventsPerSecond: 10,
  /** Contract section 13: image crops of 64 by 64 pixels. */
  cropPixels: 64,
  /** One event, serialized; the agent and the server refuse over 128 KiB. */
  eventBytes: 120 * 1024,
  /** Typed text is sent once the typing pauses this long. */
  textIdleMs: 1_000,
  /** Or once this much is waiting. */
  textChars: 1_000,
  /** A recording without its own limit ends after 30 minutes. */
  recordingMs: 30 * 60_000,
  /** And never runs longer than an hour. */
  recordingMaxMs: 60 * 60_000,
  /** Events kept while the bridge is down; the oldest go first. */
  queueEvents: 200,
  queueBytes: 1024 * 1024,
  /** Input waiting to be captured; more is dropped. */
  backlog: 32,
  /** One `find`, screenshot or window list. */
  lookMs: 3_000,
  /** How often a running recording checks that it may go on. */
  tickMs: 250,
  /** The picker waits this long by default, and between these bounds. */
  pickMs: 60_000,
  pickMinMs: 1_000,
  pickMaxMs: 119_000,
  /** The picked element is outlined this long. */
  highlightMs: 1_000,
  /** A pick answer, serialized; the server keeps 64 KiB of a job result. */
  pickBytes: 60 * 1024,
  /** Ended recordings remembered for a repeated stop. */
  endedRecordings: 20,
  /** At most this many keys in one key event, each at most this long. */
  keys: 8,
  keyChars: 32,
} as const;

export type RecorderLimits = {
  -readonly [K in keyof typeof RECORDER_LIMITS]: number;
};

/** Why a recording ended. */
export type RecordingEndReason =
  | "stopped"
  | "time_limit"
  | "kill_switch"
  | "remote_control_off"
  | "consent_revoked"
  | "busy"
  | "plugin_stopped";

/** The part of the agent's `agent` / `bridge` service the recorder uses. */
export interface RecordBridge {
  publishRecordEvent(envelope: RecordEnvelope): "sent" | "closed";
}

/** Read {@link RecordBridge} from the agent's service; null when it is older. */
export function recordBridge(service: unknown): RecordBridge | null {
  if (typeof service !== "object" || service === null) return null;
  const { publishRecordEvent } = service as Partial<
    Record<keyof RecordBridge, unknown>
  >;
  if (typeof publishRecordEvent !== "function") return null;
  return {
    publishRecordEvent: (envelope) =>
      publishRecordEvent.call(service, envelope) === "sent" ? "sent" : "closed",
  };
}

/** One recorder event, as it leaves the machine. */
export type RecordEvent =
  | {
      kind: "pointer";
      at: string;
      point: DeskPoint;
      button: "left" | "right" | "middle";
      count?: 2;
      target?: DeskMatch;
      cropPngBase64?: string;
    }
  | { kind: "key"; at: string; keys: string[] }
  | {
      kind: "text";
      at: string;
      target?: DeskMatch;
      text?: string;
      masked?: true;
    }
  | { kind: "window"; at: string; window: { app: string; title?: string } };

export interface RecordEnvelope {
  recordingId: string;
  seq: number;
  event: RecordEvent;
}

/** What a stopped recording reports. */
export interface RecordingSummary {
  recordingId: string;
  reason: RecordingEndReason;
  startedAt: string;
  stoppedAt: string;
  /** Events that left the machine. */
  events: number;
  /** Events dropped: over the rate, too large, or lost while the bridge was down. */
  dropped: number;
  /** Text events whose text was masked. */
  masked: number;
  /** Input ignored because an app off the allow list was in front. */
  outside: number;
}

/** Where a recording's input comes from. */
type InputSource = "takeover" | "local";

interface PendingText {
  text: string;
  at: string;
  since: number;
  target: DeskMatch | null;
  field: TypedField;
  source: InputSource;
  /** Individual non-plain chunks retained so masking remembers each secret run. */
  secretParts: string[];
}

interface Recording {
  id: string;
  requester: DeskRequester;
  holderKey: string;
  provider: string;
  backend: DeskBackend;
  deskId: string;
  revision: string;
  apps: string[] | null;
  appScope?: DeskAppScope;
  audit: Record<string, string>;
  crops: boolean;
  sources: InputSource[];
  startedAt: string;
  deadline: number;
  seq: number;
  sent: number;
  dropped: number;
  masked: number;
  outside: number;
  /** Tokens of the rate limit, and when they were last topped up. */
  tokens: number;
  refilledAt: number;
  backlog: number;
  chain: Promise<void>;
  pending: PendingText | null;
  lastTarget: DeskMatch | null;
  lastTargetSource: InputSource | null;
  lastTargetAt: number;
  lastApp: string | null;
  lastWindowTitle: string | null;
  /** Set synchronously when a native `window` event names a disallowed app. */
  inDisallowedWindow: boolean;
  /**
   * False on a scoped recording after a disallowed/malformed/dropped window
   * boundary until an allow-listed window event passes live `visible()` checks
   * at the current `scopeEpoch` (Finding #6).
   */
  scopeVerified: boolean;
  scopeEpoch: number;
  /** Coalesce chain invalidations so drops never grow the chain unboundedly (Low #9). */
  targetResetQueued: boolean;
  fullResetQueued: boolean;
  /** One-shot guard so each recording clears its indicator at most once (Finding #1). */
  indicatorCleared: boolean;
  /** True during graceful stop while awaiting final async safety verification (Finding #8). */
  holdDrain: boolean;
  /** Aborted when a hard stop preempts a graceful stop wait (Finding #8). */
  stopAbort: AbortController;
  /** Kill-switch listener kept active through flushing until `finish()` completes (Finding #5). */
  killUnsub: (() => void) | null;
  queue: Array<{ envelope: RecordEnvelope; bytes: number }>;
  queueBytes: number;
  mask: RecordingMask;
  unsubscribe: Array<() => void>;
  timer: ReturnType<typeof setInterval> | null;
  /** Independent hard-deadline timer so a stalled tick refresh can never outlive maxSeconds (M2). */
  deadlineTimer: ReturnType<typeof setTimeout> | null;
  ticking: boolean;
  /** False once `finish()` starts: no new input is admitted. */
  accepting: boolean;
  /** Set once already-queued captures should stop running. */
  closing: boolean;
  ending: Promise<RecordingSummary> | null;
  ended: boolean;
}

interface Pick {
  id: number;
  provider: string;
  deskId: string;
  isValid: () => boolean;
  onRevoked: () => void;
  resolve: (point: DeskPoint | null) => void;
}

export interface DeskRecorderOptions {
  manager: DeskManager;
  safety: DeskSafety;
  /** The agent's bridge for `desk.record.event`; null on an older agent. */
  bridge: () => RecordBridge | null;
  log?: BoundLogger;
  now?: () => number;
  limits?: Partial<RecorderLimits>;
  /** Optional dynamic secret scrubber for active job secrets (P2-17c). */
  scrubber?: () => { scrubText(text: string): string } | undefined;
  /** Called once no recording or pick is active/flushing (P2-17c). */
  onIdle?: () => void;
}

/** A refusal of a valid request, as the bridge answers it. */
export type RecorderRefusal = {
  ok: false;
  provenance: "UNTRUSTED";
  error: { code: string; message: string; detail?: Record<string, unknown> };
};

const refuse = (
  code: string,
  message: string,
  detail?: Record<string, unknown>,
): RecorderRefusal => ({
  ok: false,
  provenance: "UNTRUSTED",
  error: detail ? { code, message, detail } : { code, message },
});

const bad = (message: string) => new DeskRemoteError("BAD_REQUEST", message);

/** Recording ids: as the agent and the server check them. */
const RECORDING_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const PROVIDER = /^[A-Za-z0-9._:@/-]{1,256}$/;
const TOKEN = /^\d{1,30}$/;

/** A printable key name; never a long string. */
const KEY_NAME = /^[\p{L}\p{N}_+\-.,;:'"`~!@#$%^&*()[\]{}<>/\\|?= ]{1,32}$/u;

/** Modifiers that make a key a shortcut rather than typing. */
const MODIFIERS = new Set([
  "ctrl",
  "control",
  "alt",
  "option",
  "meta",
  "cmd",
  "command",
  "super",
  "win",
]);

/** Modifiers that produce layout-dependent text (AltGr / Level-3 shift, H1). */
const ALTGR_MODIFIERS = new Set([
  "altgr",
  "altgraph",
  "iso_level3_shift",
  "mode_switch",
]);

/**
 * Recognized non-text navigation, editing, and control keys safe to publish
 * as raw key names. Any unrecognized key name fails closed through text masking
 * so keypad digits or layout-dependent symbols never bypass RecordingMask (H1).
 */
const NON_TEXT_KEYS = new Set([
  "enter",
  "return",
  "kp_enter",
  "numpadenter",
  "tab",
  "kp_tab",
  "iso_left_tab",
  "escape",
  "esc",
  "backspace",
  "delete",
  "del",
  "kp_delete",
  "insert",
  "ins",
  "kp_insert",
  "home",
  "kp_home",
  "end",
  "kp_end",
  "pageup",
  "page_up",
  "pgup",
  "kp_page_up",
  "kp_prior",
  "prior",
  "pagedown",
  "page_down",
  "pgdn",
  "kp_page_down",
  "kp_next",
  "next",
  "arrowup",
  "arrowdown",
  "arrowleft",
  "arrowright",
  "up",
  "down",
  "left",
  "right",
  "kp_up",
  "kp_down",
  "kp_left",
  "kp_right",
  "capslock",
  "caps_lock",
  "numlock",
  "num_lock",
  "scrolllock",
  "scroll_lock",
  "printscreen",
  "print",
  "pause",
  "break",
  "menu",
  "contextmenu",
  "clear",
  "help",
]);

const FUNCTION_KEY = /^f(?:[1-9]|1\d|2[0-4])$/i;
const ALPHA_CODE_KEY = /^key([a-z])$/i;

/** Named keys that type a specific printable character (must route through RecordingMask, H1). */
const NAMED_TEXT_KEYS: Readonly<Record<string, string>> = {
  space: " ",
  kp_space: " ",
  numpad0: "0",
  numpad1: "1",
  numpad2: "2",
  numpad3: "3",
  numpad4: "4",
  numpad5: "5",
  numpad6: "6",
  numpad7: "7",
  numpad8: "8",
  numpad9: "9",
  kp_0: "0",
  kp_1: "1",
  kp_2: "2",
  kp_3: "3",
  kp_4: "4",
  kp_5: "5",
  kp_6: "6",
  kp_7: "7",
  kp_8: "8",
  kp_9: "9",
  digit0: "0",
  digit1: "1",
  digit2: "2",
  digit3: "3",
  digit4: "4",
  digit5: "5",
  digit6: "6",
  digit7: "7",
  digit8: "8",
  digit9: "9",
  numpaddecimal: ".",
  kp_decimal: ".",
  kp_separator: ".",
  period: ".",
  numpadadd: "+",
  kp_add: "+",
  plus: "+",
  numpadsubtract: "-",
  kp_subtract: "-",
  minus: "-",
  numpadmultiply: "*",
  kp_multiply: "*",
  asterisk: "*",
  numpaddivide: "/",
  kp_divide: "/",
  slash: "/",
  numpadequal: "=",
  kp_equal: "=",
  equal: "=",
  comma: ",",
  semicolon: ";",
  quote: "'",
  apostrophe: "'",
  backquote: "`",
  grave: "`",
  bracketleft: "[",
  bracketright: "]",
  backslash: "\\",
};

function isNonTextKey(key: string): boolean {
  const lower = key.toLowerCase();
  return NON_TEXT_KEYS.has(lower) || FUNCTION_KEY.test(lower);
}

function namedKeyToText(key: string, shifted: boolean): string | null {
  const lower = key.toLowerCase();
  const direct = NAMED_TEXT_KEYS[lower];
  if (direct !== undefined) return direct;
  const alpha = ALPHA_CODE_KEY.exec(key);
  if (alpha) {
    return shifted ? alpha[1]!.toUpperCase() : alpha[1]!.toLowerCase();
  }
  return null;
}

const isSubject = (r: DeskRequester): r is SubjectRef => "kind" in r;

/** One holder, as the session in `safety.ts` names it. */
function holderKey(r: DeskRequester): string {
  return isSubject(r)
    ? `${r.kind}:${r.ref}`
    : `steward:${(r as StewardRef).id}`;
}

function bytesOf(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value) ?? "", "utf8");
}

function centerOf(bounds: DeskBounds): DeskPoint {
  return { x: bounds.x + bounds.w / 2, y: bounds.y + bounds.h / 2 };
}

/**
 * Where an element's crop is taken: its centre when the element fits in a
 * crop, else the clicked point, so a large element (a pane, a list) gives
 * the part that was clicked.
 */
function cropCenter(
  match: DeskMatch | null,
  point: DeskPoint,
  size: number,
): DeskPoint {
  return match && match.bounds.w <= size && match.bounds.h <= size
    ? centerOf(match.bounds)
    : point;
}

/** The lease a request names: its desk and, when it has one, its token. */
function parseLease(body: Record<string, unknown>): {
  deskId: string;
  provider?: string;
  token: bigint | null;
} {
  const { deskId, provider, fencingToken } = body;
  if (typeof deskId !== "string" || !ID.test(deskId)) {
    throw bad("deskId is required");
  }
  if (
    provider !== undefined &&
    (typeof provider !== "string" || !PROVIDER.test(provider))
  ) {
    throw bad("provider must be a plugin name");
  }
  if (
    fencingToken !== undefined &&
    (typeof fencingToken !== "string" || !TOKEN.test(fencingToken))
  ) {
    throw bad("fencingToken must be a decimal string");
  }
  return {
    deskId,
    ...(provider !== undefined ? { provider } : {}),
    token: typeof fencingToken === "string" ? BigInt(fencingToken) : null,
  };
}

/** Text typed in several parts is secret if any part was, plain only if all were. */
function mergeField(a: TypedField, b: TypedField): TypedField {
  if (a === "secret" || b === "secret") return "secret";
  return a === "plain" && b === "plain" ? "plain" : "unknown";
}

/**
 * A key event the person made:
 * - `string[]` when every key is a recognized non-text key or non-AltGr shortcut;
 * - `{ text, forceSecret }` when the key produces text (single printable char,
 *   keypad/named text key, AltGr / Ctrl+Alt+<text>, or unrecognized layout key);
 * - `null` when nothing valid or only bare modifiers remain.
 */
function keysOf(
  keys: readonly string[],
  limits: RecorderLimits,
): string[] | { text: string; forceSecret: boolean } | null {
  const names = keys
    .filter((k) => typeof k === "string" && KEY_NAME.test(k))
    .slice(0, limits.keys)
    .map((k) => k.slice(0, limits.keyChars));
  if (names.length === 0) return null;
  const lowers = names.map((k) => k.toLowerCase());
  const hasAltGr = lowers.some((k) => ALTGR_MODIFIERS.has(k));
  const hasCtrl = lowers.some((k) => k === "ctrl" || k === "control");
  const hasAlt = lowers.some((k) => k === "alt" || k === "option");
  const nonMod = names.filter((k) => {
    const l = k.toLowerCase();
    return l !== "shift" && !MODIFIERS.has(l) && !ALTGR_MODIFIERS.has(l);
  });
  if (nonMod.length === 0) return null;

  // AltGr / Level-3 shift, Windows Ctrl+Alt+<non-control-key>, or macOS/native
  // Option/Alt+<printable-key> can produce layout-dependent text (e.g. `@`,
  // `€`, `™`, password symbols): mask fail-closed as secret text rather than
  // publishing raw key names (H1 / MEDIUM-1).
  const hasNonAltShortcutMod = lowers.some(
    (k) =>
      k === "ctrl" ||
      k === "control" ||
      k === "meta" ||
      k === "cmd" ||
      k === "command" ||
      k === "super" ||
      k === "win",
  );
  if (
    hasAltGr ||
    (hasCtrl && hasAlt && !nonMod.every(isNonTextKey)) ||
    (hasAlt && !hasNonAltShortcutMod && !nonMod.every(isNonTextKey))
  ) {
    return { text: "\uFFFD", forceSecret: true };
  }

  const shortcut = lowers.some((k) => MODIFIERS.has(k));
  if (shortcut) {
    // Allow shortcuts only when every non-modifier key is either a recognized
    // non-text key (F1..F24, Tab, Enter, ...) or a single printable character
    // (e.g. `["ctrl", "s"]`, `["cmd", "c"]`).
    const allSafe = nonMod.every((k) => isNonTextKey(k) || [...k].length === 1);
    return allSafe ? names : { text: "\uFFFD", forceSecret: true };
  }

  // No shortcut modifier (optional Shift only).
  const shifted = lowers.includes("shift");
  if (nonMod.length === 1) {
    const key = nonMod[0]!;
    if ([...key].length === 1) {
      return { text: shifted ? key.toUpperCase() : key, forceSecret: false };
    }
    const mapped = namedKeyToText(key, shifted);
    if (mapped !== null) {
      return { text: mapped, forceSecret: false };
    }
    if (isNonTextKey(key)) {
      return names;
    }
    // Unrecognized/layout-dependent key name (e.g. `dead_acute`, `OEM_1`):
    // fail closed through masked text rather than leaking raw key names (H1).
    return { text: "\uFFFD", forceSecret: true };
  }
  return nonMod.every(isNonTextKey)
    ? names
    : { text: "\uFFFD", forceSecret: true };
}

/** Max age for reusing a clicked target on subsequent `unknown` text (H3). */
const LAST_TARGET_MAX_AGE_MS = 5_000;

function ownBool(
  obj: object | null | undefined,
  key: string,
): boolean | undefined {
  if (!obj) return undefined;
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc !== undefined &&
    "value" in desc &&
    typeof desc.value === "boolean"
    ? desc.value
    : undefined;
}

function recordingIndicatorState(r: Recording): DeskRecordingState {
  const holderKind = isSubject(r.requester) ? "workflow" : "steward";
  return {
    recordingId: r.id,
    label:
      holderKind === "workflow"
        ? "FluidGrids recording — Stop"
        : "Steward recording — Stop",
    since: r.startedAt,
    holderKind,
  };
}

export class DeskRecorder {
  private readonly limits: RecorderLimits;
  private readonly now: () => number;
  private recording: Recording | null = null;
  private starting: {
    id: string;
    holderKey: string;
    startedAt: string;
    abort: AbortController;
    cancelled: boolean;
    done: Promise<Record<string, unknown>>;
  } | null = null;
  private readonly preflightStarts = new Map<
    string,
    {
      holderKey: string;
      startedAt: string;
      abort: AbortController;
      cancelled: boolean;
      count: number;
    }
  >();
  private readonly flushing = new Set<Recording>();
  private readonly ended = new Map<string, RecordingSummary>();

  private recordEnded(summary: RecordingSummary): void {
    this.ended.set(summary.recordingId, summary);
    while (this.ended.size > this.limits.endedRecordings) {
      this.ended.delete(this.ended.keys().next().value!);
    }
  }
  private pick: Pick | null = null;
  private nextPickId = 1;
  private pickAbort: AbortController | null = null;
  private picking = false;
  private untap: (() => void) | null = null;
  private stopped = false;

  constructor(private readonly options: DeskRecorderOptions) {
    this.limits = { ...RECORDER_LIMITS, ...options.limits };
    this.now = options.now ?? Date.now;
  }

  private startingEntry(): {
    id: string;
    holderKey: string;
    startedAt: string;
    abort: AbortController;
    cancelled: boolean;
    done: Promise<Record<string, unknown>>;
  } | null {
    return this.starting;
  }

  /** True while a recording or element pick is active or flushing events. */
  isActive(): boolean {
    return (
      this.recording !== null ||
      this.starting !== null ||
      this.flushing.size > 0 ||
      this.picking
    );
  }

  /** The running recording, for `desk.health`; null when none runs. */
  current(): {
    recordingId: string;
    since: string;
    holderKind: "steward" | "workflow";
  } | null {
    const r = this.recording;
    return r
      ? {
          recordingId: r.id,
          since: r.startedAt,
          holderKind: isSubject(r.requester) ? "workflow" : "steward",
        }
      : null;
  }

  /** Whether a provider can safely record local user input (hook + indicator, Finding #1). */
  private canRecordLocal(provider: string): boolean {
    return (
      this.options.manager.recordsInput(provider) &&
      this.options.manager.hasRecordingIndicator(provider)
    );
  }

  /** Whether a provider's desk can be recorded through this agent. */
  canRecord(provider: string): boolean {
    const { manager } = this.options;
    if (!this.options.bridge()) return false;
    if (this.canRecordLocal(provider)) return true;
    const desk = manager.capabilitiesOf(provider);
    return (desk?.actions ?? []).includes("screenshot");
  }

  // Recording -----------------------------------------------------------------

  /** `desk.record.start`. A refusal of a valid request is an answer. */
  async start(payload: unknown): Promise<Record<string, unknown>> {
    if (!isRecord(payload)) throw bad("body must be a JSON object");
    const requester = parseRequester(payload);
    const lease = parseLease(payload);
    const { recordingId, options } = payload;
    if (typeof recordingId !== "string" || !RECORDING_ID.test(recordingId)) {
      throw bad("recordingId is invalid");
    }
    const terms = this.parseOptions(options);

    const running = this.recording;
    if (running) {
      if (
        running.id === recordingId &&
        running.holderKey === holderKey(requester)
      ) {
        return this.startedAnswer(running);
      }
      return refuse(
        "DESK_UNAVAILABLE",
        "a recording is already running on this machine",
      );
    }
    if (this.starting) {
      if (
        this.starting.id === recordingId &&
        this.starting.holderKey === holderKey(requester)
      ) {
        return this.starting.done;
      }
      return refuse(
        "DESK_UNAVAILABLE",
        "a recording is already starting on this machine",
      );
    }
    if (this.flushing.size > 0) {
      return refuse(
        "DESK_UNAVAILABLE",
        "a previous recording is still finishing on this machine",
      );
    }
    if (this.ended.has(recordingId)) {
      return refuse("DESK_UNAVAILABLE", "this recording has already ended");
    }
    if (this.stopped)
      return refuse("DESK_OFFLINE", "the desk plugin is stopping");
    if (!this.options.bridge()) {
      return refuse(
        "UNSUPPORTED_ON_DESK",
        "this agent cannot send recorder events; update the agent",
      );
    }
    // Track preflight starts by recordingId BEFORE async preflight awaits so
    // `stop()` can cancel in-flight preflight starts and delayed same-ID
    // retries can never restart a stopped recording (MEDIUM-2).
    const reqHolderKey = holderKey(requester);
    let preflight = this.preflightStarts.get(recordingId);
    if (preflight) {
      if (preflight.holderKey !== reqHolderKey) {
        return refuse(
          "DESK_UNAVAILABLE",
          "a recording is already starting on this machine",
        );
      }
      if (preflight.cancelled) {
        return refuse("DESK_UNAVAILABLE", "this recording has already ended");
      }
      preflight.count += 1;
    } else {
      preflight = {
        holderKey: reqHolderKey,
        startedAt: new Date(this.now()).toISOString(),
        abort: new AbortController(),
        cancelled: false,
        count: 1,
      };
      this.preflightStarts.set(recordingId, preflight);
    }
    try {
      const permit = await this.options.safety.permitWatch(
        requester,
        lease.provider,
        lease.token !== null
          ? { deskId: lease.deskId, fencingToken: lease.token }
          : undefined,
      );
      if (preflight.cancelled || this.ended.has(recordingId)) {
        return refuse("DESK_UNAVAILABLE", "this recording has already ended");
      }
      if (!permit.ok) return refuse(permit.code, permit.message);
      const provider = permit.provider;
      const stale = await this.staleLease(provider, lease);
      if (preflight.cancelled || this.ended.has(recordingId)) {
        return refuse("DESK_UNAVAILABLE", "this recording has already ended");
      }
      if (stale) return stale;
      if (!this.canRecord(provider)) {
        return refuse(
          "UNSUPPORTED_ON_DESK",
          `the desk '${provider}' cannot be recorded`,
        );
      }
      // Recheck disposal, kill switch, permission revision, ended IDs, and
      // concurrent starts after the preflight awaits (H5 / MEDIUM-2).
      if (this.stopped) {
        return refuse("DESK_OFFLINE", "the desk plugin is stopping");
      }
      if (preflight.cancelled || this.ended.has(recordingId)) {
        return refuse("DESK_UNAVAILABLE", "this recording has already ended");
      }
      const postPreflightStop = this.options.safety.watchEndedSync(
        requester,
        permit.revision,
      );
      if (postPreflightStop === "kill_switch") {
        return refuse("KILL_SWITCH", "the kill switch is engaged");
      }
      if (postPreflightStop) {
        return refuse(
          "LOCAL_CONSENT_OFF",
          `the recording cannot start: ${postPreflightStop}`,
        );
      }
      const winner = this.recording;
      if (winner) {
        if (
          winner.id === recordingId &&
          winner.holderKey === holderKey(requester)
        ) {
          return this.startedAnswer(winner);
        }
        return refuse(
          "DESK_UNAVAILABLE",
          "a recording is already running on this machine",
        );
      }
      const pendingStart = this.startingEntry();
      if (pendingStart) {
        if (
          pendingStart.id === recordingId &&
          pendingStart.holderKey === holderKey(requester)
        ) {
          return pendingStart.done;
        }
        return refuse(
          "DESK_UNAVAILABLE",
          "a recording is already starting on this machine",
        );
      }
      if (this.flushing.size > 0) {
        return refuse(
          "DESK_UNAVAILABLE",
          "a previous recording is still finishing on this machine",
        );
      }

      const backend = this.options.manager.backendInstanceOf(provider);
      if (!backend) {
        return refuse(
          "DESK_OFFLINE",
          `desk provider '${provider}' is not available`,
        );
      }
      const now = this.now();
      const sources: InputSource[] = [];
      const desk = this.options.manager.capabilitiesOf(provider);
      const hasLocalHook =
        typeof (backend as { onRecordInput?: unknown }).onRecordInput ===
        "function";
      const hasIndicator = this.options.manager.hasRecordingIndicator(
        provider,
        backend,
      );
      if (
        (ownBool(desk, "nativeRecordInput") === true ||
          ownBool(desk, "recordingIndicator") === true) &&
        !hasIndicator
      ) {
        return refuse(
          "DESK_UNAVAILABLE",
          "the desk advertises native recording or indicator support without showRecording",
        );
      }
      if ((desk?.actions ?? []).includes("screenshot"))
        sources.push("takeover");
      // Require a visible recording indicator on the same backend before enabling
      // native local input recording (BOFF-19528 / Finding #1). Takeover-only
      // recording stays available for older providers.
      if (hasLocalHook && hasIndicator) sources.push("local");
      if (sources.length === 0) {
        return refuse(
          "UNSUPPORTED_ON_DESK",
          `the desk '${provider}' cannot be recorded without a recording indicator`,
        );
      }

      const recording: Recording = {
        id: recordingId,
        requester,
        holderKey: holderKey(requester),
        provider,
        backend,
        deskId: lease.deskId,
        revision: permit.revision,
        apps: permit.apps,
        ...(permit.appScope ? { appScope: permit.appScope } : {}),
        audit: permit.audit,
        crops: terms.crops,
        sources,
        startedAt: new Date(now).toISOString(),
        deadline: now + terms.maxMs,
        seq: 0,
        sent: 0,
        dropped: 0,
        masked: 0,
        outside: 0,
        tokens: this.limits.eventsPerSecond,
        refilledAt: now,
        backlog: 0,
        chain: Promise.resolve(),
        pending: null,
        lastTarget: null,
        lastTargetSource: null,
        lastTargetAt: 0,
        lastApp: null,
        lastWindowTitle: null,
        // Scoped recordings start closed until initial live foreground check
        // verifies an allowed app AFTER the native hook is attached (HIGH-1).
        inDisallowedWindow: permit.apps !== null,
        scopeVerified: permit.apps === null,
        scopeEpoch: 0,
        targetResetQueued: false,
        fullResetQueued: false,
        indicatorCleared: false,
        holdDrain: false,
        stopAbort: new AbortController(),
        killUnsub: null,
        queue: [],
        queueBytes: 0,
        mask: new RecordingMask({
          scrubText: (text) =>
            this.options.scrubber?.()?.scrubText(text) ?? text,
        }),
        unsubscribe: [],
        timer: null,
        deadlineTimer: null,
        ticking: false,
        accepting: true,
        closing: false,
        ending: null,
        ended: false,
      };

      const rollbackStart = () => {
        recording.accepting = false;
        recording.closing = true;
        recording.ended = true;
        if (recording.timer) clearInterval(recording.timer);
        recording.timer = null;
        if (recording.deadlineTimer) clearTimeout(recording.deadlineTimer);
        recording.deadlineTimer = null;
        recording.killUnsub?.();
        recording.killUnsub = null;
        for (const stop of recording.unsubscribe.splice(0)) {
          try {
            stop();
          } catch {
            // Ignore rollback cleanup failure.
          }
        }
        if (!recording.indicatorCleared) {
          recording.indicatorCleared = true;
          this.options.manager.showRecording(
            provider,
            null,
            backend,
            recording.id,
          );
        }
        if (this.recording === recording) this.recording = null;
        this.syncTap();
      };

      const killSignal = this.options.manager.killSignal();
      if (killSignal.aborted) {
        rollbackStart();
        return refuse("KILL_SWITCH", "the kill switch is engaged");
      }
      // Reserve startup slot and await positive visibility confirmation of the
      // recording indicator on the exact backend BEFORE subscribing to local
      // user input (BOFF-19528 / Finding #1 / H4 / MEDIUM-2). Concurrent
      // identical retries share this promise, and `stop()` cancels it before any
      // native hook is attached.
      const startAbort = preflight.abort;
      const startSignal = AbortSignal.any([killSignal, startAbort.signal]);
      const startState = {
        id: recordingId,
        holderKey: recording.holderKey,
        startedAt: recording.startedAt,
        abort: startAbort,
        cancelled: preflight.cancelled,
        done: Promise.resolve({}) as Promise<Record<string, unknown>>,
      };
      const commitStart = async (): Promise<Record<string, unknown>> => {
        if (hasIndicator) {
          const indicatorShown = await this.options.manager.showRecordingAsync(
            provider,
            recordingIndicatorState(recording),
            {
              targetBackend: backend,
              timeoutMs: this.limits.lookMs,
              signal: startSignal,
            },
          );
          if (!indicatorShown) {
            recording.indicatorCleared = true;
            rollbackStart();
            if (
              startState.cancelled ||
              preflight.cancelled ||
              startAbort.signal.aborted
            ) {
              return refuse("DESK_UNAVAILABLE", "the recording was stopped");
            }
            return refuse(
              "DESK_UNAVAILABLE",
              "the desk could not display the recording indicator",
            );
          }
        }
        // Recheck cancellation, ended IDs, deadline, kill, disposal, consent
        // revision, and backend identity BEFORE attaching hooks (H4 / MEDIUM-2).
        const preHookRefusal = (): RecorderRefusal | null => {
          if (
            startState.cancelled ||
            preflight.cancelled ||
            startAbort.signal.aborted ||
            this.ended.has(recordingId)
          ) {
            return refuse("DESK_UNAVAILABLE", "the recording was stopped");
          }
          if (this.now() >= recording.deadline) {
            return refuse(
              "TIMEOUT",
              "the recording deadline passed while starting",
            );
          }
          if (this.stopped) {
            return refuse("DESK_OFFLINE", "the desk plugin is stopping");
          }
          if (killSignal.aborted || this.options.manager.killSwitchEngaged) {
            return refuse("KILL_SWITCH", "the kill switch is engaged");
          }
          const postIndStop = this.options.safety.watchEndedSync(
            requester,
            permit.revision,
          );
          if (postIndStop === "kill_switch") {
            return refuse("KILL_SWITCH", "the kill switch is engaged");
          }
          if (postIndStop) {
            return refuse(
              "LOCAL_CONSENT_OFF",
              `the recording cannot start: ${postIndStop}`,
            );
          }
          if (this.options.manager.backendInstanceOf(provider) !== backend) {
            return refuse(
              "DESK_OFFLINE",
              `desk provider '${provider}' changed while starting the recording`,
            );
          }
          return null;
        };
        const preHookErr = preHookRefusal();
        if (preHookErr) {
          rollbackStart();
          return preHookErr;
        }
        if (sources.includes("local")) {
          let stop: (() => void) | null;
          try {
            stop = this.options.manager.watchRecordInput(
              provider,
              (input) => this.takeLocal(recording, input),
              (boundaryLost) => {
                if (!recording.accepting || recording.ended) return;
                recording.dropped += 1;
                if (boundaryLost && recording.apps !== null) {
                  // Rejected or uninspectable window boundary on a scoped recording:
                  // fail closed until a valid allowed window event passes live
                  // foreground verification (Finding #2 / H3).
                  recording.inDisallowedWindow = true;
                  recording.scopeVerified = false;
                  recording.scopeEpoch += 1;
                  this.queueReset(recording, "full");
                  return;
                }
                this.queueReset(recording, "target");
              },
              backend,
            );
          } catch (err) {
            rollbackStart();
            return refuse(
              "DESK_UNAVAILABLE",
              `the desk could not start watching the person's input: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
          if (!stop) {
            rollbackStart();
            return refuse(
              "DESK_UNAVAILABLE",
              "the desk could not start watching the person's input",
            );
          }
          recording.unsubscribe.push(stop);
        }
        // Verify initial live foreground AFTER attaching the native hook (while
        // scoped ingress is still closed) and bind to `initialEpoch`, so any
        // focus switch during `activeApp` advances `scopeEpoch` and prevents
        // stale opening of scoped ingress (HIGH-1).
        if (recording.apps !== null) {
          const initialEpoch = recording.scopeEpoch;
          try {
            const initialActive = await this.options.manager.activeApp(
              provider,
              AbortSignal.any([
                AbortSignal.timeout(this.limits.lookMs),
                startSignal,
              ]),
            );
            if (
              initialActive &&
              appAllowed({ apps: recording.apps }, initialActive) &&
              recording.scopeEpoch === initialEpoch &&
              !startState.cancelled &&
              !preflight.cancelled &&
              !recording.closing &&
              !recording.ended
            ) {
              recording.scopeVerified = true;
              recording.inDisallowedWindow = false;
            }
          } catch {
            // Keep scoped ingress closed on lookup failure.
          }
          const postInitErr = preHookRefusal();
          if (postInitErr) {
            rollbackStart();
            return postInitErr;
          }
        }
        this.recording = recording;
        this.syncTap();
        const onKill = () => void this.end(recording, "kill_switch");
        killSignal.addEventListener("abort", onKill, { once: true });
        recording.killUnsub = () =>
          killSignal.removeEventListener("abort", onKill);
        recording.timer = setInterval(
          () => void this.tick(recording),
          this.limits.tickMs,
        );
        recording.deadlineTimer = setTimeout(
          () => void this.end(recording, "time_limit"),
          Math.max(0, recording.deadline - this.now()),
        );
        this.options.manager.audit("desk.record.started", {
          ...recording.audit,
          provider,
          recordingId,
          sources: sources.join(","),
        });
        this.options.log?.info(
          `desk recording ${recordingId} started on ${provider} (${sources.join(", ")})`,
        );
        return this.startedAnswer(recording);
      };
      const done = commitStart().finally(() => {
        if (this.starting?.done === done) this.starting = null;
      });
      startState.done = done;
      this.starting = startState;
      return await done;
    } finally {
      preflight.count -= 1;
      if (preflight.count <= 0) {
        this.preflightStarts.delete(recordingId);
      }
    }
  }

  /** `desk.record.stop`. Stopping takes access away, so it needs no consent. */
  async stop(payload: unknown): Promise<Record<string, unknown>> {
    if (!isRecord(payload)) throw bad("body must be a JSON object");
    const { recordingId } = payload;
    if (typeof recordingId !== "string" || !RECORDING_ID.test(recordingId)) {
      throw bad("recordingId is invalid");
    }
    // A requester, when the request names one, must be the recording's.
    const named =
      payload["subject"] !== undefined || payload["steward"] !== undefined
        ? parseRequester(payload)
        : null;
    // Cancel any matching in-flight preflight or commit start FIRST, then
    // always stop any live or flushing recording so a concurrent same-ID retry
    // in preflight can never shadow a live recording (High #1).
    const preflightStart = this.preflightStarts.get(recordingId);
    const pendingStart =
      this.starting?.id === recordingId ? this.starting : null;
    const liveCandidate =
      (this.recording?.id === recordingId ? this.recording : null) ??
      [...this.flushing].find((item) => item.id === recordingId) ??
      null;
    const ownerKey =
      liveCandidate?.holderKey ??
      pendingStart?.holderKey ??
      preflightStart?.holderKey ??
      null;
    if (ownerKey !== null && named && holderKey(named) !== ownerKey) {
      return refuse(
        "LOCAL_CONSENT_OFF",
        "this recording belongs to another requester",
      );
    }
    if (preflightStart) {
      preflightStart.cancelled = true;
      preflightStart.abort.abort();
    }
    if (pendingStart) {
      pendingStart.cancelled = true;
      pendingStart.abort.abort();
      await pendingStart.done.catch(() => undefined);
    }
    const running =
      (this.recording?.id === recordingId ? this.recording : null) ??
      [...this.flushing].find((item) => item.id === recordingId) ??
      null;
    if (running) {
      const summary = await this.end(running, "stopped");
      return { ok: true, provenance: "UNTRUSTED", ...summary };
    }
    const existing = this.ended.get(recordingId);
    if (existing) return { ok: true, provenance: "UNTRUSTED", ...existing };
    if (pendingStart || preflightStart) {
      const cancelledSummary: RecordingSummary = {
        recordingId,
        reason: "stopped",
        startedAt: pendingStart?.startedAt ?? preflightStart!.startedAt,
        stoppedAt: this.at(),
        events: 0,
        dropped: 0,
        masked: 0,
        outside: 0,
      };
      this.recordEnded(cancelledSummary);
      return { ok: true, provenance: "UNTRUSTED", ...cancelledSummary };
    }
    return refuse("TARGET_NOT_FOUND", "no such recording on this machine");
  }

  /** The plugin stops: end the recording and any pick now. */
  stopAll(): void {
    this.stopped = true;
    for (const preflight of this.preflightStarts.values()) {
      preflight.cancelled = true;
      preflight.abort.abort();
    }
    if (this.starting) {
      this.starting.cancelled = true;
      this.starting.abort.abort();
    }
    if (this.recording) void this.end(this.recording, "plugin_stopped");
    for (const r of [...this.flushing]) {
      void this.end(r, "plugin_stopped");
    }
    this.pickAbort?.abort();
    this.pick?.resolve(null);
    this.untap?.();
    this.untap = null;
  }

  private parseOptions(value: unknown): { crops: boolean; maxMs: number } {
    if (value === undefined || value === null) {
      return { crops: true, maxMs: this.limits.recordingMs };
    }
    if (!isRecord(value)) throw bad("options must be an object");
    const { crops, maxSeconds } = value;
    if (crops !== undefined && typeof crops !== "boolean") {
      throw bad("options.crops must be true or false");
    }
    if (
      maxSeconds !== undefined &&
      (typeof maxSeconds !== "number" ||
        !Number.isInteger(maxSeconds) ||
        maxSeconds < 1)
    ) {
      throw bad("options.maxSeconds must be a whole number of seconds");
    }
    return {
      crops: crops !== false,
      maxMs: Math.min(
        maxSeconds !== undefined ? maxSeconds * 1_000 : this.limits.recordingMs,
        this.limits.recordingMaxMs,
      ),
    };
  }

  private startedAnswer(r: Recording): Record<string, unknown> {
    return {
      ok: true,
      provenance: "UNTRUSTED",
      recordingId: r.id,
      startedAt: r.startedAt,
      sources: [...r.sources],
      crops: r.crops && this.masksScreenshots(r.provider),
      maxSeconds: Math.round((r.deadline - Date.parse(r.startedAt)) / 1_000),
    };
  }

  /** STALE_FENCING_TOKEN when the request's token is below the desk's fence. */
  private async staleLease(
    provider: string,
    lease: { deskId: string; token: bigint | null },
  ): Promise<RecorderRefusal | null> {
    if (lease.token === null) return null;
    const fence = await this.options.manager.fenceOf(lease.deskId, provider);
    return fence !== null && lease.token < fence
      ? refuse(
          "STALE_FENCING_TOKEN",
          `fencing token ${lease.token} is below the desk's fence`,
        )
      : null;
  }

  /** Whether this desk's screenshots are masked by the provider (DR10). */
  private masksScreenshots(provider: string): boolean {
    return SELF_MASKING_KINDS.has(this.options.manager.kindOf(provider) ?? "");
  }

  /** Listen to takeover input while a recording or a pick needs it. */
  private syncTap(): void {
    const wanted = this.recording !== null || this.pick !== null;
    if (wanted && !this.untap) {
      this.untap = this.options.manager.tapInput({
        capturePickId: (provider, action, deskId) =>
          this.capturePickId(provider, action, deskId),
        intercept: (provider, action, deskId, armedPickId) =>
          this.intercept(provider, action, deskId, armedPickId),
        beforeApply: (provider, action, deskId) =>
          this.beforeApply(provider, action, deskId),
      });
    } else if (!wanted && this.untap) {
      this.untap();
      this.untap = null;
    }
  }

  /**
   * Bind a takeover action at admission time to the active recording on the
   * same `(provider, deskId)` so late completions never leak into a recording
   * started after the action was dispatched (H4, M8).
   */
  private beforeApply(
    provider: string,
    action: DeskAction,
    deskId: string,
  ): (() => void) | void {
    const r = this.recording;
    if (
      !r ||
      !r.accepting ||
      r.ended ||
      r.closing ||
      r.provider !== provider ||
      r.deskId !== deskId ||
      !r.sources.includes("takeover")
    ) {
      return;
    }
    return () => this.appliedTo(r, action);
  }

  /**
   * Coalesce focus/scope resets on `r.chain` so bursts of dropped, malformed,
   * or disallowed inputs never grow the promise chain unboundedly (Low #9).
   */
  private queueReset(r: Recording, mode: "target" | "full"): void {
    if (mode === "full") {
      if (r.fullResetQueued) return;
      r.fullResetQueued = true;
      r.targetResetQueued = true;
      r.chain = r.chain.then(() => {
        r.fullResetQueued = false;
        r.targetResetQueued = false;
        r.pending = null;
        r.lastTarget = null;
        r.lastTargetSource = null;
        r.lastApp = null;
        r.lastWindowTitle = null;
      });
      return;
    }
    if (r.targetResetQueued) return;
    r.targetResetQueued = true;
    r.chain = r.chain.then(async () => {
      r.targetResetQueued = false;
      // Make any malformed pointer/key/text event a strict text-buffer
      // boundary so subsequent input can never append to an earlier buffer
      // with a stale Edit target (H2).
      if (!r.closing && !r.ended) {
        await this.flushText(r).catch(() => undefined);
      } else {
        r.pending = null;
      }
      r.lastTarget = null;
      r.lastTargetSource = null;
    });
  }

  /** Process one already-validated native local user input event from `onRecordInput`. */
  private takeLocal(r: Recording, input: DeskProviderRecordInput): void {
    if (!r.accepting || r.ended || r.closing) return;
    // Before startup commits (`this.recording !== r`), only advance scopeEpoch
    // on focus transitions so stale initial activeApp cannot open ingress, and
    // never queue or publish events before start() commits (Medium #2).
    if (this.recording !== r) {
      if (input.kind === "window") {
        r.scopeEpoch += 1;
        if (r.apps !== null) {
          r.inDisallowedWindow = true;
          r.scopeVerified = false;
        }
      }
      return;
    }
    if (this.now() >= r.deadline) {
      void this.end(r, "time_limit");
      return;
    }
    if (this.options.manager.backendInstanceOf(r.provider) !== r.backend) {
      void this.end(r, "plugin_stopped");
      return;
    }
    // Enforce disallowed window switches synchronously at receipt so backlog
    // saturation can never drop a focus boundary (H1 / H3). When recovering
    // from a disallowed/malformed window on a scoped recording, keep local
    // ingress CLOSED until the recovery window event passes live foreground
    // verification matching the reported app (H3).
    if (input.kind === "window") {
      if (
        r.apps !== null &&
        !appAllowed(
          { apps: r.apps },
          {
            name: input.app,
            ...(input.processName ? { bundleId: input.processName } : {}),
          },
        )
      ) {
        r.inDisallowedWindow = true;
        r.scopeVerified = false;
        r.scopeEpoch += 1;
        r.outside += 1;
        this.queueReset(r, "full");
        return;
      }
      if (r.apps !== null && (r.inDisallowedWindow || !r.scopeVerified)) {
        r.scopeEpoch += 1;
        const recoveryEpoch = r.scopeEpoch;
        this.take(r, input, "local", recoveryEpoch);
        return;
      }
      this.take(r, input, "local", r.scopeEpoch);
      return;
    }
    if (r.apps !== null && (r.inDisallowedWindow || !r.scopeVerified)) {
      r.outside += 1;
      this.queueReset(r, "full");
      return;
    }
    // For scoped native pointer clicks, start the element-at-point ownership
    // probe IMMEDIATELY at click receipt (before waiting on queued text flush
    // or foreground checks) so a non-activating off-list popup that dismisses
    // itself on click is detected at click time rather than attributing the
    // click to an approved window underneath (MEDIUM-4).
    const eagerHit =
      input.kind === "pointer" &&
      r.apps !== null &&
      r.backlog < this.limits.backlog
        ? this.elementAt(
            r.provider,
            r.deskId,
            { x: Math.round(input.x), y: Math.round(input.y) },
            r.appScope,
            r.apps,
            "local",
            true,
          )
        : undefined;
    this.take(r, input, "local", r.scopeEpoch, eagerHit);
  }

  /** Takeover input that ran on the desk: the bound recording hears it. */
  private appliedTo(r: Recording, action: DeskAction): void {
    if (!r.accepting || r.ended || r.closing || this.recording !== r) return;
    if (this.now() >= r.deadline) {
      void this.end(r, "time_limit");
      return;
    }
    if (this.options.manager.backendInstanceOf(r.provider) !== r.backend) {
      void this.end(r, "plugin_stopped");
      return;
    }
    if (!r.sources.includes("takeover")) return;
    switch (action.type) {
      case "click":
        if (action.target.by !== "point") return;
        this.take(
          r,
          {
            kind: "pointer",
            x: action.target.x,
            y: action.target.y,
            button: action.button === "right" ? "right" : "left",
            ...(action.count === 2 ? { count: 2 as const } : {}),
          },
          "takeover",
        );
        return;
      case "type":
        this.take(r, { kind: "text", text: action.text }, "takeover");
        return;
      case "key":
        this.take(r, { kind: "key", keys: [...action.keys] }, "takeover");
        return;
      default:
        return;
    }
  }

  /** Queue one input for capture, in order; drop it when too much waits. */
  private take(
    r: Recording,
    input: DeskProviderRecordInput,
    source: InputSource,
    epochAtReceipt = r.scopeEpoch,
    eagerHit?: Promise<
      | { status: "match"; match: DeskMatch }
      | { status: "empty" }
      | { status: "refused" }
      | { status: "unverified" }
    >,
  ): void {
    if (!r.accepting || r.ended) return;
    if (this.now() >= r.deadline) {
      void this.end(r, "time_limit");
      return;
    }
    if (r.backlog >= this.limits.backlog) {
      r.dropped += 1;
      if (r.apps !== null && input.kind === "window") {
        r.inDisallowedWindow = true;
        r.scopeVerified = false;
        r.scopeEpoch += 1;
      }
      this.queueReset(r, "full");
      return;
    }
    // Reset coalescing flags once an accepted item enters the chain so any
    // later drop queues a fresh invalidation after this capture (Finding #9).
    r.targetResetQueued = false;
    r.fullResetQueued = false;
    r.backlog += 1;
    r.chain = r.chain
      .then(() =>
        r.closing
          ? undefined
          : this.capture(r, input, source, epochAtReceipt, eagerHit),
      )
      .catch((err: unknown) => {
        r.dropped += 1;
        this.options.log?.warn(
          `desk recorder could not capture an input: ${err instanceof Error ? err.message : String(err)}`,
        );
      })
      .finally(() => {
        r.backlog -= 1;
      });
  }

  private async capture(
    r: Recording,
    input: DeskProviderRecordInput,
    source: InputSource,
    epochAtReceipt = r.scopeEpoch,
    eagerHit?: Promise<
      | { status: "match"; match: DeskMatch }
      | { status: "empty" }
      | { status: "refused" }
      | { status: "unverified" }
    >,
  ): Promise<void> {
    if (this.options.manager.backendInstanceOf(r.provider) !== r.backend) {
      void this.end(r, "plugin_stopped");
      return;
    }
    if (input.kind === "window") {
      if (
        r.apps !== null &&
        !appAllowed(
          { apps: r.apps },
          {
            name: input.app,
            ...(input.processName ? { bundleId: input.processName } : {}),
          },
        )
      ) {
        r.inDisallowedWindow = true;
        r.scopeVerified = false;
        r.scopeEpoch += 1;
        r.pending = null;
        r.lastTarget = null;
        r.lastTargetSource = null;
        r.lastApp = null;
        r.lastWindowTitle = null;
        r.outside += 1;
        return;
      }
      await this.flushText(r);
      r.lastTarget = null;
      r.lastTargetSource = null;
      if (r.apps !== null) {
        const liveMatches = await this.verifyForegroundMatches(
          r,
          input.app,
          input.processName,
        );
        if (!liveMatches) {
          if (epochAtReceipt === r.scopeEpoch) {
            r.inDisallowedWindow = true;
            r.scopeVerified = false;
            r.scopeEpoch += 1;
          }
          r.pending = null;
          r.lastApp = null;
          r.lastWindowTitle = null;
          return;
        }
        if (epochAtReceipt !== r.scopeEpoch || r.closing || r.ended) {
          return;
        }
        r.scopeVerified = true;
        r.inDisallowedWindow = false;
      } else if (!(await this.visible(r))) {
        r.pending = null;
        r.lastApp = null;
        r.lastWindowTitle = null;
        return;
      }
      const title = input.title?.trim() || null;
      if (
        r.lastApp !== null &&
        r.lastApp.toLowerCase() === input.app.toLowerCase() &&
        r.lastWindowTitle === title
      ) {
        return;
      }
      r.lastApp = input.app;
      r.lastWindowTitle = title;
      this.emit(r, {
        kind: "window",
        at: input.at ?? this.at(),
        window: {
          app: r.mask.scrub(input.app),
          ...(title ? { title: r.mask.scrub(title) } : {}),
        },
      });
      return;
    }
    if (
      r.apps !== null &&
      source === "local" &&
      (!r.scopeVerified ||
        r.inDisallowedWindow ||
        epochAtReceipt !== r.scopeEpoch)
    ) {
      // Do not process local input until a live-verified allow-listed window
      // event has cleared the unverified scope state at this epoch (H3).
      r.pending = null;
      r.lastTarget = null;
      r.lastTargetSource = null;
      r.outside += 1;
      return;
    }
    if (input.kind === "text") {
      const resolved = resolveDeskFieldSecret(input);
      // Native provider `text` events carry authoritative OS field sensitivity:
      // only an affirmative `plain` classification at input time may release
      // text; `secret` and `unknown` are both masked fail-closed rather than
      // trusting a prior click on a generic editable role (DR10 / Finding #3).
      const field: TypedField =
        source === "local" && resolved !== "plain" ? "secret" : resolved;
      await this.addText(
        r,
        input.text,
        field,
        source,
        input.at,
        epochAtReceipt,
      );
      return;
    }
    if (input.kind === "key") {
      const keys = keysOf(input.keys, this.limits);
      if (keys === null) return;
      if (!Array.isArray(keys)) {
        // Native `onRecordInput` `key` events carry no OS `fieldSecret`
        // metadata: fail closed as `"secret"` even after clicking a named
        // Edit/Document target (DR10).
        await this.addText(
          r,
          keys.text,
          source === "local" || keys.forceSecret ? "secret" : "unknown",
          source,
          input.at,
          epochAtReceipt,
        );
        return;
      }
      await this.flushText(r);
      // A key can move the focus (Tab, Enter, a shortcut): text typed after
      // it is not known to go to the element clicked before.
      r.lastTarget = null;
      r.lastTargetSource = null;
      if (!(await this.visible(r))) {
        r.pending = null;
        r.lastApp = null;
        r.lastWindowTitle = null;
        return;
      }
      if (!(await this.windowChange(r))) return;
      if (
        r.apps !== null &&
        source === "local" &&
        (!r.scopeVerified ||
          r.inDisallowedWindow ||
          epochAtReceipt !== r.scopeEpoch)
      ) {
        r.outside += 1;
        return;
      }
      this.emit(r, { kind: "key", at: input.at ?? this.at(), keys });
      return;
    }
    await this.flushText(r);
    if (!(await this.visible(r))) {
      r.pending = null;
      r.lastTarget = null;
      r.lastTargetSource = null;
      r.lastApp = null;
      r.lastWindowTitle = null;
      return;
    }
    const point = { x: Math.round(input.x), y: Math.round(input.y) };
    const hit = await (eagerHit ??
      this.elementAt(r.provider, r.deskId, point, r.appScope, r.apps, source));
    if (hit.status === "refused") {
      // An app-scoped provider: the click landed outside the allow list.
      r.outside += 1;
      r.lastTarget = null;
      r.lastTargetSource = null;
      return;
    }
    if (
      hit.status === "unverified" ||
      (hit.status === "empty" && r.apps !== null && source === "local")
    ) {
      // Point lookup failed, unavailable, or returned no verified owner on a
      // scoped native click: fail closed without publishing coordinates (H2/M5/MEDIUM-4).
      r.dropped += 1;
      r.lastTarget = null;
      r.lastTargetSource = null;
      return;
    }
    const match = hit.status === "match" ? hit.match : null;
    const crop = r.crops
      ? await this.cropAt(
          r.provider,
          r.deskId,
          cropCenter(match, point, this.limits.cropPixels),
          r.appScope,
        )
      : null;
    if (!(await this.windowChange(r))) {
      r.lastTarget = null;
      r.lastTargetSource = null;
      return;
    }
    // Eager click-time `find` skips `refreshSafety()` at receipt so a popup
    // cannot dismiss itself first; perform a bounded fresh authorization check
    // AFTER the final lookup, immediately before emitting the pointer event.
    if (eagerHit) {
      const freshRevoked = await Promise.race([
        this.options.safety
          .watchEnded(r.requester, r.revision)
          .catch(() => "kill_switch" as const),
        this.waitOrAbort(this.limits.lookMs, r.stopAbort.signal).then(
          () => "remote_control_off" as const,
        ),
      ]);
      if (freshRevoked) {
        r.lastTarget = null;
        r.lastTargetSource = null;
        void this.end(r, freshRevoked);
        return;
      }
    }
    if (
      r.apps !== null &&
      source === "local" &&
      (!r.scopeVerified ||
        r.inDisallowedWindow ||
        epochAtReceipt !== r.scopeEpoch)
    ) {
      r.lastTarget = null;
      r.lastTargetSource = null;
      r.outside += 1;
      return;
    }
    r.lastTarget = match;
    r.lastTargetSource = match ? source : null;
    r.lastTargetAt = match ? this.now() : 0;
    this.emit(r, {
      kind: "pointer",
      at: input.at ?? this.at(),
      point,
      button: input.button,
      ...(input.count === 2 ? { count: 2 as const } : {}),
      ...(match ? { target: r.mask.match(match) } : {}),
      ...(crop ? { cropPngBase64: crop } : {}),
    });
  }

  /**
   * Add typed text to what waits to be sent. Text typed while an app off
   * the allow list is in front is dropped here, when it is typed, and so is
   * anything waiting with it: the app in front when it is sent may be
   * another one.
   */
  private async addText(
    r: Recording,
    text: string,
    field: TypedField,
    source: InputSource,
    at?: string,
    epochAtReceipt = r.scopeEpoch,
  ): Promise<void> {
    if (text.length === 0) return;
    if (!(await this.visible(r))) {
      r.pending = null;
      r.lastTarget = null;
      r.lastTargetSource = null;
      return;
    }
    if (
      r.apps !== null &&
      source === "local" &&
      (!r.scopeVerified ||
        r.inDisallowedWindow ||
        epochAtReceipt !== r.scopeEpoch)
    ) {
      r.pending = null;
      r.lastTarget = null;
      r.lastTargetSource = null;
      r.outside += 1;
      return;
    }
    if (r.pending && r.pending.source !== source) {
      await this.flushText(r);
    }
    const pending = r.pending;
    if (pending) {
      pending.text += text;
      pending.since = this.now();
      pending.field = mergeField(pending.field, field);
      if (field !== "plain") pending.secretParts.push(text);
    } else {
      const freshTarget =
        r.lastTarget &&
        r.lastTargetSource === source &&
        this.now() - r.lastTargetAt <= LAST_TARGET_MAX_AGE_MS
          ? r.lastTarget
          : null;
      r.pending = {
        text,
        at: at ?? this.at(),
        since: this.now(),
        target: freshTarget,
        field,
        source,
        secretParts: field !== "plain" ? [text] : [],
      };
    }
    if (r.pending!.text.length >= this.limits.textChars) {
      await this.flushText(r);
    }
  }

  /** Flush the typed text in order with the rest of the recording's input. */
  private queueFlush(r: Recording): Promise<void> {
    r.chain = r.chain.then(() => this.flushText(r)).catch(() => undefined);
    return r.chain;
  }

  /** Send the typed text that is waiting, masked; drop it outside the list. */
  private async flushText(r: Recording): Promise<void> {
    const pending = r.pending;
    if (!pending) return;
    r.pending = null;
    if (!(await this.visible(r))) {
      r.lastTarget = null;
      r.lastTargetSource = null;
      return;
    }
    const masked = r.mask.text(
      pending.text,
      pending.target,
      pending.field,
      pending.secretParts,
    );
    if (masked.masked) r.masked += 1;
    this.emit(r, {
      kind: "text",
      at: pending.at,
      ...(pending.target ? { target: r.mask.match(pending.target) } : {}),
      ...(masked.masked
        ? { masked: true as const }
        : { text: masked.text ?? "" }),
    });
  }

  /** Whether the app in front may be recorded; counts what is not. */
  private async visible(r: Recording): Promise<boolean> {
    const ok = await this.options.safety.appVisible(
      r.apps,
      r.provider,
      AbortSignal.timeout(this.limits.lookMs),
    );
    if (!ok) r.outside += 1;
    return ok;
  }

  /**
   * Verify for a scoped recording that the live OS foreground app is BOTH on
   * the allow list AND matches the app/process reported by a native `window`
   * event (prevents a stale/misattributed recovery report from reopening
   * ingress under a different allowed app, H3).
   */
  private async verifyForegroundMatches(
    r: Recording,
    reportedApp: string,
    reportedProcess: string | undefined,
  ): Promise<boolean> {
    if (r.apps === null) return true;
    let active: DeskAppInfo | null | undefined;
    try {
      active = await this.options.manager.activeApp(
        r.provider,
        AbortSignal.timeout(this.limits.lookMs),
      );
    } catch {
      r.outside += 1;
      return false;
    }
    if (!active || !appAllowed({ apps: r.apps }, active)) {
      r.outside += 1;
      return false;
    }
    const reported = [
      reportedApp,
      ...(reportedProcess ? [reportedProcess] : []),
    ]
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    if (reported.length === 0 || !appAllowed({ apps: reported }, active)) {
      r.outside += 1;
      return false;
    }
    return true;
  }

  /**
   * A `window` event when the app in front is not the one it was. Returns
   * `false` if the live foreground app is outside the recording's allow list
   * so callers abort emitting the associated input (H1).
   */
  private async windowChange(r: Recording): Promise<boolean> {
    let active: DeskAppInfo | null | undefined;
    try {
      active = await this.options.manager.activeApp(
        r.provider,
        AbortSignal.timeout(this.limits.lookMs),
      );
    } catch {
      return r.apps === null;
    }
    if (!active) return r.apps === null;
    if (r.apps !== null && !appAllowed({ apps: r.apps }, active)) {
      r.pending = null;
      r.lastTarget = null;
      r.lastTargetSource = null;
      r.lastApp = null;
      r.lastWindowTitle = null;
      r.outside += 1;
      return false;
    }
    const app = active.bundleId ?? active.name;
    if (r.lastApp !== null && r.lastApp.toLowerCase() === app.toLowerCase()) {
      return true;
    }
    r.lastApp = app;
    r.lastTarget = null;
    r.lastTargetSource = null;
    const title = await this.focusedTitle(r, active.name, active.bundleId);
    r.lastWindowTitle = title;
    this.emit(r, {
      kind: "window",
      at: this.at(),
      window: {
        app: r.mask.scrub(app),
        ...(title ? { title: r.mask.scrub(title) } : {}),
      },
    });
    return true;
  }

  /** The focused window's title, when the provider lists windows. */
  private async focusedTitle(
    r: Recording,
    name: string,
    bundleId: string | undefined,
  ): Promise<string | null> {
    const desk = this.options.manager.capabilitiesOf(r.provider);
    if (!(desk?.actions ?? []).includes("list_windows")) return null;
    const result = await this.options.manager.inspect(
      r.provider,
      r.deskId,
      { type: "list_windows" },
      {
        timeoutMs: this.limits.lookMs,
        ...(r.appScope ? { appScope: r.appScope } : {}),
      },
    );
    const windows = result.ok ? (result.windows ?? []) : [];
    const lower = (s: string | undefined) => s?.trim().toLowerCase();
    const focused = windows.find(
      (w) =>
        w.focused &&
        [lower(w.app), lower(w.processName)].some(
          (n) =>
            n !== undefined && (n === lower(name) || n === lower(bundleId)),
        ),
    );
    return focused?.title.trim() || null;
  }

  /**
   * The element at a point, by the provider's `find`; distinguishes an
   * in-scope empty hit from an app-scope refusal or an unverified lookup
   * failure on scoped recordings (H2).
   */
  private async elementAt(
    provider: string,
    deskId: string,
    point: DeskPoint,
    appScope: DeskAppScope | undefined,
    allowedApps: string[] | null,
    source: InputSource,
    eager = false,
  ): Promise<
    | { status: "match"; match: DeskMatch }
    | { status: "empty" }
    | { status: "refused" }
    | { status: "unverified" }
  > {
    if (!this.findsAtPoints(provider)) {
      // On a scoped recording, native local clicks (or takeover clicks without
      // provider-side appScope enforcement) cannot verify the clicked window
      // owner without `find` at point: fail closed rather than leaking raw
      // click coordinates across non-activating off-list windows (M5).
      if (allowedApps !== null && (source === "local" || !appScope)) {
        return { status: "unverified" };
      }
      return { status: "empty" };
    }
    const result = await this.options.manager.inspect(
      provider,
      deskId,
      { type: "find", target: { by: "point", x: point.x, y: point.y }, max: 1 },
      {
        timeoutMs: this.limits.lookMs,
        ...(appScope ? { appScope } : {}),
        ...(eager ? { eager: true } : {}),
      },
    );
    if (!result.ok) {
      if (result.error?.code === "LOCAL_CONSENT_OFF") {
        return { status: "refused" };
      }
      return allowedApps !== null
        ? { status: "unverified" }
        : { status: "empty" };
    }
    const match = result.matches?.[0];
    if (!match) return { status: "empty" };
    if (allowedApps !== null) {
      const ownerApp = match.window?.app ?? match.selector?.app;
      const ownerProc =
        match.window?.processName ?? match.selector?.window?.processName;
      if (ownerApp === undefined && ownerProc === undefined) {
        // Scoped native clicks require a positively identified owner window
        // or selector app (MEDIUM-4).
        if (source === "local") return { status: "unverified" };
      } else if (
        !appAllowed(
          { apps: allowedApps },
          {
            name: ownerApp ?? ownerProc!,
            ...(ownerProc ? { bundleId: ownerProc } : {}),
          },
        )
      ) {
        return { status: "refused" };
      }
    }
    return { status: "match", match };
  }

  /** Whether the provider can say which element is at a point. */
  private findsAtPoints(provider: string): boolean {
    const desk = this.options.manager.capabilitiesOf(provider);
    return (
      (desk?.actions ?? []).includes("find") &&
      (desk?.targetKinds ?? []).includes("point")
    );
  }

  /**
   * A PNG crop of at most 64 by 64 pixels around a point, base64, from a
   * screenshot the provider masked itself and did not say it could not mask
   * (DR10). Null on any other desk, or when anything fails.
   */
  private async cropAt(
    provider: string,
    deskId: string,
    center: DeskPoint,
    appScope: DeskAppScope | undefined,
    signal?: AbortSignal,
  ): Promise<string | null> {
    if (!this.masksScreenshots(provider)) return null;
    if (signal?.aborted) return null;
    let shot: DeskActResult;
    try {
      shot = await this.options.manager.inspect(
        provider,
        deskId,
        { type: "screenshot" },
        {
          timeoutMs: this.limits.lookMs,
          ...(appScope ? { appScope } : {}),
          ...(signal ? { signal } : {}),
        },
      );
    } catch {
      return null;
    }
    // A self-masking desk adds a text when it could not mask.
    if (!shot.ok || !shot.screenshotPng || shot.text) return null;
    try {
      const raster = decodePng(shot.screenshotPng, SCREEN_PNG_LIMITS);
      const box = boxAround(raster, center, this.limits.cropPixels);
      if (!box) return null;
      return Buffer.from(encodePng(cropRaster(raster, box))).toString("base64");
    } catch {
      return null;
    }
  }

  private at(): string {
    return new Date(this.now()).toISOString();
  }

  /** Rate-limit, number and send one event; keep it while the bridge is down. */
  private emit(r: Recording, event: RecordEvent): void {
    if (r.ended) return;
    const now = this.now();
    r.tokens = Math.min(
      this.limits.eventsPerSecond,
      r.tokens + ((now - r.refilledAt) / 1_000) * this.limits.eventsPerSecond,
    );
    r.refilledAt = now;
    if (r.tokens < 1) {
      r.dropped += 1;
      return;
    }
    r.tokens -= 1;
    const fitted = this.fit(r, event);
    if (!fitted) {
      r.dropped += 1;
      return;
    }
    r.seq += 1;
    const envelope: RecordEnvelope = {
      recordingId: r.id,
      seq: r.seq,
      event: fitted.event,
    };
    r.queue.push({ envelope, bytes: fitted.bytes });
    r.queueBytes += fitted.bytes;
    while (
      r.queue.length > this.limits.queueEvents ||
      r.queueBytes > this.limits.queueBytes
    ) {
      const lost = r.queue.shift()!;
      r.queueBytes -= lost.bytes;
      r.dropped += 1;
    }
    if (!r.holdDrain) this.drain(r);
  }

  /** The event within the size cap: without its crop, then its selector. */
  private fit(
    r: Recording,
    event: RecordEvent,
  ): { event: RecordEvent; bytes: number } | null {
    const size = (e: RecordEvent) =>
      bytesOf({ recordingId: r.id, seq: r.seq + 1, event: e });
    let out = event;
    if (size(out) <= this.limits.eventBytes)
      return { event: out, bytes: size(out) };
    if (out.kind === "pointer" && out.cropPngBase64 !== undefined) {
      const smaller = { ...out };
      delete smaller.cropPngBase64;
      out = smaller;
      if (size(out) <= this.limits.eventBytes)
        return { event: out, bytes: size(out) };
    }
    if (
      (out.kind === "pointer" || out.kind === "text") &&
      out.target?.selector
    ) {
      const target = { ...out.target };
      delete target.selector;
      out = { ...out, target };
      if (size(out) <= this.limits.eventBytes)
        return { event: out, bytes: size(out) };
    }
    return null;
  }

  /** Send what waits, in order, until the bridge says it is closed or authorization ends. */
  private drain(r: Recording): void {
    // Enforce the graceful-stop publish hold inside drain() itself so an
    // in-flight tick can never flush queued events before final async
    // authorization succeeds (M1).
    if (r.holdDrain) return;
    const bridge = this.options.bridge();
    if (!bridge) return;
    while (r.queue.length > 0) {
      if (
        this.stopped ||
        this.options.manager.backendInstanceOf(r.provider) !== r.backend
      ) {
        r.dropped += r.queue.length;
        r.queue = [];
        r.queueBytes = 0;
        if (!r.ended) void this.end(r, "plugin_stopped");
        return;
      }
      if (this.now() >= r.deadline) {
        r.dropped += r.queue.length;
        r.queue = [];
        r.queueBytes = 0;
        if (!r.ended) void this.end(r, "time_limit");
        return;
      }
      const revoked = this.options.safety.watchEndedSync(
        r.requester,
        r.revision,
      );
      if (revoked) {
        r.dropped += r.queue.length;
        r.queue = [];
        r.queueBytes = 0;
        if (!r.ended) void this.end(r, revoked);
        return;
      }
      const next = r.queue[0]!;
      let answer: "sent" | "closed";
      try {
        answer = bridge.publishRecordEvent(next.envelope);
      } catch (err) {
        // The agent refused this event's shape: it would never go; drop it.
        this.options.log?.warn(
          `desk recorder event refused by the agent: ${err instanceof Error ? err.message : String(err)}`,
        );
        r.queue.shift();
        r.queueBytes -= next.bytes;
        r.dropped += 1;
        continue;
      }
      if (answer === "closed") return;
      r.queue.shift();
      r.queueBytes -= next.bytes;
      r.sent += 1;
    }
  }

  /** Every 250 ms: may the recording go on; send idle text and what waits. */
  private async tick(r: Recording): Promise<void> {
    if (r.ended || !r.accepting) return;
    // Run synchronous deadline, backend-identity, and revocation checks BEFORE
    // the single-flight `ticking` guard so a stalled async config refresh can
    // never keep a recording alive past its deadline or revocation (M2).
    if (this.options.manager.backendInstanceOf(r.provider) !== r.backend) {
      void this.end(r, "plugin_stopped");
      return;
    }
    if (this.now() >= r.deadline) {
      void this.end(r, "time_limit");
      return;
    }
    const syncStop = this.options.safety.watchEndedSync(
      r.requester,
      r.revision,
    );
    if (syncStop) {
      void this.end(r, syncStop);
      return;
    }
    if (r.ticking) return;
    r.ticking = true;
    try {
      const reason = await Promise.race([
        this.options.safety
          .watchEnded(r.requester, r.revision)
          .catch(() => "kill_switch" as const),
        this.waitOrAbort(this.limits.lookMs, r.stopAbort.signal).then(
          () => "remote_control_off" as const,
        ),
      ]);
      if (r.ended || !r.accepting) return;
      if (reason) {
        await this.end(r, reason);
        return;
      }
      if (this.now() >= r.deadline) {
        await this.end(r, "time_limit");
        return;
      }
      if (r.pending && this.now() - r.pending.since >= this.limits.textIdleMs) {
        await this.queueFlush(r);
      }
      this.drain(r);
    } finally {
      r.ticking = false;
    }
  }

  /**
   * Synchronously detach ingress, timers, native input hooks, taps, and this
   * recording's indicator while keeping `r.killUnsub` active until `finish()`
   * completes (Finding #1 / Finding #5 / Finding #8).
   */
  private detachInput(r: Recording): void {
    r.accepting = false;
    if (r.timer) clearInterval(r.timer);
    r.timer = null;
    if (r.deadlineTimer) clearTimeout(r.deadlineTimer);
    r.deadlineTimer = null;
    for (const stop of r.unsubscribe.splice(0)) {
      try {
        stop();
      } catch {
        // Ignore individual unsubscribe failures so remaining cleanups run.
      }
    }
    if (!r.indicatorCleared) {
      r.indicatorCleared = true;
      this.options.manager.showRecording(r.provider, null, r.backend, r.id);
    }
    if (this.recording === r) {
      this.recording = null;
      if (!r.ended) this.flushing.add(r);
    }
    this.syncTap();
  }

  /** Wait up to `ms`, settling immediately if `signal` aborts. */
  private waitOrAbort(ms: number, signal: AbortSignal): Promise<void> {
    if (signal.aborted) return Promise.resolve();
    return new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      const onAbort = () => {
        clearTimeout(timer);
        resolve();
      };
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  /** End a recording once; a hard stop immediately preempts any in-flight graceful stop. */
  private end(
    r: Recording,
    reason: RecordingEndReason,
  ): Promise<RecordingSummary> {
    if (r.ending && reason !== "stopped") {
      // Preempt an in-flight graceful stop immediately on kill/revoke/disposal (Finding #5/#8).
      r.closing = true;
      r.ended = true;
      r.pending = null;
      r.dropped += r.queue.length;
      r.queue = [];
      r.queueBytes = 0;
      r.stopAbort.abort();
      this.detachInput(r);
      return r.ending;
    }
    r.ending ??= this.finish(r, reason);
    return r.ending;
  }

  private async finish(
    r: Recording,
    reason: RecordingEndReason,
  ): Promise<RecordingSummary> {
    // Detach ingress, native hook, and indicator SYNCHRONOUSLY at the cutoff
    // so a slow foreground lookup can never delay hook/indicator cleanup (Finding #8).
    const snapshotChain = r.chain;
    if (reason === "stopped") {
      // Defer bridge publishing during graceful stop until the final async
      // authorization check confirms remote control and consent are still on.
      r.holdDrain = true;
    }
    this.detachInput(r);
    if (reason !== "stopped") {
      r.closing = true;
      r.stopAbort.abort();
    }
    try {
      try {
        if (reason === "stopped") {
          // Keep only the snapshot accepted before the cutoff, bounded by lookMs
          // and interruptible immediately by a hard stop.
          await Promise.race([
            snapshotChain.catch(() => undefined),
            this.waitOrAbort(this.limits.lookMs, r.stopAbort.signal),
          ]);
        }
        r.closing = true;
        if (
          reason === "stopped" &&
          !r.stopAbort.signal.aborted &&
          !this.stopped &&
          this.now() < r.deadline &&
          this.options.safety.watchEndedSync(r.requester, r.revision) === null
        ) {
          await Promise.race([
            this.flushText(r).catch(() => undefined),
            this.waitOrAbort(this.limits.lookMs, r.stopAbort.signal),
          ]);
        }
        if (
          reason === "stopped" &&
          !r.stopAbort.signal.aborted &&
          !this.stopped &&
          this.now() < r.deadline
        ) {
          // Refresh async remote-control master switch before final drain (Finding #7/#8).
          const asyncStop = await Promise.race([
            this.options.safety
              .watchEnded(r.requester, r.revision)
              .catch(() => "kill_switch" as const),
            this.waitOrAbort(this.limits.lookMs, r.stopAbort.signal).then(
              () => "kill_switch" as const,
            ),
          ]);
          if (asyncStop !== null) {
            r.stopAbort.abort();
          }
        }
      } finally {
        r.closing = true;
        r.ended = true;
        r.pending = null;
        this.detachInput(r);
      }
      // Only release holdDrain and drain remaining queued envelopes on graceful
      // stop while still authorized and within deadline; hard stops discard
      // unsent data (Finding #7/#8 / M1).
      if (
        reason === "stopped" &&
        !r.stopAbort.signal.aborted &&
        !this.stopped &&
        this.now() < r.deadline &&
        this.options.safety.watchEndedSync(r.requester, r.revision) === null
      ) {
        r.holdDrain = false;
        this.drain(r);
      }
      r.holdDrain = true;
      // What the bridge never took is lost with the recording.
      r.dropped += r.queue.length;
      r.queue = [];
      r.queueBytes = 0;
      const summary: RecordingSummary = {
        recordingId: r.id,
        reason,
        startedAt: r.startedAt,
        stoppedAt: this.at(),
        events: r.sent,
        dropped: r.dropped,
        masked: r.masked,
        outside: r.outside,
      };
      this.recordEnded(summary);
      this.options.manager.audit("desk.record.stopped", {
        ...r.audit,
        provider: r.provider,
        recordingId: r.id,
        reason,
        events: summary.events,
        dropped: summary.dropped,
        masked: summary.masked,
        outside: summary.outside,
      });
      this.options.log?.info(
        `desk recording ${r.id} ended (${reason}): ${summary.events} events, ${summary.dropped} dropped`,
      );
      return summary;
    } finally {
      r.killUnsub?.();
      r.killUnsub = null;
      this.flushing.delete(r);
      this.detachInput(r);
      if (!this.isActive()) this.options.onIdle?.();
    }
  }

  // Picking -------------------------------------------------------------------

  /** `desk.pick`. A refusal of a valid request is an answer. */
  async pickElement(
    payload: unknown,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    if (!isRecord(payload)) throw bad("body must be a JSON object");
    const requester = parseRequester(payload);
    const lease = parseLease(payload);
    const mode = payload["mode"] ?? "click";
    if (mode !== "click" && mode !== "point")
      throw bad("mode must be click or point");
    let named: DeskPoint | null = null;
    if (mode === "point") {
      const { x, y } = payload;
      if (
        typeof x !== "number" ||
        typeof y !== "number" ||
        !Number.isInteger(x) ||
        !Number.isInteger(y) ||
        x < 0 ||
        y < 0 ||
        x > 100_000 ||
        y > 100_000
      ) {
        throw bad("point mode needs whole-number screen coordinates x and y");
      }
      named = { x, y };
    }
    const timeout = payload["timeoutMs"];
    if (
      timeout !== undefined &&
      (typeof timeout !== "number" || !Number.isInteger(timeout))
    ) {
      throw bad("timeoutMs must be a whole number of milliseconds");
    }
    const waitMs = Math.min(
      Math.max(timeout ?? this.limits.pickMs, this.limits.pickMinMs),
      this.limits.pickMaxMs,
    );

    if (this.picking) {
      return refuse(
        "DESK_UNAVAILABLE",
        "the person is already picking an element",
      );
    }
    if (this.stopped)
      return refuse("DESK_OFFLINE", "the desk plugin is stopping");
    this.picking = true;
    // Register operation abort controller BEFORE the first await so plugin
    // disposal or kill aborts admission as well as post-wait phases (M10).
    const opController = new AbortController();
    this.pickAbort = opController;
    const killSignal = this.options.manager.killSignal();
    const deadlineAt = this.now() + waitMs;
    const deadline = AbortSignal.timeout(waitMs);
    const opSignal = AbortSignal.any([
      deadline,
      killSignal,
      opController.signal,
      ...(signal ? [signal] : []),
    ]);
    const raceBudget = async <T>(
      promise: Promise<T>,
    ): Promise<{ ok: true; value: T } | { ok: false }> => {
      const remaining = Math.max(0, deadlineAt - this.now());
      if (remaining === 0 || opSignal.aborted) return { ok: false };
      return Promise.race([
        promise.then((value) => ({ ok: true as const, value })),
        this.waitOrAbort(remaining, opSignal).then(() => ({
          ok: false as const,
        })),
      ]);
    };
    const abortRefusal = (): RecorderRefusal => {
      if (killSignal.aborted || this.options.manager.killSwitchEngaged) {
        return refuse("KILL_SWITCH", "the kill switch is engaged");
      }
      if (this.stopped) {
        return refuse("DESK_OFFLINE", "the desk plugin is stopping");
      }
      return refuse(
        "TIMEOUT",
        signal?.aborted
          ? "the pick was cancelled"
          : "the pick timed out before finishing",
      );
    };
    try {
      const permitRace = await raceBudget(
        this.options.safety.permitWatch(
          requester,
          lease.provider,
          lease.token !== null
            ? { deskId: lease.deskId, fencingToken: lease.token }
            : undefined,
        ),
      );
      if (!permitRace.ok) return abortRefusal();
      const permit = permitRace.value;
      if (!permit.ok) return refuse(permit.code, permit.message);
      if (
        killSignal.aborted ||
        this.options.manager.killSwitchEngaged ||
        this.stopped ||
        opSignal.aborted ||
        this.now() >= deadlineAt
      ) {
        return abortRefusal();
      }
      const provider = permit.provider;
      const staleRace = await raceBudget(this.staleLease(provider, lease));
      if (!staleRace.ok) return abortRefusal();
      const stale = staleRace.value;
      if (stale) return stale;
      if (
        killSignal.aborted ||
        this.options.manager.killSwitchEngaged ||
        this.stopped ||
        opSignal.aborted ||
        this.now() >= deadlineAt
      ) {
        return abortRefusal();
      }
      if (!this.findsAtPoints(provider)) {
        return refuse(
          "UNSUPPORTED_ON_DESK",
          `the desk '${provider}' cannot tell which element is at a point`,
        );
      }
      // Recheck consent synchronously right before arming native or live-view
      // click interception so revoked consent never swallows a click (MEDIUM-3).
      const preArmStop = this.options.safety.watchEndedSync(
        requester,
        permit.revision,
      );
      if (preArmStop) {
        if (preArmStop === "kill_switch") {
          return refuse("KILL_SWITCH", "the kill switch is engaged");
        }
        return refuse("LOCAL_CONSENT_OFF", `the pick ended: ${preArmStop}`);
      }
      let point: DeskPoint | null = named;
      if (point === null) {
        const syncCheck = () =>
          this.options.safety.watchEndedSync(requester, permit.revision);
        const waited = await this.waitForPoint(
          provider,
          lease.deskId,
          Math.max(1, deadlineAt - this.now()),
          opSignal,
          syncCheck,
          async (watchSignal) => {
            const syncReason = syncCheck();
            if (syncReason) return syncReason;
            return Promise.race([
              this.options.safety
                .watchEnded(requester, permit.revision)
                .catch(() => "kill_switch" as const),
              this.waitOrAbort(this.limits.lookMs, watchSignal).then(
                () => null,
              ),
            ]);
          },
        );
        if (waited.revoked) {
          if (waited.revoked === "kill_switch") {
            return refuse("KILL_SWITCH", "the kill switch is engaged");
          }
          return refuse(
            "LOCAL_CONSENT_OFF",
            `the pick ended: ${waited.revoked}`,
          );
        }
        point = waited.point;
      }
      if (!point) {
        if (killSignal.aborted || this.options.manager.killSwitchEngaged) {
          return refuse("KILL_SWITCH", "the kill switch is engaged");
        }
        if (this.stopped) {
          return refuse("DESK_OFFLINE", "the desk plugin is stopping");
        }
        return refuse(
          "TIMEOUT",
          signal?.aborted
            ? "the pick was cancelled"
            : "nobody pointed at an element in time",
        );
      }
      // The point is checked again: the approval may have changed meanwhile.
      const preFindRemainingMs = Math.max(0, deadlineAt - this.now());
      const still =
        preFindRemainingMs === 0 || opSignal.aborted
          ? ("timeout" as const)
          : await Promise.race([
              this.options.safety
                .watchEnded(requester, permit.revision)
                .catch(() => "kill_switch" as const),
              this.waitOrAbort(
                Math.min(this.limits.lookMs, preFindRemainingMs),
                opSignal,
              ).then(() => "timeout" as const),
            ]);
      if (killSignal.aborted || this.options.manager.killSwitchEngaged) {
        return refuse("KILL_SWITCH", "the kill switch is engaged");
      }
      if (this.stopped) {
        return refuse("DESK_OFFLINE", "the desk plugin is stopping");
      }
      if (
        still === "timeout" ||
        this.now() >= deadlineAt ||
        deadline.aborted ||
        signal?.aborted ||
        opSignal.aborted
      ) {
        return refuse(
          "TIMEOUT",
          signal?.aborted
            ? "the pick was cancelled"
            : "the pick timed out before finishing",
        );
      }
      if (still) {
        if (still === "kill_switch") {
          return refuse("KILL_SWITCH", "the kill switch is engaged");
        }
        return refuse("LOCAL_CONSENT_OFF", `the pick ended: ${still}`);
      }
      // The provider holds the app scope for the find below: a point in an
      // app off the list is refused there (safety.permitWatch).
      const found = await this.options.manager.inspect(
        provider,
        lease.deskId,
        {
          type: "find",
          target: { by: "point", x: point.x, y: point.y },
          max: 1,
        },
        {
          timeoutMs: this.limits.lookMs,
          signal: opSignal,
          ...(permit.appScope ? { appScope: permit.appScope } : {}),
        },
      );
      if (!found.ok) {
        if (killSignal.aborted || this.options.manager.killSwitchEngaged) {
          return refuse("KILL_SWITCH", "the kill switch is engaged");
        }
        if (this.stopped) {
          return refuse("DESK_OFFLINE", "the desk plugin is stopping");
        }
        return refuse(
          found.error?.code ?? "DESK_OFFLINE",
          found.error?.message ?? "find failed",
        );
      }
      const match = found.matches?.[0];
      if (!match) {
        return refuse("TARGET_NOT_FOUND", "no element at that point", {
          matches: 0,
        });
      }
      await this.highlight(
        provider,
        lease.deskId,
        match,
        permit.appScope,
        opSignal,
      );
      const mask = new RecordingMask({
        scrubText: (text) => this.options.scrubber?.()?.scrubText(text) ?? text,
      });
      const answer: Record<string, unknown> = {
        ok: true,
        provenance: "UNTRUSTED",
        match: mask.match(match),
        point,
      };
      const crop = await this.cropAt(
        provider,
        lease.deskId,
        centerOf(match.bounds),
        permit.appScope,
        opSignal,
      );
      if (
        crop &&
        bytesOf({ ...answer, cropPngBase64: crop }) <= this.limits.pickBytes
      ) {
        answer["cropPngBase64"] = crop;
      }
      // Final authorization & cancellation gate: bound async refresh by the
      // remaining pick budget and `opSignal`, then synchronously recheck kill,
      // disposal, deadline/clock, and approval revision before returning (Finding #6/#7).
      const remainingMs = Math.max(0, deadlineAt - this.now());
      const finalCheck =
        remainingMs === 0 ||
        deadline.aborted ||
        signal?.aborted ||
        opSignal.aborted
          ? ("timeout" as const)
          : await Promise.race([
              this.options.safety
                .watchEnded(requester, permit.revision)
                .catch(() => "kill_switch" as const),
              this.waitOrAbort(
                Math.min(this.limits.lookMs, remainingMs),
                opSignal,
              ).then(() => "timeout" as const),
            ]);
      if (killSignal.aborted || this.options.manager.killSwitchEngaged) {
        return refuse("KILL_SWITCH", "the kill switch is engaged");
      }
      if (this.stopped) {
        return refuse("DESK_OFFLINE", "the desk plugin is stopping");
      }
      if (
        finalCheck === "timeout" ||
        this.now() >= deadlineAt ||
        deadline.aborted ||
        signal?.aborted ||
        opSignal.aborted
      ) {
        return refuse(
          "TIMEOUT",
          signal?.aborted
            ? "the pick was cancelled"
            : "the pick timed out before finishing",
        );
      }
      if (finalCheck) {
        if (finalCheck === "kill_switch") {
          return refuse("KILL_SWITCH", "the kill switch is engaged");
        }
        return refuse("LOCAL_CONSENT_OFF", `the pick ended: ${finalCheck}`);
      }
      const syncStill = this.options.safety.watchEndedSync(
        requester,
        permit.revision,
      );
      if (syncStill) {
        if (syncStill === "kill_switch") {
          return refuse("KILL_SWITCH", "the kill switch is engaged");
        }
        return refuse("LOCAL_CONSENT_OFF", `the pick ended: ${syncStill}`);
      }
      this.options.manager.audit("desk.pick", {
        ...permit.audit,
        provider,
        mode: String(mode),
        ok: true,
      });
      return answer;
    } finally {
      opController.abort();
      if (this.pickAbort === opController) this.pickAbort = null;
      this.picking = false;
      if (!this.isActive()) this.options.onIdle?.();
    }
  }

  /** Outline the picked element; a desk that cannot is fine. */
  private async highlight(
    provider: string,
    deskId: string,
    match: DeskMatch,
    appScope: DeskAppScope | undefined,
    signal?: AbortSignal,
  ): Promise<void> {
    if (signal?.aborted) return;
    const desk = this.options.manager.capabilitiesOf(provider);
    if (!(desk?.actions ?? []).includes("highlight")) return;
    await this.options.manager
      .inspect(
        provider,
        deskId,
        {
          type: "highlight",
          target: { by: "ref", ref: match.ref },
          durationMs: this.limits.highlightMs,
        },
        {
          timeoutMs: this.limits.lookMs,
          ...(appScope ? { appScope } : {}),
          ...(signal ? { signal } : {}),
        },
      )
      .catch(() => undefined);
  }

  /**
   * The next point the person picks: when the provider implements `pickPoint`,
   * race native local click interception alongside live-view takeover click
   * interception so either source wins and aborts the other cleanly; otherwise
   * wait for the next live-view takeover click (swallowed so it never reaches
   * the app).
   */
  private async waitForPoint(
    provider: string,
    deskId: string,
    timeoutMs: number,
    signal: AbortSignal,
    syncCheck: () =>
      "kill_switch" | "remote_control_off" | "consent_revoked" | "busy" | null,
    checkWatch: (
      watchSignal: AbortSignal,
    ) => Promise<
      "kill_switch" | "remote_control_off" | "consent_revoked" | "busy" | null
    >,
  ): Promise<{
    point: DeskPoint | null;
    revoked?: "kill_switch" | "remote_control_off" | "consent_revoked" | "busy";
  }> {
    const initialRevoked = syncCheck();
    if (initialRevoked) return { point: null, revoked: initialRevoked };
    if (signal.aborted) return { point: null };
    const race = new AbortController();
    const combined = AbortSignal.any([signal, race.signal]);
    let watchTimer: ReturnType<typeof setInterval> | null = null;
    let checking = false;
    try {
      return await new Promise<{
        point: DeskPoint | null;
        revoked?:
          "kill_switch" | "remote_control_off" | "consent_revoked" | "busy";
      }>((resolve) => {
        let settled = false;
        const finish = (
          point: DeskPoint | null,
          revoked?:
            "kill_switch" | "remote_control_off" | "consent_revoked" | "busy",
        ) => {
          if (settled) return;
          settled = true;
          if (watchTimer) clearInterval(watchTimer);
          watchTimer = null;
          race.abort();
          resolve(revoked ? { point: null, revoked } : { point });
        };
        // Poll consent/remote-control/busy while armed; run the synchronous
        // revocation check BEFORE the single-flight guard so a stalled async
        // refresh never delays disarming on revocation (M3 / MEDIUM-3).
        watchTimer = setInterval(() => {
          if (settled) return;
          const syncRevoked = syncCheck();
          if (syncRevoked) {
            finish(null, syncRevoked);
            return;
          }
          if (checking) return;
          checking = true;
          void checkWatch(combined)
            .then((revoked) => {
              if (revoked) finish(null, revoked);
            })
            .finally(() => {
              checking = false;
            });
        }, this.limits.tickMs);
        const takeoverPromise = this.waitForTakeoverClick(
          provider,
          deskId,
          combined,
          () => syncCheck() === null,
          () => {
            const revoked = syncCheck();
            if (revoked) finish(null, revoked);
          },
        );
        void takeoverPromise.then((point) => {
          if (point !== null) finish(point);
          else if (combined.aborted) finish(null);
        });
        if (!this.options.manager.picksPoints(provider)) {
          return;
        }
        void this.options.manager
          .pickPointDetailed(provider, { timeoutMs, signal: combined })
          .then((outcome) => {
            if (outcome.status === "point") {
              finish(outcome.point);
              return;
            }
            if (outcome.status === "cancelled") {
              // Explicit local cancellation or timeout ends the pick at once.
              finish(null);
              return;
            }
            // Malformed native result or thrown hook: keep live-view takeover
            // click fallback armed until clicked or the operation times out (M9).
            if (combined.aborted) finish(null);
          });
      });
    } finally {
      if (watchTimer) clearInterval(watchTimer);
      race.abort();
    }
  }

  /** Wait for the next takeover click on the live view, swallowed before the app sees it. */
  private waitForTakeoverClick(
    provider: string,
    deskId: string,
    signal: AbortSignal,
    isValid: () => boolean,
    onRevoked: () => void,
  ): Promise<DeskPoint | null> {
    return new Promise<DeskPoint | null>((resolve) => {
      const id = this.nextPickId++;
      const done = (point: DeskPoint | null) => {
        if (this.pick !== entry) return;
        this.pick = null;
        signal.removeEventListener("abort", onAbort);
        this.syncTap();
        resolve(point);
      };
      const onAbort = () => done(null);
      const entry: Pick = {
        id,
        provider,
        deskId,
        isValid,
        onRevoked,
        resolve: done,
      };
      this.pick = entry;
      this.syncTap();
      if (signal.aborted) done(null);
      else signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  /** Snapshot active pick id at input receipt before async preflight (M9 / MEDIUM-3). */
  private capturePickId(
    provider: string | undefined,
    action: DeskAction,
    deskId: string,
  ): number | null {
    const pick = this.pick;
    if (!pick || pick.deskId !== deskId) return null;
    if (provider !== undefined && pick.provider !== provider) return null;
    if (action.type !== "click" || action.target.by !== "point") return null;
    if (!pick.isValid()) {
      pick.onRevoked();
      return null;
    }
    return pick.id;
  }

  /** The picker takes the next takeover click on its desk session. */
  private intercept(
    provider: string,
    action: DeskAction,
    deskId: string,
    armedPickId?: number | null,
  ): boolean {
    if (action.type !== "click" || action.target.by !== "point") return false;
    const pick = this.pick;
    // When pick intent was captured at ingress/receipt, bind strictly to its
    // original pick generation so a stale click never satisfies a newer pick
    // AND is still swallowed if its original pick already settled (Finding #5).
    if (armedPickId !== undefined && armedPickId !== null) {
      if (
        pick &&
        pick.id === armedPickId &&
        pick.provider === provider &&
        pick.deskId === deskId
      ) {
        pick.resolve({ x: action.target.x, y: action.target.y });
        return true;
      }
      return true;
    }
    if (pick && pick.provider === provider && pick.deskId === deskId) {
      if (!pick.isValid()) {
        pick.onRevoked();
        return false;
      }
      pick.resolve({ x: action.target.x, y: action.target.y });
      return true;
    }
    return false;
  }
}
