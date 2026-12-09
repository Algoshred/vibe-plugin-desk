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
  type DeskBounds,
  type DeskMatch,
  type DeskProviderRecordInput,
  type DeskRecordingState,
  parseDeskProviderRecordInput,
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
}

interface Recording {
  id: string;
  requester: DeskRequester;
  holderKey: string;
  provider: string;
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
  lastApp: string | null;
  lastWindowTitle: string | null;
  inFlightTakeover: Array<{ fp: string }>;
  queue: Array<{ envelope: RecordEnvelope; bytes: number }>;
  queueBytes: number;
  mask: RecordingMask;
  unsubscribe: Array<() => void>;
  timer: ReturnType<typeof setInterval> | null;
  ticking: boolean;
  /** Set once the recording starts to end: no new input is captured. */
  closing: boolean;
  ending: Promise<RecordingSummary> | null;
  ended: boolean;
}

interface Pick {
  provider: string;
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
 * A key event the person made: the key names, `{ text }` when the key types
 * one character instead (Shift applied), or null when nothing is valid.
 */
function keysOf(
  keys: readonly string[],
  limits: RecorderLimits,
): string[] | { text: string } | null {
  const names = keys
    .filter((k) => typeof k === "string" && KEY_NAME.test(k))
    .slice(0, limits.keys)
    .map((k) => k.slice(0, limits.keyChars));
  if (names.length === 0) return null;
  const shortcut = names.some((k) => MODIFIERS.has(k.toLowerCase()));
  // A single printable character, with Shift at most, types text: it is
  // never sent as a key name, or a password would leave one key at a time.
  const printable = names.filter((k) => k.toLowerCase() !== "shift");
  const char = printable[0];
  if (!shortcut && printable.length === 1 && [...char!].length === 1) {
    const shifted = printable.length !== names.length;
    return { text: shifted ? char!.toUpperCase() : char! };
  }
  return names;
}

function takeoverFingerprint(action: DeskAction): string | null {
  switch (action.type) {
    case "click":
      if (action.target.by !== "point") return null;
      return `pointer:${Math.round(action.target.x)}:${Math.round(action.target.y)}:${action.button === "right" ? "right" : "left"}:${action.count === 2 ? 2 : 1}`;
    case "type":
      return `text:${action.text}`;
    case "key":
      return `key:${action.keys.map((k) => k.toLowerCase()).join("+")}`;
    default:
      return null;
  }
}

function recordInputFingerprint(input: DeskProviderRecordInput): string | null {
  switch (input.kind) {
    case "pointer":
      return `pointer:${Math.round(input.x)}:${Math.round(input.y)}:${input.button}:${input.count === 2 ? 2 : 1}`;
    case "text":
      return `text:${input.text}`;
    case "key":
      return `key:${input.keys.map((k) => k.toLowerCase()).join("+")}`;
    case "window":
      return null;
  }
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
  private readonly ended = new Map<string, RecordingSummary>();
  private pick: Pick | null = null;
  private pickAbort: AbortController | null = null;
  private picking = false;
  private untap: (() => void) | null = null;
  private stopped = false;

  constructor(private readonly options: DeskRecorderOptions) {
    this.limits = { ...RECORDER_LIMITS, ...options.limits };
    this.now = options.now ?? Date.now;
  }

  /** True while a recording or element pick is active or flushing events. */
  isActive(): boolean {
    return this.recording !== null || this.picking;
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

  /** Whether a provider's desk can be recorded through this agent. */
  canRecord(provider: string): boolean {
    const { manager } = this.options;
    if (!this.options.bridge()) return false;
    if (manager.recordsInput(provider)) return true;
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
    const permit = await this.options.safety.permitWatch(
      requester,
      lease.provider,
      lease.token !== null
        ? { deskId: lease.deskId, fencingToken: lease.token }
        : undefined,
    );
    if (!permit.ok) return refuse(permit.code, permit.message);
    const provider = permit.provider;
    const stale = await this.staleLease(provider, lease);
    if (stale) return stale;
    if (!this.canRecord(provider)) {
      return refuse(
        "UNSUPPORTED_ON_DESK",
        `the desk '${provider}' cannot be recorded`,
      );
    }
    // Checked again after the awaits: two starts must not both win, and a
    // repeat of the start that won gets its answer.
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

    const now = this.now();
    const sources: InputSource[] = [];
    const desk = this.options.manager.capabilitiesOf(provider);
    if ((desk?.actions ?? []).includes("screenshot")) sources.push("takeover");
    if (this.options.manager.recordsInput(provider)) sources.push("local");
    const recording: Recording = {
      id: recordingId,
      requester,
      holderKey: holderKey(requester),
      provider,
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
      lastApp: null,
      lastWindowTitle: null,
      inFlightTakeover: [],
      queue: [],
      queueBytes: 0,
      mask: new RecordingMask({
        scrubText: (text) => this.options.scrubber?.()?.scrubText(text) ?? text,
      }),
      unsubscribe: [],
      timer: null,
      ticking: false,
      closing: false,
      ending: null,
      ended: false,
    };
    if (sources.includes("local")) {
      let stop: (() => void) | null;
      try {
        stop = this.options.manager.watchRecordInput(provider, (input) =>
          this.takeLocal(recording, input),
        );
      } catch (err) {
        return refuse(
          "DESK_UNAVAILABLE",
          `the desk could not start watching the person's input: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      if (stop) recording.unsubscribe.push(stop);
    }
    this.recording = recording;
    this.syncTap();
    const killSignal = this.options.manager.killSignal();
    const onKill = () => void this.end(recording, "kill_switch");
    if (killSignal.aborted) {
      await this.end(recording, "kill_switch");
      return refuse("KILL_SWITCH", "the kill switch is engaged");
    }
    this.options.manager.showRecording(
      provider,
      recordingIndicatorState(recording),
    );
    killSignal.addEventListener("abort", onKill, { once: true });
    recording.unsubscribe.push(() =>
      killSignal.removeEventListener("abort", onKill),
    );
    recording.timer = setInterval(
      () => void this.tick(recording),
      this.limits.tickMs,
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
    const running = this.recording;
    if (running && running.id === recordingId) {
      if (named && holderKey(named) !== running.holderKey) {
        return refuse(
          "LOCAL_CONSENT_OFF",
          "this recording belongs to another requester",
        );
      }
      const summary = await this.end(running, "stopped");
      return { ok: true, provenance: "UNTRUSTED", ...summary };
    }
    const summary = this.ended.get(recordingId);
    if (summary) return { ok: true, provenance: "UNTRUSTED", ...summary };
    return refuse("TARGET_NOT_FOUND", "no such recording on this machine");
  }

  /** The plugin stops: end the recording and any pick now. */
  stopAll(): void {
    this.stopped = true;
    if (this.recording) void this.end(this.recording, "plugin_stopped");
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
        intercept: (provider, action) => this.intercept(provider, action),
        beforeApply: (provider, action) => this.beforeApply(provider, action),
        applied: (provider, action) => this.applied(provider, action),
      });
    } else if (!wanted && this.untap) {
      this.untap();
      this.untap = null;
    }
  }

  /** Track an in-flight takeover action to deduplicate synthetic native echoes. */
  private beforeApply(
    provider: string,
    action: DeskAction,
  ): (() => void) | void {
    const r = this.recording;
    if (
      !r ||
      r.ended ||
      r.closing ||
      r.provider !== provider ||
      !r.sources.includes("takeover") ||
      !r.sources.includes("local")
    ) {
      return;
    }
    const fp = takeoverFingerprint(action);
    if (!fp) return;
    const entry = { fp };
    r.inFlightTakeover.push(entry);
    return () => {
      const idx = r.inFlightTakeover.indexOf(entry);
      if (idx >= 0) r.inFlightTakeover.splice(idx, 1);
    };
  }

  /** Validate and deduplicate a native local user input event from `onRecordInput`. */
  private takeLocal(r: Recording, rawInput: unknown): void {
    if (r.ended || r.closing) return;
    const parsed = parseDeskProviderRecordInput(rawInput);
    if (!parsed.ok) {
      r.dropped += 1;
      this.options.log?.warn(
        `desk recorder dropped malformed local input: ${parsed.error}`,
      );
      return;
    }
    const fp = recordInputFingerprint(parsed.value);
    if (fp !== null && r.inFlightTakeover.length > 0) {
      const idx = r.inFlightTakeover.findIndex((e) => e.fp === fp);
      if (idx >= 0) {
        r.inFlightTakeover.splice(idx, 1);
        return;
      }
    }
    this.take(r, parsed.value);
  }

  /** Takeover input that ran on the desk: the recording hears it. */
  private applied(provider: string, action: DeskAction): void {
    const r = this.recording;
    if (!r || r.ended || r.provider !== provider) return;
    if (!r.sources.includes("takeover")) return;
    switch (action.type) {
      case "click":
        if (action.target.by !== "point") return;
        this.take(r, {
          kind: "pointer",
          x: action.target.x,
          y: action.target.y,
          button: action.button === "right" ? "right" : "left",
          ...(action.count === 2 ? { count: 2 as const } : {}),
        });
        return;
      case "type":
        this.take(r, { kind: "text", text: action.text });
        return;
      case "key":
        this.take(r, { kind: "key", keys: [...action.keys] });
        return;
      default:
        return;
    }
  }

  /** Queue one input for capture, in order; drop it when too much waits. */
  private take(r: Recording, input: DeskProviderRecordInput): void {
    if (r.ended) return;
    if (r.backlog >= this.limits.backlog) {
      r.dropped += 1;
      return;
    }
    r.backlog += 1;
    r.chain = r.chain
      .then(() => (r.closing ? undefined : this.capture(r, input)))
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
  ): Promise<void> {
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
        r.pending = null;
        r.lastTarget = null;
        r.lastApp = null;
        r.lastWindowTitle = null;
        r.outside += 1;
        return;
      }
      await this.flushText(r);
      r.lastTarget = null;
      if (!(await this.visible(r))) {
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
    if (input.kind === "text") {
      await this.addText(
        r,
        input.text,
        resolveDeskFieldSecret(input),
        input.at,
      );
      return;
    }
    if (input.kind === "key") {
      const keys = keysOf(input.keys, this.limits);
      if (keys === null) return;
      if (!Array.isArray(keys)) {
        await this.addText(r, keys.text, "unknown", input.at);
        return;
      }
      await this.flushText(r);
      // A key can move the focus (Tab, Enter, a shortcut): text typed after
      // it is not known to go to the element clicked before.
      r.lastTarget = null;
      if (!(await this.visible(r))) return;
      await this.windowChange(r);
      this.emit(r, { kind: "key", at: input.at ?? this.at(), keys });
      return;
    }
    await this.flushText(r);
    if (!(await this.visible(r))) {
      r.lastTarget = null;
      return;
    }
    const point = { x: Math.round(input.x), y: Math.round(input.y) };
    const match = await this.elementAt(r.provider, r.deskId, point, r.appScope);
    if (match === "refused") {
      // An app-scoped provider: the click landed outside the allow list.
      r.outside += 1;
      r.lastTarget = null;
      return;
    }
    const crop = r.crops
      ? await this.cropAt(
          r.provider,
          r.deskId,
          cropCenter(match, point, this.limits.cropPixels),
          r.appScope,
        )
      : null;
    await this.windowChange(r);
    r.lastTarget = match;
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
    at?: string,
  ): Promise<void> {
    if (text.length === 0) return;
    if (!(await this.visible(r))) {
      r.pending = null;
      return;
    }
    const pending = r.pending;
    if (pending) {
      pending.text += text;
      pending.since = this.now();
      pending.field = mergeField(pending.field, field);
    } else {
      r.pending = {
        text,
        at: at ?? this.at(),
        since: this.now(),
        target: r.lastTarget,
        field,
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
    if (!(await this.visible(r))) return;
    const masked = r.mask.text(pending.text, pending.target, pending.field);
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

  /** A `window` event when the app in front is not the one it was. */
  private async windowChange(r: Recording): Promise<void> {
    let active: DeskAppInfo | null | undefined;
    try {
      active = await this.options.manager.activeApp(
        r.provider,
        AbortSignal.timeout(this.limits.lookMs),
      );
    } catch {
      return;
    }
    if (!active) return;
    const app = active.bundleId ?? active.name;
    if (r.lastApp !== null && r.lastApp.toLowerCase() === app.toLowerCase()) {
      return;
    }
    r.lastApp = app;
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
   * The element at a point, by the provider's `find`; null when the desk
   * cannot tell or nothing is there, "refused" when the point is in an app
   * the scope does not allow.
   */
  private async elementAt(
    provider: string,
    deskId: string,
    point: DeskPoint,
    appScope: DeskAppScope | undefined,
  ): Promise<DeskMatch | null | "refused"> {
    if (!this.findsAtPoints(provider)) return null;
    const result = await this.options.manager.inspect(
      provider,
      deskId,
      { type: "find", target: { by: "point", x: point.x, y: point.y }, max: 1 },
      { timeoutMs: this.limits.lookMs, ...(appScope ? { appScope } : {}) },
    );
    if (!result.ok) {
      return result.error?.code === "LOCAL_CONSENT_OFF" ? "refused" : null;
    }
    return result.matches?.[0] ?? null;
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
  ): Promise<string | null> {
    if (!this.masksScreenshots(provider)) return null;
    let shot: DeskActResult;
    try {
      shot = await this.options.manager.inspect(
        provider,
        deskId,
        { type: "screenshot" },
        { timeoutMs: this.limits.lookMs, ...(appScope ? { appScope } : {}) },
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
    this.drain(r);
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

  /** Send what waits, in order, until the bridge says it is closed. */
  private drain(r: Recording): void {
    const bridge = this.options.bridge();
    if (!bridge) return;
    while (r.queue.length > 0) {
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
    if (r.ended || r.ticking) return;
    r.ticking = true;
    try {
      if (this.now() >= r.deadline) {
        await this.end(r, "time_limit");
        return;
      }
      const reason = await this.options.safety.watchEnded(
        r.requester,
        r.revision,
      );
      if (reason) {
        await this.end(r, reason);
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

  /** End a recording once; the summary is kept for a repeated stop. */
  private end(
    r: Recording,
    reason: RecordingEndReason,
  ): Promise<RecordingSummary> {
    r.ending ??= this.finish(r, reason);
    return r.ending;
  }

  private async finish(
    r: Recording,
    reason: RecordingEndReason,
  ): Promise<RecordingSummary> {
    try {
      if (reason === "stopped") {
        // A stop asked for keeps what was shown before it, waiting at most one
        // look's time for the captures still running, so it answers in time.
        // Any other end drops what was not captured yet.
        await Promise.race([
          r.chain.catch(() => undefined),
          Bun.sleep(this.limits.lookMs),
        ]);
      }
      r.closing = true;
      if (reason === "stopped") {
        await this.flushText(r).catch(() => undefined);
      }
    } finally {
      r.closing = true;
      r.ended = true;
      r.pending = null;
      r.inFlightTakeover.length = 0;
      if (r.timer) clearInterval(r.timer);
      r.timer = null;
      for (const stop of r.unsubscribe.splice(0)) {
        try {
          stop();
        } catch {
          // Ignore individual unsubscribe failures so remaining cleanups run.
        }
      }
      this.options.manager.showRecording(r.provider, null);
      if (this.recording === r) this.recording = null;
      this.syncTap();
    }
    this.drain(r);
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
    this.ended.set(r.id, summary);
    while (this.ended.size > this.limits.endedRecordings) {
      this.ended.delete(this.ended.keys().next().value!);
    }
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
    if (!this.isActive()) this.options.onIdle?.();
    return summary;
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
    try {
      const permit = await this.options.safety.permitWatch(
        requester,
        lease.provider,
        lease.token !== null
          ? { deskId: lease.deskId, fencingToken: lease.token }
          : undefined,
      );
      if (!permit.ok) return refuse(permit.code, permit.message);
      const provider = permit.provider;
      const stale = await this.staleLease(provider, lease);
      if (stale) return stale;
      if (!this.findsAtPoints(provider)) {
        return refuse(
          "UNSUPPORTED_ON_DESK",
          `the desk '${provider}' cannot tell which element is at a point`,
        );
      }
      const deadline = AbortSignal.timeout(waitMs);
      const killSignal = this.options.manager.killSignal();
      const stop = AbortSignal.any([
        deadline,
        killSignal,
        ...(signal ? [signal] : []),
      ]);
      const point = named ?? (await this.waitForPoint(provider, waitMs, stop));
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
      const still = await this.options.safety.watchEnded(
        requester,
        permit.revision,
      );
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
          ...(permit.appScope ? { appScope: permit.appScope } : {}),
        },
      );
      if (!found.ok) {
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
      await this.highlight(provider, lease.deskId, match, permit.appScope);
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
      );
      if (
        crop &&
        bytesOf({ ...answer, cropPngBase64: crop }) <= this.limits.pickBytes
      ) {
        answer["cropPngBase64"] = crop;
      }
      this.options.manager.audit("desk.pick", {
        ...permit.audit,
        provider,
        mode: String(mode),
        ok: true,
      });
      return answer;
    } finally {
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
  ): Promise<void> {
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
        { timeoutMs: this.limits.lookMs, ...(appScope ? { appScope } : {}) },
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
    timeoutMs: number,
    signal: AbortSignal,
  ): Promise<DeskPoint | null> {
    if (signal.aborted) return null;
    const race = new AbortController();
    this.pickAbort = race;
    const combined = AbortSignal.any([signal, race.signal]);
    try {
      if (!this.options.manager.picksPoints(provider)) {
        return await this.waitForTakeoverClick(provider, combined);
      }
      return await new Promise<DeskPoint | null>((resolve) => {
        let settled = false;
        const finish = (point: DeskPoint | null) => {
          if (settled) return;
          settled = true;
          race.abort();
          resolve(point);
        };
        const takeoverPromise = this.waitForTakeoverClick(provider, combined);
        void takeoverPromise.then((point) => {
          if (point !== null) finish(point);
          else if (combined.aborted) finish(null);
        });
        void this.options.manager
          .pickPoint(provider, { timeoutMs, signal: combined })
          .then(
            (point) => {
              // Native pickPoint resolved (a point, or null on cancel/timeout/invalid):
              // settle the race and abort the takeover click listener.
              finish(point);
            },
            (err: unknown) => {
              // Native pickPoint failed to attach/threw: log and allow live-view
              // takeover click interception to complete until clicked or aborted.
              this.options.log?.warn(
                `desk provider ${provider} native pickPoint failed, falling back to takeover click: ${err instanceof Error ? err.message : String(err)}`,
              );
              if (combined.aborted) finish(null);
            },
          );
      });
    } finally {
      race.abort();
      if (this.pickAbort === race) this.pickAbort = null;
    }
  }

  /** Wait for the next takeover click on the live view, swallowed before the app sees it. */
  private waitForTakeoverClick(
    provider: string,
    signal: AbortSignal,
  ): Promise<DeskPoint | null> {
    return new Promise<DeskPoint | null>((resolve) => {
      const done = (point: DeskPoint | null) => {
        if (this.pick !== entry) return;
        this.pick = null;
        signal.removeEventListener("abort", onAbort);
        this.syncTap();
        resolve(point);
      };
      const onAbort = () => done(null);
      const entry: Pick = { provider, resolve: done };
      this.pick = entry;
      this.syncTap();
      if (signal.aborted) done(null);
      else signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  /** The picker takes the next takeover click on its desk. */
  private intercept(provider: string, action: DeskAction): boolean {
    const pick = this.pick;
    if (!pick || pick.provider !== provider) return false;
    if (action.type !== "click" || action.target.by !== "point") return false;
    pick.resolve({ x: action.target.x, y: action.target.y });
    return true;
  }
}
