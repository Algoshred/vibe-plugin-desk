/**
 * Events of a running desk script (P2-04a; desk contract v3 section 7.2).
 *
 * A job started over the bridge sends its events up as `desk.job.event`
 * messages through the agent's `agent` / `bridge` service. The
 * {@link JobOutbox} keeps them in order and
 *
 * - sends at most {@link OUTBOX_LIMITS.perSecond} a second, because the
 *   server drops what is over 4 a second per job;
 * - numbers an event (`seq`, from 1) when it is first sent, and sends it
 *   again with the same number when the connection dropped before the server
 *   proved it was there (at least once; the server drops repeats);
 * - keeps at most 2 MiB and 5 minutes of unsent events. The oldest go first
 *   and leave a gap in `seq`. The last `checkpoint` and the `finished` event
 *   are always kept;
 * - leaves out what a later event replaces while it still waits: an older
 *   checkpoint, and the start of a step that has already ended;
 * - lets `paused` and `resumed` overtake what waits, because a person sends
 *   input only after `paused`, and keeps only the newest few events before a
 *   cancelled job's end, which is due within 10 seconds.
 *
 * There is no acknowledgement per event. An event counts as delivered once
 * the agent sent something later on the same connection and the server
 * answered that: a connection delivers in order.
 *
 * No event ever carries a secret or a secret reference (threat review DR4).
 * Every string that came from the screen is untrusted (DR11).
 */
import {
  DESK_V3_LIMITS,
  type DeskJobEvent,
  type DeskJobEventEnvelope,
} from "@vibecontrols/plugin-sdk/desk";

import type {
  DeskRecordingRequest,
  DeskRecordingResponse,
  IssuedUpload,
} from "./record.js";

export const DESK_JOB_EVENT_TOPIC = "desk.job.event";

export const OUTBOX_LIMITS = {
  perSecond: DESK_V3_LIMITS.jobEventsPerSecond,
  /** Milliseconds between two sends: a little over a quarter second. */
  spacingMs: 260,
  maxEventBytes: DESK_V3_LIMITS.jobEventBytes,
  maxBytes: DESK_V3_LIMITS.jobBufferBytes,
  maxAgeMs: DESK_V3_LIMITS.jobBufferMs,
  /** Once a job finished, how long older events may hold its end back. */
  finishWithinMs: 30_000,
  /**
   * Events that may still go before a cancelled job's end. With the last
   * checkpoint and the end itself that is at most 7 sends, under 2 seconds,
   * so the end leaves within the contract's 10 seconds of the cancel.
   */
  beforeCancelled: 5,
} as const;

/** Wire request for `desk.secret.redeem` (desk contract v3 section 7.4). */
export interface DeskSecretRedeemRequest {
  jobId: string;
  ref: string;
  stepId: string;
}

/** Wire response for `desk.secret.redeem` (desk contract v3 section 7.4). */
export interface DeskSecretRedeemResponse {
  ok?: boolean;
  /** Resolved secret bytes or text; present only when redemption succeeded. */
  value?: string | Uint8Array;
  /** Desktop window binding `{ app, processName, windowTitle? }` from the server. */
  expectedWindow?: {
    app: string;
    processName: string;
    windowTitle?: string;
  };
  /** Optional server-enforced expiry in epoch milliseconds. */
  expiresAtMs?: number;
  error?: { code: string; message?: string };
}

/** Outcome of waiting for a step's `step_started` event to leave on the bridge. */
export type StepStartedFlushResult =
  | { flushed: true; epoch: number }
  | {
      flushed: false;
      reason:
        "step_started_not_emitted" | "step_started_not_flushed" | "aborted";
    };

/** What a job hands its events to. */
export interface JobEvents {
  push(event: DeskJobEvent): void;
  /**
   * Wait until `stepId`'s `step_started` event has been flushed on the live
   * bridge connection (contract section 7.4). Fails closed if `step_started`
   * was never emitted, was dropped before sending, or `signal` aborts.
   */
  waitStepStartedFlushed(
    stepId: string,
    signal?: AbortSignal,
  ): Promise<StepStartedFlushResult>;
  /** Send the job's end again (a repeated request for a job that is over). */
  resendFinished(): void;
  close(): void;
}

/**
 * The part of the agent's `agent` / `bridge` service a job uses (P2-06).
 * An agent without it cannot run scripts over the bridge.
 */
export interface JobBridge {
  publishJobEvent(envelope: DeskJobEventEnvelope): "sent" | "closed";
  /** Changes on every reconnect. */
  connectionEpoch(): number;
  /**
   * Milliseconds since the agent sent the newest bridge message that the
   * server answered, on a monotonic clock. Null before the first answer.
   */
  contactAgeMs(): number | null;
  /**
   * Redeem a one-time secret reference over the job channel
   * (`desk.secret.redeem { jobId, ref, stepId }`, contract section 7.4).
   * Optional so older agents keep running non-secret scripts.
   */
  redeemSecret?(
    request: DeskSecretRedeemRequest,
    signal?: AbortSignal,
  ): Promise<DeskSecretRedeemResponse | string | Uint8Array | null>;
  /**
   * Send one session recording request of a running job over the bridge
   * (`desk.recording`, P5-13c; contracts README section 44.2). Optional:
   * with an older agent the desk does not record.
   */
  recordingRequest?(
    request: DeskRecordingRequest,
    signal?: AbortSignal,
  ): Promise<DeskRecordingResponse>;
}

/** Read {@link JobBridge} from the agent's service; null when it is older. */
export function jobBridge(service: unknown): JobBridge | null {
  if (typeof service !== "object" || service === null) return null;
  const {
    publishJobEvent,
    connectionEpoch,
    contactAgeMs,
    redeemSecret,
    recordingRequest,
  } = service as Partial<Record<keyof JobBridge, unknown>>;
  if (
    typeof publishJobEvent !== "function" ||
    typeof connectionEpoch !== "function" ||
    typeof contactAgeMs !== "function"
  ) {
    return null;
  }
  return {
    publishJobEvent: (envelope) =>
      publishJobEvent.call(service, envelope) === "sent" ? "sent" : "closed",
    connectionEpoch: () => Number(connectionEpoch.call(service)),
    contactAgeMs: () => {
      const age: unknown = contactAgeMs.call(service);
      return typeof age === "number" && age >= 0 ? age : null;
    },
    ...(typeof redeemSecret === "function"
      ? {
          redeemSecret: (
            request: DeskSecretRedeemRequest,
            signal?: AbortSignal,
          ) =>
            Promise.resolve(
              (
                redeemSecret as (
                  req: DeskSecretRedeemRequest,
                  sig?: AbortSignal,
                ) =>
                  | Promise<
                      DeskSecretRedeemResponse | string | Uint8Array | null
                    >
                  | DeskSecretRedeemResponse
                  | string
                  | Uint8Array
                  | null
              ).call(service, request, signal),
            ),
        }
      : {}),
    ...(typeof recordingRequest === "function"
      ? {
          recordingRequest: (
            request: DeskRecordingRequest,
            signal?: AbortSignal,
          ) =>
            Promise.resolve(
              (
                recordingRequest as (
                  req: DeskRecordingRequest,
                  sig?: AbortSignal,
                ) => Promise<unknown> | unknown
              ).call(service, request, signal),
            ).then(recordingResponseOf),
        }
      : {}),
  };
}

/** Read the agent's answer to a recording request; anything odd is a failure. */
export function recordingResponseOf(value: unknown): DeskRecordingResponse {
  const failed = (message: string): DeskRecordingResponse => ({
    ok: false,
    error: { code: "RECORDING_UNAVAILABLE", message },
  });
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return failed("the agent sent no answer");
  }
  const answer = value as Record<string, unknown>;
  if (answer["ok"] === true) {
    const uploads: IssuedUpload[] = [];
    const rawUploads = answer["uploads"];
    if (rawUploads !== undefined) {
      if (!Array.isArray(rawUploads) || rawUploads.length > 10) {
        return failed("the agent sent malformed uploads");
      }
      for (const raw of rawUploads) {
        const upload = issuedUploadOf(raw);
        const batch = fieldsOf(raw)?.["batch"];
        if (!upload || typeof batch !== "number" || !Number.isInteger(batch)) {
          return failed("the agent sent a malformed upload");
        }
        uploads.push({ batch, ...upload });
      }
    }
    const rawTimeline = answer["timelineUpload"];
    const timelineUpload =
      rawTimeline === undefined ? undefined : issuedUploadOf(rawTimeline);
    if (timelineUpload === null) {
      return failed("the agent sent a malformed timeline upload");
    }
    const requestId = answer["requestId"];
    const recordingId = answer["recordingId"];
    return {
      ok: true,
      ...(typeof requestId === "string" ? { requestId } : {}),
      ...(typeof recordingId === "string" ? { recordingId } : {}),
      ...(rawUploads !== undefined ? { uploads } : {}),
      ...(timelineUpload ? { timelineUpload } : {}),
    };
  }
  const error = answer["error"];
  if (
    typeof error === "object" &&
    error !== null &&
    typeof (error as Record<string, unknown>)["code"] === "string"
  ) {
    const { code, message } = error as Record<string, unknown>;
    return {
      ok: false,
      error: {
        code: String(code).slice(0, 64),
        ...(typeof message === "string"
          ? { message: message.slice(0, 500) }
          : {}),
      },
    };
  }
  return failed("the agent sent an answer without a code");
}

/** A plain object's own fields, or null for anything else. */
function fieldsOf(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  // A non-array object read field by field; every field is checked below.
  return value as Record<string, unknown>;
}

/** One issued upload, or null when a field is missing or of the wrong type. */
function issuedUploadOf(value: unknown): Omit<IssuedUpload, "batch"> | null {
  const fields = fieldsOf(value);
  if (!fields) return null;
  const { uploadId, url, headers, expiresAt } = fields;
  const headerFields = fieldsOf(headers);
  if (
    typeof uploadId !== "string" ||
    typeof url !== "string" ||
    typeof expiresAt !== "string" ||
    !headerFields
  ) {
    return null;
  }
  const plain: Record<string, string> = {};
  for (const [name, header] of Object.entries(headerFields)) {
    if (typeof header !== "string") return null;
    plain[name] = header;
  }
  return { uploadId, url, headers: plain, expiresAt };
}

const OVERTAKING: ReadonlySet<DeskJobEvent["kind"]> = new Set([
  "paused",
  "resumed",
]);

interface Entry {
  event: DeskJobEvent;
  bytes: number;
  queuedAt: number;
  seq: number | null;
  /** Monotonic token for `step_started` events so older starts never satisfy newer waiters. */
  startToken?: number;
  /** When and on which connection it was last sent; null: not yet. */
  sent: { at: number; epoch: number } | null;
}

const bytesOf = (value: unknown) =>
  Buffer.byteLength(JSON.stringify(value) ?? "", "utf8");

/** The event as it may be sent: one over the size cap loses what makes it large. */
export function boundEvent(event: DeskJobEvent): DeskJobEvent | null {
  // The envelope's ids take a little room too.
  const max = OUTBOX_LIMITS.maxEventBytes - 1024;
  if (bytesOf(event) <= max) return event;
  if (event.kind === "finished") {
    return {
      kind: event.kind,
      stepCount: event.stepCount,
      durationMs: event.durationMs,
      ...(event.failedStep ? { failedStep: event.failedStep } : {}),
      status: event.status === "cancelled" ? "cancelled" : "failed",
      error: {
        code: event.error?.code ?? "ACTION_FAILED",
        message: event.error
          ? event.error.message.slice(0, 2_000)
          : "the script's outputs are too large to send",
        detail: { reason: "result_too_large" },
      },
    };
  }
  if (event.kind === "step_failed") {
    const { code, message } = event.error;
    return { ...event, error: { code, message: message.slice(0, 2_000) } };
  }
  return null;
}

export interface JobOutboxOptions {
  /** Looked up per send: the agent registers its service after plugins load. */
  bridge: () => JobBridge | null;
  now?: () => number;
  /** Optional scrubber applied to every event before it enters the outbox. */
  scrub?: (event: DeskJobEvent) => DeskJobEvent;
}

export class JobOutbox implements JobEvents {
  private entries: Entry[] = [];
  private nextSeq = 1;
  private lastSentAt = Number.NEGATIVE_INFINITY;
  private finished: Entry | null = null;
  private closed = false;
  private timer: ReturnType<typeof setInterval> | null = null;
  private readonly now: () => number;
  private readonly emittedStepStarts = new Map<string, number>();
  private readonly sentStepStarts = new Map<
    string,
    { token: number; epoch: number }
  >();
  private startTokenSeq = 0;
  private readonly flushWaiters = new Set<() => void>();

  constructor(
    readonly jobId: string,
    private readonly options: JobOutboxOptions,
  ) {
    this.now = options.now ?? (() => performance.now());
  }

  /** Events not known to have arrived yet. */
  get pending(): number {
    return this.entries.length;
  }

  push(event: DeskJobEvent): void {
    // Exactly one end per job, and nothing after it.
    if (this.finished) return;
    const clean = this.options.scrub ? this.options.scrub(event) : event;
    const bounded = boundEvent(clean);
    if (!bounded) {
      this.nextSeq += 1;
      return;
    }
    this.dropReplaced(bounded);
    let startToken: number | undefined;
    if (bounded.kind === "step_started") {
      startToken = ++this.startTokenSeq;
      // Drop any earlier queued/unproven `step_started` for the same stepId so
      // a reconnect replay of an older attempt can never satisfy a newer waiter.
      this.entries = this.entries.filter(
        (existing) =>
          !(
            existing.event.kind === "step_started" &&
            existing.event.stepId === bounded.stepId
          ),
      );
      this.emittedStepStarts.set(bounded.stepId, startToken);
      // A repeated start for the same step (retry or hand back) must flush fresh.
      this.sentStepStarts.delete(bounded.stepId);
    }
    const entry: Entry = {
      event: bounded,
      bytes: bytesOf(bounded),
      queuedAt: this.now(),
      seq: null,
      ...(startToken !== undefined ? { startToken } : {}),
      sent: null,
    };
    if (OVERTAKING.has(bounded.kind)) {
      const at = this.entries.findIndex(
        ({ seq, event: waiting }) =>
          seq === null && !OVERTAKING.has(waiting.kind),
      );
      this.entries.splice(at < 0 ? this.entries.length : at, 0, entry);
    } else {
      this.entries.push(entry);
    }
    if (bounded.kind === "finished") {
      this.finished = entry;
      if (bounded.status === "cancelled") this.shortenQueue();
    }
    this.trim();
    this.start();
    this.flush();
    this.notifyFlushWaiters();
  }

  waitStepStartedFlushed(
    stepId: string,
    signal?: AbortSignal,
  ): Promise<StepStartedFlushResult> {
    const expectedToken = this.emittedStepStarts.get(stepId);
    if (expectedToken === undefined) {
      return Promise.resolve({
        flushed: false,
        reason: "step_started_not_emitted",
      });
    }
    const check = (): StepStartedFlushResult | null => {
      if (signal?.aborted) {
        return { flushed: false, reason: "aborted" };
      }
      // If a newer `step_started` superseded this attempt, fail closed.
      if (this.emittedStepStarts.get(stepId) !== expectedToken) {
        return { flushed: false, reason: "step_started_not_flushed" };
      }
      const bridge = this.options.bridge();
      const epoch = bridge?.connectionEpoch();
      const sentInfo = this.sentStepStarts.get(stepId);
      if (
        bridge !== null &&
        epoch !== undefined &&
        sentInfo !== undefined &&
        sentInfo.token === expectedToken &&
        sentInfo.epoch === epoch
      ) {
        return { flushed: true, epoch };
      }
      if (this.closed || this.finished !== null) {
        return { flushed: false, reason: "step_started_not_flushed" };
      }
      const queued = this.entries.some(
        (entry) =>
          entry.event.kind === "step_started" &&
          entry.event.stepId === stepId &&
          entry.startToken === expectedToken,
      );
      if (!queued) {
        return { flushed: false, reason: "step_started_not_flushed" };
      }
      return null;
    };
    this.flush();
    const immediate = check();
    if (immediate) return Promise.resolve(immediate);
    return new Promise<StepStartedFlushResult>((resolve) => {
      const done = (result: StepStartedFlushResult) => {
        this.flushWaiters.delete(onTick);
        signal?.removeEventListener("abort", onAbort);
        resolve(result);
      };
      const onTick = () => {
        const verdict = check();
        if (verdict) done(verdict);
      };
      const onAbort = () => done({ flushed: false, reason: "aborted" });
      this.flushWaiters.add(onTick);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  resendFinished(): void {
    const entry = this.finished;
    if (!entry) return;
    entry.sent = null;
    if (!this.entries.includes(entry)) this.entries.push(entry);
    this.start();
    this.flush();
  }

  close(): void {
    this.closed = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    this.notifyFlushWaiters();
  }

  private notifyFlushWaiters(): void {
    for (const waiter of [...this.flushWaiters]) waiter();
  }

  private start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => this.flush(), OUTBOX_LIMITS.spacingMs);
    (this.timer as { unref?: () => void }).unref?.();
  }

  /** Leave out waiting events that `next` makes pointless. */
  private dropReplaced(next: DeskJobEvent): void {
    const replaced = (event: DeskJobEvent) => {
      if (next.kind === "checkpoint") return event.kind === "checkpoint";
      return (
        (next.kind === "step_succeeded" || next.kind === "step_failed") &&
        event.kind === "step_started" &&
        event.stepPath === next.stepPath
      );
    };
    this.entries = this.entries.filter(
      (entry) => entry.seq !== null || !replaced(entry.event),
    );
  }

  /** Keep the newest few unsent events, the last checkpoint and the end. */
  private shortenQueue(): void {
    const waiting = this.entries.filter(
      (entry) => entry.sent === null && entry.event.kind !== "checkpoint",
    );
    const drop = new Set(waiting.slice(0, -OUTBOX_LIMITS.beforeCancelled - 1));
    this.entries = this.entries.filter((entry) => {
      if (!drop.has(entry)) return true;
      if (entry.seq === null) this.nextSeq += 1;
      return false;
    });
  }

  /** Hold the size and age limits; the last checkpoint and the end stay. */
  private trim(): void {
    const now = this.now();
    const lastCheckpoint = this.entries.findLast(
      (entry) => entry.event.kind === "checkpoint",
    );
    const kept = (entry: Entry) =>
      entry === lastCheckpoint || entry === this.finished;
    const late =
      this.finished !== null &&
      now - this.finished.queuedAt > OUTBOX_LIMITS.finishWithinMs;
    let bytes = this.entries.reduce((sum, entry) => sum + entry.bytes, 0);
    this.entries = this.entries.filter((entry) => {
      if (kept(entry)) return true;
      const old = now - entry.queuedAt > OUTBOX_LIMITS.maxAgeMs;
      const unsentBeforeEnd = late && entry.sent === null;
      if (!old && !unsentBeforeEnd && bytes <= OUTBOX_LIMITS.maxBytes) {
        return true;
      }
      bytes -= entry.bytes;
      // A dropped event leaves a gap, so the reader sees that one is missing.
      if (entry.seq === null) this.nextSeq += 1;
      return false;
    });
  }

  /** One turn: forget what arrived, then send the next event. */
  flush(): void {
    const bridge = this.options.bridge();
    this.trim();
    if (!bridge) {
      this.notifyFlushWaiters();
      return;
    }
    const now = this.now();
    const epoch = bridge.connectionEpoch();
    const age = bridge.contactAgeMs();
    const answeredAt = age === null ? Number.NEGATIVE_INFINITY : now - age;
    this.entries = this.entries.filter((entry) => {
      if (!entry.sent) return true;
      if (entry.sent.epoch !== epoch) {
        // The connection it went out on is gone: send it again.
        entry.sent = null;
        if (
          entry.event.kind === "step_started" &&
          entry.startToken ===
            this.sentStepStarts.get(entry.event.stepId)?.token
        ) {
          this.sentStepStarts.delete(entry.event.stepId);
        }
        return true;
      }
      return entry.sent.at >= answeredAt;
    });
    if (this.finished && this.entries.length === 0) {
      this.close();
      return;
    }
    if (now - this.lastSentAt < OUTBOX_LIMITS.spacingMs - 5) {
      this.notifyFlushWaiters();
      return;
    }
    const next = this.entries.find((entry) => entry.sent === null);
    if (!next) {
      this.notifyFlushWaiters();
      return;
    }
    next.seq ??= this.nextSeq++;
    this.lastSentAt = now;
    const envelope = { jobId: this.jobId, seq: next.seq, event: next.event };
    if (bridge.publishJobEvent(envelope) === "sent") {
      next.sent = { at: now, epoch };
      if (
        next.event.kind === "step_started" &&
        next.startToken !== undefined &&
        next.startToken === this.emittedStepStarts.get(next.event.stepId)
      ) {
        this.sentStepStarts.set(next.event.stepId, {
          token: next.startToken,
          epoch,
        });
      }
    }
    this.notifyFlushWaiters();
  }
}

/** Events of a script the person started on this machine: kept here, sent nowhere. */
export class LocalJobLog implements JobEvents {
  private readonly events: DeskJobEventEnvelope[] = [];
  private readonly emittedStepStarts = new Set<string>();
  private seq = 0;
  private ended = false;

  constructor(
    readonly jobId: string,
    private readonly onEvent?: (envelope: DeskJobEventEnvelope) => void,
    private readonly scrub?: (event: DeskJobEvent) => DeskJobEvent,
  ) {}

  push(event: DeskJobEvent): void {
    if (this.ended) return;
    const clean = this.scrub ? this.scrub(event) : event;
    this.ended = clean.kind === "finished";
    if (clean.kind === "step_started") {
      this.emittedStepStarts.add(clean.stepId);
    }
    this.seq += 1;
    const envelope = { jobId: this.jobId, seq: this.seq, event: clean };
    // The images are only for the listener; the log keeps no screen content.
    if (clean.kind !== "screenshot") this.events.push(envelope);
    if (this.events.length > 1_000) this.events.shift();
    try {
      this.onEvent?.(envelope);
    } catch {
      // A listener that fails (a full disk) must not stop the script's end.
    }
  }

  waitStepStartedFlushed(
    stepId: string,
    signal?: AbortSignal,
  ): Promise<StepStartedFlushResult> {
    if (signal?.aborted) {
      return Promise.resolve({ flushed: false, reason: "aborted" });
    }
    if (!this.emittedStepStarts.has(stepId)) {
      return Promise.resolve({
        flushed: false,
        reason: "step_started_not_emitted",
      });
    }
    return Promise.resolve({ flushed: true, epoch: 0 });
  }

  list(): readonly DeskJobEventEnvelope[] {
    return this.events;
  }

  resendFinished(): void {}
  close(): void {}
}
