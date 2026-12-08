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

/** What a job hands its events to. */
export interface JobEvents {
  push(event: DeskJobEvent): void;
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
}

/** Read {@link JobBridge} from the agent's service; null when it is older. */
export function jobBridge(service: unknown): JobBridge | null {
  if (typeof service !== "object" || service === null) return null;
  const { publishJobEvent, connectionEpoch, contactAgeMs } = service as Partial<
    Record<keyof JobBridge, unknown>
  >;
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
  };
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
}

export class JobOutbox implements JobEvents {
  private entries: Entry[] = [];
  private nextSeq = 1;
  private lastSentAt = Number.NEGATIVE_INFINITY;
  private finished: Entry | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private readonly now: () => number;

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
    const bounded = boundEvent(event);
    if (!bounded) {
      this.nextSeq += 1;
      return;
    }
    this.dropReplaced(bounded);
    const entry: Entry = {
      event: bounded,
      bytes: bytesOf(bounded),
      queuedAt: this.now(),
      seq: null,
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
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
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
    if (!bridge) return;
    const now = this.now();
    const epoch = bridge.connectionEpoch();
    const age = bridge.contactAgeMs();
    const answeredAt = age === null ? Number.NEGATIVE_INFINITY : now - age;
    this.entries = this.entries.filter((entry) => {
      if (!entry.sent) return true;
      if (entry.sent.epoch !== epoch) {
        // The connection it went out on is gone: send it again.
        entry.sent = null;
        return true;
      }
      return entry.sent.at >= answeredAt;
    });
    if (this.finished && this.entries.length === 0) {
      this.close();
      return;
    }
    if (now - this.lastSentAt < OUTBOX_LIMITS.spacingMs - 5) return;
    const next = this.entries.find((entry) => entry.sent === null);
    if (!next) return;
    next.seq ??= this.nextSeq++;
    this.lastSentAt = now;
    const envelope = { jobId: this.jobId, seq: next.seq, event: next.event };
    if (bridge.publishJobEvent(envelope) === "sent") {
      next.sent = { at: now, epoch };
    }
  }
}

/** Events of a script the person started on this machine: kept here, sent nowhere. */
export class LocalJobLog implements JobEvents {
  private readonly events: DeskJobEventEnvelope[] = [];
  private seq = 0;
  private ended = false;

  constructor(
    readonly jobId: string,
    private readonly onEvent?: (envelope: DeskJobEventEnvelope) => void,
  ) {}

  push(event: DeskJobEvent): void {
    if (this.ended) return;
    this.ended = event.kind === "finished";
    this.seq += 1;
    const envelope = { jobId: this.jobId, seq: this.seq, event };
    // The images are only for the listener; the log keeps no screen content.
    if (event.kind !== "screenshot") this.events.push(envelope);
    if (this.events.length > 1_000) this.events.shift();
    try {
      this.onEvent?.(envelope);
    } catch {
      // A listener that fails (a full disk) must not stop the script's end.
    }
  }

  list(): readonly DeskJobEventEnvelope[] {
    return this.events;
  }

  resendFinished(): void {}
  close(): void {}
}
