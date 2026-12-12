/**
 * Session recordings of a FluidGrids desktop run (RPA plan P5-13c; contracts
 * README section 44.2 and 44.2.1, document 28 RC1 to RC6).
 *
 * A `desk.run` request whose UI node records carries `recording: { mode }`.
 * While the job runs, {@link SessionRecorder} takes at most 2 screenshots a
 * second through a capture function the runner supplies. That function is
 * where the privacy rules live (see `run.ts`): it returns nothing during and
 * right after a secret step, nothing from a desk that cannot mask secret
 * fields itself, and only screenshots taken under the person's app scope, so
 * windows of apps that are not approved are blacked out by the provider.
 *
 * Frames are JPEG, at most 1,280 pixels wide, grouped into batches: a gzip of
 * newline-delimited JSON `{ seq, ts, w, h, jpeg }` (`jpeg-batch`). Each batch
 * goes up in three steps over the agent's bridge, never through GraphQL:
 *
 * 1. `upload_request` names the batch, its size and its SHA-256; the server
 *    answers with one signed PUT URL per batch (`upload_urls`), bound to the
 *    run, the task and the desk lease, living at most 5 minutes;
 * 2. the desk PUTs the bytes to that URL with exactly the headers it was
 *    given (storage checks the length and the checksum);
 * 3. `batch` tells the server the upload is there, so it registers it.
 *
 * At the end the desk uploads the timeline (step markers, never values) the
 * same way and sends `finished` with the number of batches it produced. A
 * recording problem never fails the run: the recorder stops, says why in
 * `stopReason`, and the server ends the recording PARTIAL.
 */
import { createHash, randomUUID } from "node:crypto";
import { gzipSync } from "node:zlib";

/** What the run request asks for: `always`, or keep only when the node fails. */
export type RecordingMode = "always" | "keepOnFailure";

export interface RecordingSettings {
  mode: RecordingMode;
}

export const RECORDING_LIMITS = {
  /** At most 2 frames a second. */
  frameIntervalMs: 500,
  /** Widest frame. */
  maxFrameWidth: 1_280,
  maxFrameHeight: 1_280,
  jpegQuality: 50,
  /** A batch closes after this many frames (10 seconds at 2 fps). */
  framesPerBatch: 20,
  /** A batch also closes once its frames reach this many base64 bytes. */
  batchRawBytes: 6 * 1024 * 1024,
  /** Largest uploaded batch (the service refuses more). */
  maxBatchBytes: 8 * 1024 * 1024,
  /** Batch numbers run from 0 to 28,799. */
  maxBatchNumber: 28_799,
  /** Largest recording, registered and outstanding bytes together. */
  maxRecordingBytes: 512 * 1024 * 1024,
  /** Longest recording. */
  maxDurationMs: 4 * 60 * 60 * 1000,
  /** Largest timeline. */
  maxTimelineBytes: 1024 * 1024,
  /** Most step markers kept; later ones are left out. */
  maxMarkers: 5_000,
  /** Batches waiting to upload before new frames are skipped. */
  maxQueuedBatches: 3,
  /** A PUT gives up after 60 seconds (contract section 44.2.1 item 3). */
  putTimeoutMs: 60_000,
  /** One bridge request gives up after this long. */
  requestTimeoutMs: 20_000,
  /** Of the end's budget, the time kept for the `finished` request. */
  finishReserveMs: 5_000,
  /** The same once a cancel or the kill switch hurried the end. */
  finishHurriedReserveMs: 1_000,
  /** How long the end of a job may wait for the last uploads. */
  finishWithinMs: 30_000,
  /** The same for a cancelled job, which must end within 10 seconds. */
  finishCancelledWithinMs: 3_000,
  /** Longest stop reason the service keeps. */
  maxStopReason: 200,
} as const;

/** The recorder's limits; tests use smaller ones. */
export type RecordingLimits = Record<keyof typeof RECORDING_LIMITS, number>;

/** One batch as the upload request names it. */
export interface DeclaredUpload {
  batch: number;
  sizeBytes: number;
  sha256: string;
}

/**
 * What the desk asks the server over the bridge (`desk.recording`). Its
 * `op` names the contract's job events: `recording.upload_request`,
 * `recording.batch` and `recording.finished`.
 */
export type DeskRecordingRequest =
  | {
      op: "upload_request";
      jobId: string;
      requestId: string;
      requestSeq: number;
      batches: DeclaredUpload[];
      timeline?: { sizeBytes: number; sha256: string };
    }
  | {
      op: "batch";
      jobId: string;
      batch: number;
      uploadId: string;
      seqFrom: number;
      seqTo: number;
      sizeBytes: number;
      sha256: string;
    }
  | {
      op: "finished";
      jobId: string;
      batchTotal: number;
      timelineUploadId?: string;
      stopReason?: string;
      touchedSensitive?: boolean;
      discard?: boolean;
    };

/** One signed upload the server issued (`recording.upload_urls`). */
export interface IssuedUpload {
  batch: number;
  uploadId: string;
  url: string;
  headers: Record<string, string>;
  expiresAt: string;
}

/** The server's answer to a recording request. */
export type DeskRecordingResponse =
  | {
      ok: true;
      requestId?: string;
      recordingId?: string;
      uploads?: IssuedUpload[];
      timelineUpload?: Omit<IssuedUpload, "batch">;
    }
  | { ok: false; error: { code: string; message?: string } };

/** Sends one recording request over the bridge. */
export type RecordingRequester = (
  request: DeskRecordingRequest,
  signal?: AbortSignal,
) => Promise<DeskRecordingResponse>;

/** PUTs bytes to a signed URL; resolves with the HTTP status. */
export type RecordingPut = (
  url: string,
  headers: Record<string, string>,
  body: Uint8Array,
  signal: AbortSignal,
) => Promise<number>;

/** A captured, encoded frame. */
export interface RecordedFrame {
  jpeg: Uint8Array;
  width: number;
  height: number;
}

/** A step marker of the timeline. Never a typed value. */
export interface TimelineMarker {
  seq: number;
  ts: number;
  stepId: string;
  stepPath: string;
  kind: "step_started" | "step_succeeded" | "step_failed";
  errorCode?: string;
}

export interface SessionRecorderOptions {
  jobId: string;
  settings: RecordingSettings;
  /** A masked, app-scoped frame, or null to skip this tick. */
  capture: (signal: AbortSignal) => Promise<RecordedFrame | null>;
  request: RecordingRequester;
  put?: RecordingPut;
  now?: () => number;
  log?: (level: "info" | "warn", message: string) => void;
  limits?: Partial<RecordingLimits>;
}

/** Codes after which the recorder stops for good. */
const FATAL_CODES: ReadonlySet<string> = new Set([
  "QUOTA_EXHAUSTED",
  "QUOTA_NOT_PROVISIONED",
  "RECORDING_LIMIT_REACHED",
  "RPA_DISABLED",
  "NOT_FOUND",
  "FORBIDDEN",
  "UNSUPPORTED",
]);

const UPLOAD_ID = /^[A-Za-z0-9:_.-]{1,64}$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/;
/** Headers the desk never sends to storage, whatever the server says. */
const FORBIDDEN_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "cookie",
  "host",
  "proxy-authorization",
  "transfer-encoding",
  "connection",
]);

/** Read the `recording` field of a `desk.run` payload. Null: do not record. */
export function parseRecordingSettings(
  value: unknown,
): RecordingSettings | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("recording must be an object");
  }
  const mode = (value as Record<string, unknown>)["mode"];
  if (mode === "off" || mode === undefined) return null;
  if (mode !== "always" && mode !== "keepOnFailure") {
    throw new TypeError("recording.mode must be off, always or keepOnFailure");
  }
  return { mode };
}

/** The default PUT: `fetch`, with the length set from the body. */
export const fetchPut: RecordingPut = async (url, headers, body, signal) => {
  const response = await fetch(url, {
    method: "PUT",
    headers,
    body,
    signal,
    redirect: "error",
  });
  // Drain the (small) body so the connection is reused.
  await response.arrayBuffer().catch(() => undefined);
  return response.status;
};

const sha256Hex = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex");

/**
 * Check one upload the server issued: an HTTPS URL, an id, and only plain
 * headers. Returns the headers to send, or null when the answer is unusable.
 */
export function checkIssuedUpload(
  upload: Omit<IssuedUpload, "batch">,
  bodyLength: number,
): Record<string, string> | null {
  if (typeof upload.uploadId !== "string" || !UPLOAD_ID.test(upload.uploadId)) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(upload.url);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.username || url.password) return null;
  if (typeof upload.headers !== "object" || upload.headers === null) {
    return null;
  }
  const headers: Record<string, string> = {};
  const entries = Object.entries(upload.headers);
  if (entries.length > 16) return null;
  for (const [name, value] of entries) {
    if (
      !HEADER_NAME.test(name) ||
      typeof value !== "string" ||
      value.length > 1_024 ||
      /[\r\n\0]/.test(value)
    ) {
      return null;
    }
    const lower = name.toLowerCase();
    if (FORBIDDEN_HEADERS.has(lower)) return null;
    if (lower === "content-length") {
      // The runtime sets the length from the body; it must be the signed one.
      if (value !== String(bodyLength)) return null;
      continue;
    }
    headers[lower] = value;
  }
  return headers;
}

interface PendingBatch {
  batch: number;
  seqFrom: number;
  seqTo: number;
  bytes: Uint8Array;
  sha256: string;
}

/** Why a recording stopped early; null while it is whole. */
type StopReason = string | null;

/** Records one desktop job and uploads it as it goes. */
export class SessionRecorder {
  private readonly limits: RecordingLimits;
  private readonly put: RecordingPut;
  private readonly now: () => number;
  private readonly stop = new AbortController();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private capturing = false;
  private started = false;
  private ended = false;
  private startedAt = 0;
  /** Frames of the batch being filled. */
  private frames: string[] = [];
  private frameBytes = 0;
  private batchSeqFrom = 0;
  private nextSeq = 0;
  private nextBatch = 0;
  private requestSeq = 0;
  private reservedBytes = 0;
  private readonly queue: PendingBatch[] = [];
  private uploading: Promise<void> | null = null;
  private readonly markers: TimelineMarker[] = [];
  private markersDropped = false;
  private stopReason: StopReason = null;
  private touchedSensitive = false;
  private skipped = 0;
  private uploaded = 0;

  constructor(private readonly options: SessionRecorderOptions) {
    this.limits = { ...RECORDING_LIMITS, ...options.limits };
    this.put = options.put ?? fetchPut;
    this.now = options.now ?? Date.now;
  }

  /** Begin taking frames. */
  start(): void {
    if (this.started || this.ended) return;
    this.started = true;
    this.startedAt = this.now();
    this.schedule(0);
  }

  /** The number of frames taken and batches registered, for the job's log. */
  stats(): { frames: number; skipped: number; batches: number } {
    return {
      frames: this.nextSeq,
      skipped: this.skipped,
      batches: this.uploaded,
    };
  }

  /** A secret step ran: the recording needs a reveal to be played. */
  markSensitive(): void {
    this.touchedSensitive = true;
  }

  /** A step marker for the timeline, at the newest frame. */
  mark(marker: Omit<TimelineMarker, "seq" | "ts">): void {
    if (!this.started || this.ended) return;
    if (this.markers.length >= this.limits.maxMarkers) {
      this.markersDropped = true;
      return;
    }
    this.markers.push({
      seq: Math.max(0, this.nextSeq - 1),
      ts: this.now(),
      stepId: marker.stepId.slice(0, 128),
      stepPath: marker.stepPath.slice(0, 256),
      kind: marker.kind,
      ...(marker.errorCode ? { errorCode: marker.errorCode.slice(0, 64) } : {}),
    });
  }

  /**
   * End the recording: close the last batch, wait for the uploads (bounded),
   * upload the timeline and send `finished`. Never throws.
   */
  async finish(
    outcome: "succeeded" | "failed" | "cancelled",
    withinMs: number = this.limits.finishWithinMs,
    hurry?: AbortSignal,
  ): Promise<void> {
    if (this.ended) return;
    this.ended = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (!this.started) return;
    // The uploads get the budget less a reserve, so the `finished` request
    // always has time of its own and is never sent with a spent deadline.
    const budget = Math.max(1, Math.min(withinMs, this.limits.finishWithinMs));
    const reserve = Math.min(
      this.limits.finishReserveMs,
      Math.floor(budget / 3),
    );
    // A cancel or the kill switch arriving now (`hurry`) ends the uploads at
    // once and leaves `finished` a short reserve, so the job still ends
    // within its cancel bound.
    const deadline = AbortSignal.any([
      AbortSignal.timeout(Math.max(1, budget - reserve)),
      ...(hurry ? [hurry] : []),
    ]);
    const last = () =>
      AbortSignal.timeout(
        Math.max(
          1,
          hurry?.aborted
            ? Math.min(reserve, this.limits.finishHurriedReserveMs)
            : reserve,
        ),
      );
    // Uploads still running at the deadline are abandoned.
    deadline.addEventListener("abort", () => this.stop.abort(), { once: true });
    try {
      this.closeBatch();
      await this.drain(deadline);
      const batchTotal = this.nextBatch;
      if (
        this.options.settings.mode === "keepOnFailure" &&
        outcome === "succeeded"
      ) {
        await this.send(
          {
            op: "finished",
            jobId: this.options.jobId,
            batchTotal,
            discard: true,
          },
          last(),
        );
        return;
      }
      if (outcome === "cancelled" && this.stopReason === null) {
        this.stopReason = "the run was cancelled";
      }
      const timelineUploadId =
        this.stopReason === null ? await this.uploadTimeline(deadline) : null;
      if (timelineUploadId === null && this.stopReason === null) {
        this.stopReason = "the timeline could not be uploaded";
      }
      await this.send(
        {
          op: "finished",
          jobId: this.options.jobId,
          batchTotal,
          ...(timelineUploadId ? { timelineUploadId } : {}),
          ...(this.stopReason
            ? {
                stopReason: this.stopReason.slice(0, this.limits.maxStopReason),
              }
            : {}),
          ...(this.touchedSensitive ? { touchedSensitive: true } : {}),
        },
        last(),
      );
    } catch (err) {
      this.options.log?.(
        "warn",
        `session recording of job ${this.options.jobId} did not finish: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      this.stop.abort();
    }
  }

  // Frames ----------------------------------------------------------------

  private schedule(delayMs: number): void {
    if (this.ended) return;
    this.timer = setTimeout(() => void this.tick(), delayMs);
    (this.timer as { unref?: () => void }).unref?.();
  }

  private async tick(): Promise<void> {
    this.timer = null;
    if (this.ended || this.capturing) return;
    this.capturing = true;
    const began = this.now();
    try {
      await this.takeFrame();
    } finally {
      this.capturing = false;
      const spent = this.now() - began;
      this.schedule(Math.max(0, this.limits.frameIntervalMs - spent));
    }
  }

  private async takeFrame(): Promise<void> {
    if (this.stopReason !== null) return;
    if (this.now() - this.startedAt >= this.limits.maxDurationMs) {
      this.halt("the recording reached its 4 hour limit");
      return;
    }
    if (this.queue.length >= this.limits.maxQueuedBatches) {
      this.skipped += 1;
      return;
    }
    let frame: RecordedFrame | null;
    try {
      frame = await this.options.capture(this.stop.signal);
    } catch {
      frame = null;
    }
    if (this.ended || this.stopReason !== null) return;
    if (!frame) {
      this.skipped += 1;
      return;
    }
    const line = JSON.stringify({
      seq: this.nextSeq,
      ts: this.now(),
      w: frame.width,
      h: frame.height,
      jpeg: Buffer.from(frame.jpeg).toString("base64"),
    });
    if (this.frames.length === 0) this.batchSeqFrom = this.nextSeq;
    this.frames.push(line);
    this.frameBytes += line.length;
    this.nextSeq += 1;
    if (
      this.frames.length >= this.limits.framesPerBatch ||
      this.frameBytes >= this.limits.batchRawBytes
    ) {
      this.closeBatch();
    }
  }

  /** Close the batch being filled and queue it for upload. */
  private closeBatch(): void {
    if (this.frames.length === 0) return;
    const lines = this.frames;
    const seqFrom = this.batchSeqFrom;
    const seqTo = this.nextSeq - 1;
    this.frames = [];
    this.frameBytes = 0;
    if (this.stopReason !== null) return;
    if (this.nextBatch > this.limits.maxBatchNumber) {
      this.halt("the recording reached its batch limit");
      return;
    }
    const bytes = new Uint8Array(gzipSync(`${lines.join("\n")}\n`));
    const batch = this.nextBatch;
    // Every batch produced counts in batchTotal, even one that fails to upload.
    this.nextBatch += 1;
    if (bytes.byteLength > this.limits.maxBatchBytes) {
      this.options.log?.(
        "warn",
        `recording batch ${batch} is too large and was left out`,
      );
      return;
    }
    this.queue.push({ batch, seqFrom, seqTo, bytes, sha256: sha256Hex(bytes) });
    this.pump();
  }

  private pump(): void {
    if (this.uploading) return;
    this.uploading = (async () => {
      while (this.queue.length > 0) {
        const next = this.queue[0]!;
        if (this.stopReason === null && !this.stop.signal.aborted) {
          await this.uploadBatch(next).catch(() => undefined);
        }
        this.queue.shift();
      }
    })().finally(() => {
      this.uploading = null;
    });
  }

  /** Wait for queued uploads, or until the deadline. */
  private async drain(deadline: AbortSignal): Promise<void> {
    while (this.uploading && !deadline.aborted) {
      await Promise.race([
        this.uploading,
        new Promise<void>((resolve) =>
          deadline.addEventListener("abort", () => resolve(), { once: true }),
        ),
      ]);
    }
  }

  // Uploads ---------------------------------------------------------------

  private async uploadBatch(pending: PendingBatch): Promise<void> {
    if (
      this.reservedBytes + pending.bytes.byteLength >
      this.limits.maxRecordingBytes
    ) {
      this.halt("the recording reached its size limit");
      return;
    }
    // One retry with a fresh request (a higher requestSeq) on a transient failure.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const issued = await this.requestUrls({
        batches: [
          {
            batch: pending.batch,
            sizeBytes: pending.bytes.byteLength,
            sha256: pending.sha256,
          },
        ],
      });
      if (issued === "fatal") return;
      const upload = issued?.uploads?.find((u) => u.batch === pending.batch);
      if (!upload) continue;
      this.reservedBytes += pending.bytes.byteLength;
      if (!(await this.putBytes(upload, pending.bytes))) continue;
      const registered = await this.send({
        op: "batch",
        jobId: this.options.jobId,
        batch: pending.batch,
        uploadId: upload.uploadId,
        seqFrom: pending.seqFrom,
        seqTo: pending.seqTo,
        sizeBytes: pending.bytes.byteLength,
        sha256: pending.sha256,
      });
      if (registered === "ok") this.uploaded += 1;
      return;
    }
    this.options.log?.(
      "warn",
      `recording batch ${pending.batch} of job ${this.options.jobId} could not be uploaded`,
    );
  }

  /** Upload the timeline; its upload id, or null. */
  private async uploadTimeline(deadline: AbortSignal): Promise<string | null> {
    const body = new TextEncoder().encode(JSON.stringify(this.markers));
    if (body.byteLength > this.limits.maxTimelineBytes) {
      this.stopReason = "timeline larger than 1 MiB";
      return null;
    }
    if (this.markersDropped) {
      this.options.log?.(
        "warn",
        "the recording's timeline was cut at its marker limit",
      );
    }
    const sha256 = sha256Hex(body);
    const issued = await this.requestUrls(
      { batches: [], timeline: { sizeBytes: body.byteLength, sha256 } },
      deadline,
    );
    if (issued === "fatal" || !issued?.timelineUpload) return null;
    return (await this.putBytes(issued.timelineUpload, body, deadline))
      ? issued.timelineUpload.uploadId
      : null;
  }

  /** Ask for upload URLs. Null on a transient failure, "fatal" when stopped. */
  private async requestUrls(
    ask: {
      batches: DeclaredUpload[];
      timeline?: { sizeBytes: number; sha256: string };
    },
    deadline?: AbortSignal,
  ): Promise<Extract<DeskRecordingResponse, { ok: true }> | null | "fatal"> {
    this.requestSeq += 1;
    const requestId = randomUUID();
    const answer = await this.call(
      {
        op: "upload_request",
        jobId: this.options.jobId,
        requestId,
        requestSeq: this.requestSeq,
        batches: ask.batches,
        ...(ask.timeline ? { timeline: ask.timeline } : {}),
      },
      deadline,
    );
    if (answer === null) return null;
    if (!answer.ok) {
      if (FATAL_CODES.has(answer.error.code)) {
        this.halt(answer.error.code);
        return "fatal";
      }
      return null;
    }
    // A stale answer to a request since retried is discarded.
    if (answer.requestId !== undefined && answer.requestId !== requestId) {
      return null;
    }
    return answer;
  }

  /** PUT bytes to an issued URL; true when storage took them. */
  private async putBytes(
    upload: Omit<IssuedUpload, "batch">,
    body: Uint8Array,
    deadline?: AbortSignal,
  ): Promise<boolean> {
    const headers = checkIssuedUpload(upload, body.byteLength);
    if (!headers) {
      this.options.log?.(
        "warn",
        "the server sent an unusable recording upload URL",
      );
      return false;
    }
    const expiresAt = Date.parse(upload.expiresAt);
    const timeoutMs = Number.isFinite(expiresAt)
      ? Math.min(this.limits.putTimeoutMs, Math.max(0, expiresAt - this.now()))
      : this.limits.putTimeoutMs;
    if (timeoutMs <= 0) return false;
    const signal = AbortSignal.any([
      AbortSignal.timeout(timeoutMs),
      this.stop.signal,
      ...(deadline ? [deadline] : []),
    ]);
    // Never start a PUT whose time is already up.
    if (signal.aborted) return false;
    try {
      const status = await this.put(upload.url, headers, body, signal);
      return status >= 200 && status < 300;
    } catch {
      return false;
    }
  }

  /** Send a request; "ok", "failed", or stops the recorder on a fatal code. */
  private async send(
    request: DeskRecordingRequest,
    deadline?: AbortSignal,
  ): Promise<"ok" | "failed"> {
    const answer = await this.call(request, deadline);
    if (answer?.ok) return "ok";
    if (answer && FATAL_CODES.has(answer.error.code)) {
      this.halt(answer.error.code);
    }
    return "failed";
  }

  private async call(
    request: DeskRecordingRequest,
    deadline?: AbortSignal,
  ): Promise<DeskRecordingResponse | null> {
    const signals = [AbortSignal.timeout(this.limits.requestTimeoutMs)];
    if (deadline) signals.push(deadline);
    try {
      return await this.options.request(request, AbortSignal.any(signals));
    } catch {
      return null;
    }
  }

  /** Stop taking frames for good; the recording ends PARTIAL with this reason. */
  private halt(reason: string): void {
    if (this.stopReason !== null) return;
    this.stopReason = reason;
    this.frames = [];
    this.frameBytes = 0;
    this.options.log?.(
      "warn",
      `session recording of job ${this.options.jobId} stopped: ${reason}`,
    );
  }
}
