/**
 * Session recordings of a desktop run (P5-13c): the recorder on its own, with
 * a fake capture, bridge and storage.
 */
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";

import { describe, expect, it } from "bun:test";

import {
  checkIssuedUpload,
  type DeskRecordingRequest,
  type DeskRecordingResponse,
  fetchPut,
  parseRecordingSettings,
  type RecordedFrame,
  type RecordingMode,
  SessionRecorder,
} from "../record.js";
import { jobBridge, recordingResponseOf } from "../run-events.js";

const frame = (): RecordedFrame => ({
  jpeg: new Uint8Array([0xff, 0xd8, 0xff, 0xd9]),
  width: 4,
  height: 2,
});

interface Stored {
  url: string;
  headers: Record<string, string>;
  body: Uint8Array;
}

interface FakeOptions {
  mode?: RecordingMode;
  /** Frames the capture returns before returning null. */
  frames?: number;
  /** Answer for a request; return undefined for the default. */
  answer?: (
    request: DeskRecordingRequest,
    n: number,
  ) => DeskRecordingResponse | undefined;
  putStatus?: (url: string) => number;
  limits?: ConstructorParameters<typeof SessionRecorder>[0]["limits"];
}

function fake(options: FakeOptions = {}) {
  const requests: DeskRecordingRequest[] = [];
  const stored: Stored[] = [];
  const logs: string[] = [];
  let left = options.frames ?? 4;
  let captures = 0;
  let n = 0;
  const recorder = new SessionRecorder({
    jobId: "job-1",
    settings: { mode: options.mode ?? "always" },
    capture: async () => {
      captures += 1;
      if (left <= 0) return null;
      left -= 1;
      return frame();
    },
    request: async (request) => {
      requests.push(request);
      n += 1;
      const custom = options.answer?.(request, n);
      if (custom) return custom;
      if (request.op !== "upload_request") return { ok: true };
      return {
        ok: true,
        requestId: request.requestId,
        recordingId: "rec-1",
        uploads: request.batches.map((b) => ({
          batch: b.batch,
          uploadId: `up-${n}-${b.batch}`,
          url: `https://store.example/b${b.batch}?sig=${n}`,
          headers: {
            "Content-Type": "application/gzip",
            "content-length": String(b.sizeBytes),
            "x-amz-checksum-sha256": "abc",
          },
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
        })),
        ...(request.timeline
          ? {
              timelineUpload: {
                uploadId: `tl-${n}`,
                url: `https://store.example/timeline?sig=${n}`,
                headers: { "content-type": "application/json" },
                expiresAt: new Date(Date.now() + 300_000).toISOString(),
              },
            }
          : {}),
      };
    },
    put: async (url, headers, body) => {
      stored.push({ url, headers, body });
      return options.putStatus?.(url) ?? 200;
    },
    log: (_level, message) => logs.push(message),
    limits: { frameIntervalMs: 1, framesPerBatch: 2, ...options.limits },
  });
  const until = async (check: () => boolean, ms = 4_000) => {
    const deadline = Date.now() + ms;
    while (!check()) {
      if (Date.now() > deadline) throw new Error("not in time");
      await Bun.sleep(2);
    }
  };
  return {
    recorder,
    requests,
    stored,
    logs,
    until,
    captures: () => captures,
    ops: () => requests.map((r) => r.op),
    finished: () =>
      requests.find(
        (r): r is Extract<DeskRecordingRequest, { op: "finished" }> =>
          r.op === "finished",
      ),
  };
}

const lines = (body: Uint8Array) =>
  new TextDecoder()
    .decode(gunzipSync(body))
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as Record<string, unknown>);

describe("parseRecordingSettings", () => {
  it("reads off, always and keepOnFailure", () => {
    expect(parseRecordingSettings(undefined)).toBeNull();
    expect(parseRecordingSettings(null)).toBeNull();
    expect(parseRecordingSettings({ mode: "off" })).toBeNull();
    expect(parseRecordingSettings({})).toBeNull();
    expect(parseRecordingSettings({ mode: "always" })).toEqual({
      mode: "always",
    });
    expect(parseRecordingSettings({ mode: "keepOnFailure" })).toEqual({
      mode: "keepOnFailure",
    });
  });

  it("refuses anything else", () => {
    expect(() => parseRecordingSettings("always")).toThrow();
    expect(() => parseRecordingSettings([])).toThrow();
    expect(() => parseRecordingSettings({ mode: "sometimes" })).toThrow();
  });
});

describe("checkIssuedUpload", () => {
  const upload = (over: Record<string, unknown> = {}) => ({
    uploadId: "u-1",
    url: "https://store.example/x?sig=1",
    headers: { "Content-Type": "application/gzip", "content-length": "10" },
    expiresAt: "2026-12-12T00:00:00Z",
    ...over,
  });

  it("passes the signed headers, without the length the runtime sets", () => {
    expect(checkIssuedUpload(upload(), 10)).toEqual({
      "content-type": "application/gzip",
    });
  });

  it("refuses a URL that is not plain https", () => {
    expect(
      checkIssuedUpload(upload({ url: "http://store.example/x" }), 10),
    ).toBeNull();
    expect(
      checkIssuedUpload(upload({ url: "https://a:b@store.example/x" }), 10),
    ).toBeNull();
    expect(checkIssuedUpload(upload({ url: "not a url" }), 10)).toBeNull();
    expect(checkIssuedUpload(upload({ uploadId: "../x y" }), 10)).toBeNull();
  });

  it("refuses credentials, odd names, line breaks and another length", () => {
    expect(
      checkIssuedUpload(upload({ headers: { Authorization: "x" } }), 10),
    ).toBeNull();
    expect(
      checkIssuedUpload(upload({ headers: { "a b": "x" } }), 10),
    ).toBeNull();
    expect(
      checkIssuedUpload(upload({ headers: { a: "x\r\nb: y" } }), 10),
    ).toBeNull();
    expect(checkIssuedUpload(upload(), 11)).toBeNull();
    const many = Object.fromEntries(
      Array.from({ length: 17 }, (_, i) => [`h${i}`, "v"]),
    );
    expect(checkIssuedUpload(upload({ headers: many }), 10)).toBeNull();
  });
});

describe("SessionRecorder", () => {
  it("uploads batches, registers them, then the timeline, and finishes", async () => {
    const t = fake({ frames: 4 });
    t.recorder.start();
    t.recorder.mark({ kind: "step_started", stepId: "a", stepPath: "0" });
    await t.until(() => t.captures() > 6);
    t.recorder.mark({
      kind: "step_failed",
      stepId: "a",
      stepPath: "0",
      errorCode: "TARGET_NOT_FOUND",
    });
    await t.recorder.finish("failed");

    const batches = t.requests.filter(
      (r): r is Extract<DeskRecordingRequest, { op: "batch" }> =>
        r.op === "batch",
    );
    expect(batches.map((b) => [b.batch, b.seqFrom, b.seqTo])).toEqual([
      [0, 0, 1],
      [1, 2, 3],
    ]);
    // Every PUT carries the bytes the request declared.
    for (const b of batches) {
      const put = t.stored.find((s) => s.url.includes(`/b${b.batch}?`))!;
      expect(put.body.byteLength).toBe(b.sizeBytes);
      expect(createHash("sha256").update(put.body).digest("hex")).toBe(
        b.sha256,
      );
      expect(put.headers["content-type"]).toBe("application/gzip");
      expect(put.headers["content-length"]).toBeUndefined();
    }
    const first = lines(t.stored[0]!.body);
    expect(first.map((l) => l["seq"])).toEqual([0, 1]);
    expect(first[0]).toMatchObject({ w: 4, h: 2, jpeg: "/9j/2Q==" });

    const timeline = t.stored.find((s) => s.url.includes("/timeline"))!;
    const markers = JSON.parse(new TextDecoder().decode(timeline.body));
    expect(markers).toHaveLength(2);
    expect(markers[1]).toMatchObject({
      kind: "step_failed",
      stepId: "a",
      errorCode: "TARGET_NOT_FOUND",
    });
    expect(t.finished()).toMatchObject({
      op: "finished",
      jobId: "job-1",
      batchTotal: 2,
      timelineUploadId: expect.stringMatching(/^tl-/),
    });
    expect(t.finished()?.stopReason).toBeUndefined();
    expect(t.recorder.stats()).toMatchObject({ frames: 4, batches: 2 });
    // Request numbers only go up.
    const seqs = t.requests.flatMap((r) =>
      r.op === "upload_request" ? [r.requestSeq] : [],
    );
    expect(seqs).toEqual([...seqs].sort((a, b) => a - b));
    expect(new Set(seqs).size).toBe(seqs.length);
  });

  it("discards a recording of a node that succeeded under keepOnFailure", async () => {
    const t = fake({ mode: "keepOnFailure", frames: 2 });
    t.recorder.start();
    await t.until(() => t.captures() > 3);
    await t.recorder.finish("succeeded");
    expect(t.finished()).toMatchObject({ discard: true, batchTotal: 1 });
    expect(t.stored.some((s) => s.url.includes("/timeline"))).toBe(false);
  });

  it("keeps it under keepOnFailure when the node failed", async () => {
    const t = fake({ mode: "keepOnFailure", frames: 2 });
    t.recorder.start();
    await t.until(() => t.captures() > 3);
    await t.recorder.finish("failed");
    expect(t.finished()?.discard).toBeUndefined();
    expect(t.finished()?.timelineUploadId).toBeDefined();
  });

  it("stops at the quota and ends PARTIAL with the code", async () => {
    const t = fake({
      frames: 20,
      answer: (r) =>
        r.op === "upload_request"
          ? {
              ok: false,
              error: { code: "QUOTA_EXHAUSTED", message: "over the limit" },
            }
          : undefined,
    });
    t.recorder.start();
    await t.until(() => t.logs.some((l) => l.includes("QUOTA_EXHAUSTED")));
    const capturesAtStop = t.captures();
    await Bun.sleep(20);
    // No new frames are taken once stopped.
    expect(t.captures() - capturesAtStop).toBeLessThanOrEqual(1);
    await t.recorder.finish("failed");
    expect(t.finished()).toMatchObject({ stopReason: "QUOTA_EXHAUSTED" });
    expect(t.finished()?.timelineUploadId).toBeUndefined();
    expect(t.stored).toHaveLength(0);
  });

  it("retries a transient failure with a newer request and drops a stale answer", async () => {
    const t = fake({
      frames: 2,
      answer: (r, n) => {
        if (r.op !== "upload_request") return undefined;
        if (n === 1) return { ok: false, error: { code: "TIMEOUT" } };
        if (n === 2)
          return { ok: true, requestId: "someone-else", uploads: [] };
        return undefined;
      },
    });
    t.recorder.start();
    await t.until(() => t.captures() > 3);
    await t.recorder.finish("failed");
    // Two tries for batch 0, both failed: it is counted but not registered.
    expect(t.ops().filter((o) => o === "batch")).toHaveLength(0);
    expect(t.finished()).toMatchObject({ batchTotal: 1 });
    expect(t.logs.join("\n")).toContain("could not be uploaded");
    const ids = t.requests.flatMap((r) =>
      r.op === "upload_request" ? [r.requestId] : [],
    );
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("does not register a batch storage refused, nor use an unusable URL", async () => {
    const t = fake({ frames: 2, putStatus: () => 403 });
    t.recorder.start();
    await t.until(() => t.captures() > 3);
    await t.recorder.finish("failed");
    expect(t.ops()).not.toContain("batch");
    expect(t.finished()).toMatchObject({
      stopReason: "the timeline could not be uploaded",
    });

    const u = fake({
      frames: 2,
      answer: (r) =>
        r.op === "upload_request"
          ? {
              ok: true,
              requestId: r.requestId,
              uploads: r.batches.map((b) => ({
                batch: b.batch,
                uploadId: "u",
                url: "http://insecure.example/x",
                headers: {},
                expiresAt: new Date(Date.now() + 60_000).toISOString(),
              })),
            }
          : undefined,
    });
    u.recorder.start();
    await u.until(() => u.captures() > 3);
    await u.recorder.finish("failed");
    expect(u.stored).toHaveLength(0);
    expect(u.logs.join("\n")).toContain("unusable recording upload URL");
  });

  it("does not PUT to a URL that has already expired", async () => {
    const t = fake({
      frames: 2,
      answer: (r) =>
        r.op === "upload_request" && r.batches.length > 0
          ? {
              ok: true,
              requestId: r.requestId,
              uploads: r.batches.map((b) => ({
                batch: b.batch,
                uploadId: "u",
                url: "https://store.example/old",
                headers: {},
                expiresAt: new Date(Date.now() - 1_000).toISOString(),
              })),
            }
          : undefined,
    });
    t.recorder.start();
    await t.until(() => t.captures() > 3);
    await t.recorder.finish("failed");
    expect(t.stored.some((s) => s.url.includes("/old"))).toBe(false);
  });

  it("skips frames the capture withholds and marks a sensitive run", async () => {
    const t = fake({ frames: 0 });
    t.recorder.start();
    t.recorder.markSensitive();
    await t.until(() => t.captures() > 3);
    await t.recorder.finish("cancelled");
    expect(t.recorder.stats().frames).toBe(0);
    expect(t.recorder.stats().skipped).toBeGreaterThan(0);
    expect(t.ops()).not.toContain("batch");
    expect(t.finished()).toMatchObject({
      batchTotal: 0,
      stopReason: "the run was cancelled",
      touchedSensitive: true,
    });
  });

  it("stops at the duration and batch limits", async () => {
    const t = fake({ frames: 5, limits: { maxDurationMs: 0 } });
    t.recorder.start();
    await t.until(() => t.logs.some((l) => l.includes("4 hour limit")));
    await t.recorder.finish("failed");
    expect(t.finished()).toMatchObject({ batchTotal: 0 });

    const b = fake({ frames: 6, limits: { maxBatchNumber: 0 } });
    b.recorder.start();
    await b.until(() => b.logs.some((l) => l.includes("batch limit")));
    await b.recorder.finish("failed");
    expect(b.finished()).toMatchObject({
      batchTotal: 1,
      stopReason: "the recording reached its batch limit",
    });
  });

  it("stops at the size limit and leaves out a batch that is too large", async () => {
    const t = fake({ frames: 4, limits: { maxRecordingBytes: 10 } });
    t.recorder.start();
    await t.until(() => t.logs.some((l) => l.includes("size limit")));
    await t.recorder.finish("failed");
    expect(t.finished()?.stopReason).toBe(
      "the recording reached its size limit",
    );

    const big = fake({ frames: 2, limits: { maxBatchBytes: 1 } });
    big.recorder.start();
    await big.until(() => big.logs.some((l) => l.includes("too large")));
    await big.recorder.finish("failed");
    expect(big.ops()).not.toContain("batch");
  });

  it("refuses a timeline over its limit and caps the markers", async () => {
    const t = fake({
      frames: 1,
      limits: { maxTimelineBytes: 10, maxMarkers: 1 },
    });
    t.recorder.start();
    t.recorder.mark({ kind: "step_started", stepId: "a", stepPath: "0" });
    t.recorder.mark({ kind: "step_succeeded", stepId: "a", stepPath: "0" });
    await t.until(() => t.captures() > 2);
    await t.recorder.finish("failed");
    expect(t.finished()?.stopReason).toBe("timeline larger than 1 MiB");
  });

  it("keeps time for finished when a PUT outlasts the end's budget", async () => {
    const asked: string[] = [];
    const recorder = new SessionRecorder({
      jobId: "job-slow",
      settings: { mode: "always" },
      capture: async () => null,
      request: async (r) => {
        asked.push(r.op);
        if (r.op !== "upload_request") return { ok: true };
        return {
          ok: true,
          requestId: r.requestId,
          timelineUpload: {
            uploadId: "t-1",
            url: "https://store.example/timeline",
            headers: {},
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          },
        };
      },
      // Storage that never answers: only an abort ends the PUT.
      put: (_url, _headers, _body, signal) =>
        new Promise((_resolve, reject) =>
          signal.addEventListener("abort", () => reject(new Error("aborted")), {
            once: true,
          }),
        ),
      limits: { frameIntervalMs: 1 },
    });
    recorder.start();
    await Bun.sleep(5);
    const began = Date.now();
    await recorder.finish("failed", 300);
    expect(Date.now() - began).toBeLessThan(1_500);
    expect(asked).toEqual(["upload_request", "finished"]);
  });

  it("cuts the end short when hurried, still sending finished", async () => {
    const asked: string[] = [];
    const recorder = new SessionRecorder({
      jobId: "job-hurry",
      settings: { mode: "always" },
      capture: async () => null,
      request: async (r) => {
        asked.push(r.op);
        if (r.op !== "upload_request") return { ok: true };
        return {
          ok: true,
          requestId: r.requestId,
          timelineUpload: {
            uploadId: "t-1",
            url: "https://store.example/timeline",
            headers: {},
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          },
        };
      },
      put: (_url, _headers, _body, signal) =>
        new Promise((_resolve, reject) =>
          signal.addEventListener("abort", () => reject(new Error("aborted")), {
            once: true,
          }),
        ),
      limits: { frameIntervalMs: 1 },
    });
    recorder.start();
    await Bun.sleep(5);
    const hurry = new AbortController();
    const began = Date.now();
    const done = recorder.finish("succeeded", 30_000, hurry.signal);
    await Bun.sleep(50);
    hurry.abort();
    await done;
    expect(Date.now() - began).toBeLessThan(2_000);
    expect(asked).toEqual(["upload_request", "finished"]);
  });

  it("does nothing when it never started, and finishes once", async () => {
    const t = fake();
    await t.recorder.finish("failed");
    t.recorder.start();
    t.recorder.mark({ kind: "step_started", stepId: "a", stepPath: "0" });
    expect(t.requests).toHaveLength(0);
    expect(t.captures()).toBe(0);
  });

  it("survives a bridge that throws and a capture that throws", async () => {
    const requests: string[] = [];
    const recorder = new SessionRecorder({
      jobId: "job-x",
      settings: { mode: "always" },
      capture: async () => {
        throw new Error("no screen");
      },
      request: async (r) => {
        requests.push(r.op);
        throw new Error("bridge down");
      },
      put: async () => 200,
      limits: { frameIntervalMs: 1 },
    });
    recorder.start();
    await Bun.sleep(10);
    await recorder.finish("failed");
    expect(requests).toContain("finished");
  });
});

describe("fetchPut", () => {
  it("PUTs the body with the headers and returns the status", async () => {
    const seen: Array<{ method: string; body: string; type: string | null }> =
      [];
    const server = Bun.serve({
      port: 0,
      fetch: async (req) => {
        seen.push({
          method: req.method,
          body: await req.text(),
          type: req.headers.get("content-type"),
        });
        return new Response("ok", { status: 201 });
      },
    });
    try {
      const status = await fetchPut(
        `http://127.0.0.1:${server.port}/x`,
        { "content-type": "application/gzip" },
        new TextEncoder().encode("hello"),
        AbortSignal.timeout(5_000),
      );
      expect(status).toBe(201);
      expect(seen).toEqual([
        { method: "PUT", body: "hello", type: "application/gzip" },
      ]);
    } finally {
      await server.stop(true);
    }
  });
});

describe("the bridge's recording channel", () => {
  it("is offered only by an agent that has it", async () => {
    const base = {
      publishJobEvent: () => "sent",
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
    };
    expect(jobBridge(base)?.recordingRequest).toBeUndefined();
    const withIt = jobBridge({
      ...base,
      recordingRequest: async () => ({ ok: true, recordingId: "r" }),
    });
    expect(
      await withIt!.recordingRequest!({
        op: "finished",
        jobId: "j",
        batchTotal: 0,
      }),
    ).toEqual({ ok: true, recordingId: "r" });
  });

  it("reads only well-formed answers", () => {
    expect(recordingResponseOf(null)).toMatchObject({
      ok: false,
      error: { code: "RECORDING_UNAVAILABLE" },
    });
    expect(recordingResponseOf({ ok: false })).toMatchObject({
      ok: false,
      error: { code: "RECORDING_UNAVAILABLE" },
    });
    expect(
      recordingResponseOf({
        ok: false,
        error: { code: "QUOTA_EXHAUSTED", message: "x" },
      }),
    ).toEqual({ ok: false, error: { code: "QUOTA_EXHAUSTED", message: "x" } });
    expect(recordingResponseOf({ ok: true, uploads: "x" })).toMatchObject({
      ok: false,
    });
    expect(
      recordingResponseOf({ ok: true, uploads: [{ batch: "0" }] }),
    ).toMatchObject({ ok: false });
    expect(
      recordingResponseOf({ ok: true, timelineUpload: { uploadId: 1 } }),
    ).toMatchObject({ ok: false });
    expect(
      recordingResponseOf({
        ok: true,
        uploads: [
          {
            batch: 0,
            uploadId: "u",
            url: "https://x",
            headers: { a: 1 },
            expiresAt: "t",
          },
        ],
      }),
    ).toMatchObject({ ok: false });
    expect(
      recordingResponseOf({
        ok: true,
        requestId: "q",
        recordingId: "r",
        uploads: [
          {
            batch: 0,
            uploadId: "u",
            url: "https://x",
            headers: { a: "b" },
            expiresAt: "t",
          },
        ],
        timelineUpload: {
          uploadId: "t",
          url: "https://y",
          headers: {},
          expiresAt: "t",
        },
      }),
    ).toEqual({
      ok: true,
      requestId: "q",
      recordingId: "r",
      uploads: [
        {
          batch: 0,
          uploadId: "u",
          url: "https://x",
          headers: { a: "b" },
          expiresAt: "t",
        },
      ],
      timelineUpload: {
        uploadId: "t",
        url: "https://y",
        headers: {},
        expiresAt: "t",
      },
    });
  });
});
