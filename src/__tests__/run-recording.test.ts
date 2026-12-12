/**
 * Session recordings of a whole script (P5-13c): the runner over the real
 * manager, safety layer and SDK guard, with the SDK's in-memory desk.
 */
import { rmSync } from "node:fs";

import { afterEach, describe, expect, it } from "bun:test";

import {
  DESKTOP_SCRIPT_SCHEMA_HASH,
  type DesktopUiScript,
} from "@burdenoff/ui-engine/script";
import type {
  DeskBackend,
  DeskJobEvent,
  DeskJobEventEnvelope,
} from "@vibecontrols/plugin-sdk/desk";
import { createMemoryDeskBackend } from "@vibecontrols/plugin-sdk/desk/testing";

import { ConsentStore } from "../consent.js";
import { DESK_CONFIG, DeskManager, type DeskSafetyHooks } from "../manager.js";
import type { DeskRecordingRequest, DeskRecordingResponse } from "../record.js";
import { DeskRemote } from "../remote.js";
import { DeskRunner, extractRecording } from "../run.js";
import type { JobBridge } from "../run-events.js";
import { DeskSafety } from "../safety.js";
import { fakeHost, solidPng, tempDir } from "./helpers.js";

const APP = "notepad.exe";
const EDIT = {
  methods: [
    {
      kind: "uia" as const,
      app: APP,
      path: [
        { role: "Window", name: "Untitled - Notepad" },
        { role: "Edit", name: "Text editor" },
      ],
    },
  ],
};

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

interface Options {
  kind?: string;
  /** The agent offers the recording channel (default true). */
  channel?: boolean;
  /** What the screenshot returns: masked (default), unmasked, or nothing. */
  shot?: "masked" | "unmasked";
  /** Storage never answers a PUT (only an abort ends it). */
  hangingStore?: boolean;
}

async function setup(options: Options = {}) {
  const dataDir = tempDir();
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
  const memory = createMemoryDeskBackend();
  const scopes: Array<string[] | null> = [];
  const hooks: DeskSafetyHooks = {
    enforcesAppScope: true,
    activeApp: async () => ({ name: "Notepad", bundleId: APP }),
  };
  const desk: DeskBackend = {
    kind: options.kind ?? "x11",
    actions: memory.actions,
    capabilities: () => memory.capabilities!(),
    act: (action, context) => {
      if (action.type === "screenshot") {
        const scope = (context as { appScope?: { apps: string[] } }).appScope;
        scopes.push(scope ? [...scope.apps] : null);
        return Promise.resolve({
          ok: true,
          screenshotPng: solidPng(64, 48),
          ...(options.shot === "unmasked"
            ? { text: "secret fields were not masked" }
            : {}),
        });
      }
      return memory.act(action, context);
    },
  };
  h.providers.set("desk-test", { ...desk, ...hooks });
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  store.enrolRobot("pool", [APP, "notepad"], false);
  const safety = new DeskSafety({ store, manager, pollMs: 20 });
  safety.start(h.host);

  const events: DeskJobEventEnvelope[] = [];
  const asked: DeskRecordingRequest[] = [];
  const puts: string[] = [];
  const bridge: JobBridge = {
    publishJobEvent: (envelope) => {
      events.push(envelope);
      return "sent";
    },
    connectionEpoch: () => 1,
    contactAgeMs: () => 0,
    ...(options.channel === false
      ? {}
      : {
          recordingRequest: async (
            request: DeskRecordingRequest,
          ): Promise<DeskRecordingResponse> => {
            asked.push(request);
            if (request.op !== "upload_request") return { ok: true };
            const expiresAt = new Date(Date.now() + 300_000).toISOString();
            return {
              ok: true,
              requestId: request.requestId,
              recordingId: "rec-1",
              uploads: request.batches.map((b) => ({
                batch: b.batch,
                uploadId: `u-${request.requestSeq}-${b.batch}`,
                url: `https://store.example/${b.batch}`,
                headers: { "content-type": "application/gzip" },
                expiresAt,
              })),
              ...(request.timeline
                ? {
                    timelineUpload: {
                      uploadId: `t-${request.requestSeq}`,
                      url: "https://store.example/timeline",
                      headers: { "content-type": "application/json" },
                      expiresAt,
                    },
                  }
                : {}),
            };
          },
        }),
  };
  const runner = new DeskRunner({
    manager,
    safety,
    bridge: () => bridge,
    limits: { quiesceMs: 100 },
    recordingPut: (url, _headers, _body, signal) => {
      puts.push(url);
      if (!options.hangingStore) return Promise.resolve(200);
      return new Promise<number>((_resolve, reject) =>
        signal.addEventListener("abort", () => reject(new Error("aborted")), {
          once: true,
        }),
      );
    },
  });
  const remote = new DeskRemote(manager, safety, undefined, runner);
  cleanups.push(() => {
    runner.stop();
    safety.stop();
    rmSync(dataDir, { recursive: true, force: true });
  });

  const request = (
    body: DesktopUiScript,
    over: Record<string, unknown> = {},
  ) => ({
    deskContractVersion: 3,
    jobId: "job-1",
    deskId: "default",
    fencingToken: "5",
    idempotencyKey: "key-1",
    subject: {
      subjectKind: "workflow",
      subjectRef: "inv",
      subjectVersion: "1",
      displayName: "Invoices",
      apps: [],
    },
    script: body,
    schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
    allowShell: false,
    timeoutMs: 20_000,
    ...over,
  });
  const until = async (check: () => boolean, ms = 10_000) => {
    const deadline = Date.now() + ms;
    while (!check()) {
      if (Date.now() > deadline) throw new Error("not in time");
      await Bun.sleep(5);
    }
  };
  const logs = () =>
    events
      .map((e) => e.event)
      .filter(
        (e): e is Extract<DeskJobEvent, { kind: "log" }> => e.kind === "log",
      )
      .map((e) => e.message);
  return {
    manager,
    runner,
    remote,
    events,
    asked,
    puts,
    scopes,
    request,
    until,
    logs,
  };
}

const slow = (ms: number): DesktopUiScript => ({
  scriptVersion: 1,
  surface: "desktop",
  steps: [
    { id: "write", action: "setValue", target: EDIT, value: "Invoice 42" },
    { id: "wait", action: "waitFor", milliseconds: ms },
  ],
});

describe("extractRecording", () => {
  it("takes the setting out of the payload and leaves the rest", () => {
    expect(extractRecording({ a: 1 })).toEqual({
      runPayload: { a: 1 },
      recording: null,
    });
    expect(extractRecording("x")).toEqual({ runPayload: "x", recording: null });
    expect(extractRecording({ a: 1, recording: { mode: "always" } })).toEqual({
      runPayload: { a: 1 },
      recording: { mode: "always" },
    });
    expect(extractRecording({ recording: { mode: "off" } })).toEqual({
      runPayload: {},
      recording: null,
    });
    expect(() => extractRecording({ recording: { mode: "x" } })).toThrow(
      "recording.mode",
    );
  });
});

describe("a recorded script", () => {
  it("records app-scoped frames and finishes the recording after the job", async () => {
    const t = await setup();
    const ack = await t.remote.run(
      t.request(slow(1_400), { recording: { mode: "always" } }),
    );
    expect(ack).toMatchObject({ accepted: true });
    await t.until(() => t.asked.some((r) => r.op === "finished"));
    const finished = t.asked.find(
      (r): r is Extract<DeskRecordingRequest, { op: "finished" }> =>
        r.op === "finished",
    )!;
    expect(finished.jobId).toBe("job-1");
    expect(finished.batchTotal).toBeGreaterThanOrEqual(1);
    expect(finished.timelineUploadId).toMatch(/^t-/);
    expect(t.asked.some((r) => r.op === "batch")).toBe(true);
    expect(t.puts).toContain("https://store.example/timeline");
    // Every frame was taken under the person's app scope.
    expect(t.scopes.length).toBeGreaterThan(0);
    for (const scope of t.scopes) {
      expect([...(scope ?? [])].sort()).toEqual(["notepad", APP].sort());
    }
    // What a step types never reaches a recording request.
    expect(JSON.stringify(t.asked)).not.toContain("Invoice 42");
  }, 30_000);

  it("takes no frame while capture is suppressed for a secret step", async () => {
    const t = await setup();
    await t.remote.run(t.request(slow(900), { recording: { mode: "always" } }));
    await t.until(() => t.runner.current() !== null);
    t.manager.suppressCapture("desk-test", "default");
    const before = t.scopes.length;
    await t.until(() => t.runner.current() === null);
    expect(t.scopes.length - before).toBeLessThanOrEqual(1);
  }, 30_000);

  it("does not record a desk that cannot mask secret fields", async () => {
    const t = await setup({ kind: "macos" });
    await t.remote.run(t.request(slow(50), { recording: { mode: "always" } }));
    await t.until(() => t.runner.current() === null);
    expect(t.asked).toHaveLength(0);
    expect(t.logs().join("\n")).toContain("does not mask secret fields");
  }, 30_000);

  it("leaves out frames the desk says it could not mask", async () => {
    const t = await setup({ shot: "unmasked" });
    await t.remote.run(t.request(slow(700), { recording: { mode: "always" } }));
    await t.until(() => t.asked.some((r) => r.op === "finished"));
    expect(t.asked.some((r) => r.op === "batch")).toBe(false);
    expect(t.puts.filter((u) => !u.endsWith("/timeline"))).toHaveLength(0);
  }, 30_000);

  it("says so when the agent is too old to upload", async () => {
    const t = await setup({ channel: false });
    await t.remote.run(t.request(slow(50), { recording: { mode: "always" } }));
    await t.until(() => t.runner.current() === null);
    expect(t.logs().join("\n")).toContain("too old to upload recordings");
  }, 30_000);

  it("ends promptly when cancelled while the recording finishes", async () => {
    const t = await setup({ hangingStore: true });
    await t.remote.run(t.request(slow(300), { recording: { mode: "always" } }));
    // The script is over: its only batch is closed and uploading when the
    // recording's end starts, and storage never answers.
    await t.until(() => t.asked.some((r) => r.op === "upload_request"));
    const began = Date.now();
    expect(await t.remote.cancel({ jobId: "job-1" })).toMatchObject({
      cancelled: true,
    });
    await t.until(() => t.runner.current() === null, 10_000);
    expect(Date.now() - began).toBeLessThan(5_000);
    expect(t.asked.some((r) => r.op === "finished")).toBe(true);
  }, 30_000);

  it("records nothing when the request does not ask", async () => {
    const t = await setup();
    await t.remote.run(t.request(slow(300)));
    await t.until(() => t.runner.current() === null);
    await Bun.sleep(50);
    expect(t.asked).toHaveLength(0);
    expect(t.scopes).toHaveLength(0);
  }, 30_000);

  it("refuses a malformed setting as a bad request", async () => {
    const t = await setup();
    await expect(
      t.remote.run(t.request(slow(10), { recording: { mode: "sometimes" } })),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  }, 30_000);
});
