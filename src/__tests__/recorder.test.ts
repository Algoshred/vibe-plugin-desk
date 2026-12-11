/**
 * The recorder and the element picker (P2-04b) over the real manager, safety
 * layer and consent store, with the SDK's in-memory desk as the provider.
 */
import { rmSync } from "node:fs";

import { afterEach, describe, expect, it } from "bun:test";

import type {
  DeskAction,
  DeskBackend,
  DeskBackendResult,
  DeskMatch,
  DeskPickPointOptions,
  DeskPickPointResult,
  DeskRecordingState,
} from "@vibecontrols/plugin-sdk/desk";
import { createMemoryDeskBackend } from "@vibecontrols/plugin-sdk/desk/testing";

import { ConsentStore } from "../consent.js";
import {
  DESK_CONFIG,
  DeskManager,
  type DeskAppInfo,
  type DeskPoint,
  type DeskRecordInput,
  type DeskSafetyHooks,
} from "../manager.js";
import { decodePng, encodePng, SCREEN_PNG_LIMITS } from "../png.js";
import {
  DeskRecorder,
  type RecordBridge,
  type RecordEnvelope,
  recordBridge,
  type RecorderLimits,
} from "../recorder.js";
import { DeskRemote, DeskRemoteError } from "../remote.js";
import { DeskRunner } from "../run.js";
import { DeskSafety } from "../safety.js";
import { fakeHost, tempDir } from "./helpers.js";

const APP = "notepad.exe";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

/** An 800 by 600 screen whose pixels encode their position. */
function screen(): Uint8Array {
  const width = 800;
  const height = 600;
  const rgb = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const at = (y * width + x) * 3;
      rgb[at] = x & 0xff;
      rgb[at + 1] = y & 0xff;
      rgb[at + 2] = 7;
    }
  }
  return encodePng({ width, height, rgb });
}
const SCREEN = screen();

interface SetupOptions {
  kind?: string;
  config?: Record<string, string>;
  /** Approve the workflow beforehand (default: a workspace robot for Notepad). */
  robot?: { apps?: string[] | null } | false;
  /** The provider reports the person's input in detail. */
  local?: boolean;
  /** Actions the provider offers (default: every one). */
  actions?: DeskAction["type"][];
  /** Target kinds `find` takes (default: the memory desk's). */
  targetKinds?: string[];
  limits?: Partial<RecorderLimits>;
  bridge?: "none" | "closed";
  front?: DeskAppInfo | null;
  pickPoint?: (
    options: DeskPickPointOptions,
  ) => Promise<DeskPickPointResult | null>;
  showRecording?: (state: DeskRecordingState | null) => void;
  enforcesAppScope?: boolean;
  /** Override one action's answer. */
  answer?: (action: DeskAction) => DeskBackendResult | undefined;
}

async function setup(options: SetupOptions = {}) {
  const dataDir = tempDir();
  const config: Record<string, string> = {
    [DESK_CONFIG.remoteControl]: "on",
    ...options.config,
  };
  const h = fakeHost(config);
  const memory = createMemoryDeskBackend({
    kind: options.kind ?? "x11",
    ...(options.actions ? { actions: options.actions } : {}),
    ...(options.targetKinds
      ? { capabilities: { targetKinds: options.targetKinds as never } }
      : {}),
  });
  const seen: DeskAction[] = [];
  let local: ((input: DeskRecordInput) => void) | null = null;
  const front = {
    app:
      options.front === undefined
        ? ({ name: "Notepad", bundleId: APP } as DeskAppInfo | null)
        : options.front,
  };
  const hooks: DeskSafetyHooks = {
    enforcesAppScope: options.enforcesAppScope ?? true,
    activeApp: async () => front.app,
    ...(options.local
      ? {
          onRecordInput: (listener: (input: DeskRecordInput) => void) => {
            local = listener;
            return () => (local = null);
          },
        }
      : {}),
    ...(options.pickPoint ? { pickPoint: options.pickPoint } : {}),
    showRecording: options.showRecording ?? (() => undefined),
  };
  const desk: DeskBackend = {
    kind: memory.kind,
    actions: memory.actions,
    capabilities: () => memory.capabilities!(),
    act: async (action, context) => {
      seen.push(action);
      const custom = options.answer?.(action);
      if (custom) return custom;
      if (action.type === "screenshot")
        return { ok: true, screenshotPng: SCREEN };
      if (action.type === "find") {
        const result = await memory.act(action, context);
        // Give the match the selector a desktop provider reports.
        return {
          ...result,
          matches: result.matches?.map((m) => ({
            ...m,
            selector: {
              by: "selector" as const,
              platform: "uia" as const,
              app: APP,
              window: { title: "Untitled - Notepad" },
              path: [{ role: m.role, ...(m.name ? { name: m.name } : {}) }],
            },
          })),
        };
      }
      return memory.act(action, context);
    },
  };
  h.providers.set("desk-test", { ...desk, ...hooks });
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  if (options.robot !== false) {
    const { apps = [APP, "notepad"] } = options.robot ?? {};
    store.enrolRobot("pool", apps, false);
  }
  const safety = new DeskSafety({ store, manager, pollMs: 20 });
  safety.start(h.host);

  const events: RecordEnvelope[] = [];
  const link = { open: options.bridge !== "closed" };
  const bridge: RecordBridge = {
    publishRecordEvent: (envelope) => {
      if (!link.open) return "closed";
      events.push(structuredClone(envelope));
      return "sent";
    },
  };
  let clock = Date.now();
  const recorder = new DeskRecorder({
    manager,
    safety,
    bridge: () => (options.bridge === "none" ? null : bridge),
    limits: { tickMs: 20, textIdleMs: 60, lookMs: 1_000, ...options.limits },
    now: () => clock,
  });
  const runner = new DeskRunner({
    manager,
    safety,
    bridge: () => null,
    canRecord: (provider) => recorder.canRecord(provider),
  });
  const remote = new DeskRemote(manager, safety, undefined, runner, recorder);
  cleanups.push(() => {
    recorder.stopAll();
    runner.stop();
    safety.stop();
    rmSync(dataDir, { recursive: true, force: true });
  });

  const subject = {
    subjectKind: "workflow",
    subjectRef: "inv",
    subjectVersion: "1",
    displayName: "Invoices",
    apps: [],
  };
  const start = (over: Record<string, unknown> = {}) =>
    remote.recordStart({
      deskContractVersion: 3,
      jobId: "job-1",
      idempotencyKey: "key-1",
      deskId: "default",
      fencingToken: "5",
      recordingId: "rec-1",
      subject,
      ...over,
    });
  const stop = (over: Record<string, unknown> = {}) =>
    remote.recordStop({
      deskContractVersion: 3,
      recordingId: "rec-1",
      subject,
      ...over,
    });
  const pick = (over: Record<string, unknown> = {}, signal?: AbortSignal) =>
    remote.pick(
      {
        deskContractVersion: 3,
        deskId: "default",
        fencingToken: "5",
        subject,
        timeoutMs: 2_000,
        ...over,
      },
      signal ? { signal } : undefined,
    );
  const until = async (check: () => boolean, ms = 4_000) => {
    const deadline = Date.now() + ms;
    while (!check()) {
      if (Date.now() > deadline) {
        throw new Error(`not in time: ${JSON.stringify(events).slice(-800)}`);
      }
      await Bun.sleep(5);
    }
  };
  const kinds = () => events.map((e) => e.event.kind);
  /** Send takeover input through the desk's real input path. */
  const takeover = (action: DeskAction, token = "6") =>
    manager.input("default", token, action, {
      provider: "desk-test",
      timeoutMs: 1_000,
    });
  return {
    ...h,
    manager,
    store,
    safety,
    recorder,
    remote,
    memory,
    seen,
    events,
    link,
    front,
    start,
    stop,
    pick,
    until,
    kinds,
    takeover,
    subject,
    local: (input: DeskRecordInput) => local?.(input),
    hasLocal: () => local !== null,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

const EDITOR: DeskPoint = { x: 100, y: 100 };
const PASSWORD: DeskPoint = { x: 560, y: 580 };

describe("starting a recording", () => {
  it("starts with the takeover and local sources and answers again for a repeat", async () => {
    const t = await setup({ local: true });
    const answer = await t.start();
    expect(answer).toMatchObject({
      ok: true,
      recordingId: "rec-1",
      sources: ["takeover", "local"],
      crops: true,
      maxSeconds: 1800,
    });
    expect(t.hasLocal()).toBe(true);
    expect(await t.start()).toMatchObject({ ok: true, recordingId: "rec-1" });
    expect(t.recorder.current()).toMatchObject({
      recordingId: "rec-1",
      holderKind: "workflow",
    });
    const health = await t.remote.health();
    expect(health["recording"]).toMatchObject({ recordingId: "rec-1" });
    expect(t.audit.some((a) => a.event === "desk.record.started")).toBe(true);
  });

  it("refuses a second recording and an ended one", async () => {
    const t = await setup();
    await t.start();
    const other = await t.start({ recordingId: "rec-2" });
    expect(other).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    await t.stop();
    expect(await t.start()).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
  });

  it("refuses without remote control, with the kill switch, or without approval", async () => {
    const off = await setup({ config: { [DESK_CONFIG.remoteControl]: "off" } });
    expect(await off.start()).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    const killed = await setup({ config: { [DESK_CONFIG.killSwitch]: "on" } });
    expect(await killed.start()).toMatchObject({
      ok: false,
      error: { code: "KILL_SWITCH" },
    });
    const unknown = await setup({ robot: false });
    expect(await unknown.start()).toMatchObject({
      ok: false,
      error: { code: "CONSENT_REQUIRED" },
    });
    // The request waits for the person, as any other request does.
    expect(JSON.stringify(unknown.store.read())).toContain("inv");
  });

  it("refuses a token below the fence, an old agent and a desk it cannot record", async () => {
    const t = await setup();
    await t.manager.raiseFence("default", 9n, "desk-test");
    expect(await t.start()).toMatchObject({
      ok: false,
      error: { code: "STALE_FENCING_TOKEN" },
    });
    const old = await setup({ bridge: "none" });
    expect(await old.start()).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_ON_DESK" },
    });
    const blind = await setup({ actions: ["click", "type", "find"] });
    expect(await blind.start()).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_ON_DESK" },
    });
    expect(blind.recorder.canRecord("desk-test")).toBe(false);
    const caps = await blind.remote.health({
      payload: { deskContractVersion: 3 },
    });
    expect(caps["capabilities"]).toMatchObject({ recorder: false });
    const caps2 = await t.remote.health({
      payload: { deskContractVersion: 3 },
    });
    expect(caps2["capabilities"]).toMatchObject({ recorder: true });
  });

  it("refuses a malformed request", async () => {
    const t = await setup();
    await expect(t.start({ recordingId: "bad id" })).rejects.toBeInstanceOf(
      DeskRemoteError,
    );
    await expect(t.start({ deskId: 5 })).rejects.toThrow("deskId");
    await expect(t.start({ provider: "bad provider" })).rejects.toThrow(
      "provider",
    );
    await expect(t.start({ fencingToken: "x" })).rejects.toThrow(
      "fencingToken",
    );
    await expect(t.start({ options: "x" })).rejects.toThrow("options");
    await expect(t.start({ options: { crops: "yes" } })).rejects.toThrow(
      "crops",
    );
    await expect(t.start({ options: { maxSeconds: 0 } })).rejects.toThrow(
      "maxSeconds",
    );
    await expect(t.remote.recordStart([])).rejects.toThrow("JSON object");
    await expect(t.remote.recordStop({ recordingId: "" })).rejects.toThrow(
      "recordingId",
    );
    await expect(t.remote.recordStop("x")).rejects.toThrow("JSON object");
    await expect(t.remote.pick([])).rejects.toThrow("JSON object");
    await expect(t.pick({ mode: "hover" })).rejects.toThrow("mode");
    await expect(t.pick({ mode: "point", x: -1, y: 2 })).rejects.toThrow(
      "point mode",
    );
    await expect(t.pick({ timeoutMs: "soon" })).rejects.toThrow("timeoutMs");
  });

  it("answers both copies of a start sent twice at once", async () => {
    const t = await setup();
    const [a, b] = await Promise.all([t.start(), t.start()]);
    expect(a).toMatchObject({ ok: true, recordingId: "rec-1" });
    expect(b).toMatchObject({ ok: true, recordingId: "rec-1" });
    const [c] = await Promise.all([
      t.stop(),
      t.start({ recordingId: "rec-2" }),
    ]);
    expect(c).toMatchObject({ ok: true });
  });

  it("refuses, and keeps nothing running, when the provider cannot watch input", async () => {
    const t = await setup();
    const provider = t.providers.get("desk-test") as Record<string, unknown>;
    provider["onRecordInput"] = () => {
      throw new Error("no accessibility permission");
    };
    expect(await t.start()).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    expect(t.recorder.current()).toBeNull();
    delete provider["onRecordInput"];
    expect(await t.start({ recordingId: "rec-2" })).toMatchObject({ ok: true });
  });

  it("says it cannot record through an agent without recorder events", async () => {
    const t = await setup({ bridge: "none" });
    expect(t.recorder.canRecord("desk-test")).toBe(false);
  });

  it("caps the length and honours crops: false", async () => {
    const t = await setup();
    const answer = await t.start({
      options: { maxSeconds: 99_999, crops: false },
    });
    expect(answer).toMatchObject({ ok: true, maxSeconds: 3600, crops: false });
  });

  it("answers DESK_OFFLINE without a recorder", async () => {
    const t = await setup();
    const bare = new DeskRemote(t.manager, t.safety);
    await expect(bare.recordStart({})).rejects.toThrow("cannot record");
    await expect(bare.recordStop({})).rejects.toThrow("cannot record");
    await expect(bare.pick({})).rejects.toThrow("cannot record");
  });
});

describe("recording takeover input", () => {
  it("captures a click with its element, selector and a masked-screen crop", async () => {
    const t = await setup();
    await t.start();
    const result = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(result.ok).toBe(true);
    await t.until(() => t.kinds().includes("pointer"));
    expect(t.kinds()).toEqual(["window", "pointer"]);
    expect(t.events.map((e) => e.seq)).toEqual([1, 2]);
    const windowEvent = t.events[0]!.event;
    expect(windowEvent).toMatchObject({
      kind: "window",
      window: { app: APP, title: "Untitled - Notepad" },
    });
    const pointer = t.events[1]!.event;
    if (pointer.kind !== "pointer") throw new Error("not a pointer event");
    expect(pointer.point).toEqual(EDITOR);
    expect(pointer.button).toBe("left");
    expect(pointer.target).toMatchObject({ role: "Edit", name: "Text editor" });
    expect(pointer.target?.value).toBeUndefined();
    expect(pointer.target?.selector?.platform).toBe("uia");
    const crop = decodePng(
      Buffer.from(pointer.cropPngBase64!, "base64"),
      SCREEN_PNG_LIMITS,
    );
    expect([crop.width, crop.height]).toEqual([64, 64]);
    // The editor is larger than a crop: centred on the click (100, 100).
    expect([...crop.rgb.subarray(0, 3)]).toEqual([68, 68, 7]);
    // The find and the screenshot carried the subject's app scope.
    expect(t.seen.some((a) => a.type === "find")).toBe(true);
    expect(t.seen.filter((a) => a.type === "click")).toHaveLength(1);
  });

  it("groups typed text, and never sends what was typed into a password field", async () => {
    const t = await setup();
    await t.start();
    await t.takeover({ type: "click", target: { by: "point", ...PASSWORD } });
    await t.takeover({ type: "type", text: "Tr0ub4" });
    await t.takeover({ type: "type", text: "dor&3" });
    await t.takeover({ type: "key", keys: ["Enter"] });
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    await t.takeover({ type: "type", text: "hello " });
    await t.takeover({ type: "key", keys: ["w"] });
    await t.takeover({ type: "key", keys: ["ctrl", "s"] });
    await t.until(() => t.kinds().filter((k) => k === "key").length === 2);
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("Tr0ub4");
    expect(json).not.toContain("dor&3");
    const texts = t.events.map((e) => e.event).filter((e) => e.kind === "text");
    expect(texts[0]).toMatchObject({
      masked: true,
      target: { name: "Password" },
    });
    expect(texts[1]).toMatchObject({
      text: "hello w",
      target: { name: "Text editor" },
    });
    const keys = t.events.map((e) => e.event).filter((e) => e.kind === "key");
    expect(keys).toEqual([
      expect.objectContaining({ keys: ["Enter"] }),
      expect.objectContaining({ keys: ["ctrl", "s"] }),
    ]);
    const summary = await t.stop();
    expect(summary).toMatchObject({ ok: true, reason: "stopped", masked: 1 });
  });

  it("masks text typed after a key that can move the focus", async () => {
    const t = await setup();
    await t.start();
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    await t.takeover({ type: "type", text: "alice" });
    await t.takeover({ type: "key", keys: ["Tab"] });
    await t.takeover({ type: "type", text: "hunter2xyz" });
    await t.stop();
    expect(JSON.stringify(t.events)).not.toContain("hunter2xyz");
    const texts = t.events.map((e) => e.event).filter((e) => e.kind === "text");
    expect(texts[0]).toMatchObject({ text: "alice" });
    expect(texts[1]).toEqual({
      kind: "text",
      at: expect.any(String),
      masked: true,
    });
  });

  it("drops text typed in an app off the list even when an allowed one is in front later", async () => {
    const t = await setup();
    await t.start();
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    t.front.app = { name: "KeePass", bundleId: "keepass.exe" };
    await t.takeover({ type: "type", text: "vault-secret" });
    t.front.app = { name: "Notepad", bundleId: APP };
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    await t.stop();
    expect(JSON.stringify(t.events)).not.toContain("vault-secret");
    expect(t.kinds()).not.toContain("text");
  });

  it("sends typed text once the typing pauses", async () => {
    const t = await setup();
    await t.start();
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    await t.takeover({ type: "type", text: "draft" });
    await Bun.sleep(40);
    t.advance(500);
    await t.until(() => t.kinds().includes("text"));
    expect(t.events.at(-1)!.event).toMatchObject({
      kind: "text",
      text: "draft",
    });
  });

  it("sends a long text without waiting for a pause", async () => {
    const t = await setup({ limits: { textChars: 5 } });
    await t.start();
    await t.takeover({ type: "type", text: "abcdefgh" });
    await t.until(() => t.kinds().includes("text"));
  });

  it("drops input while an app off the allow list is in front", async () => {
    const t = await setup();
    await t.start();
    t.front.app = { name: "Mail", bundleId: "mail.exe" };
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    await t.takeover({ type: "key", keys: ["Enter"] });
    await t.takeover({ type: "type", text: "private" });
    const summary = await t.stop();
    expect(t.events).toHaveLength(0);
    expect(summary).toMatchObject({ outside: 3, events: 0 });
    // No app in front counts as off the list too.
    expect(
      await t.safety.appVisible(
        [APP],
        "desk-test",
        new AbortController().signal,
      ),
    ).toBe(false);
    t.front.app = null;
    expect(
      await t.safety.appVisible(
        [APP],
        "desk-test",
        new AbortController().signal,
      ),
    ).toBe(false);
    expect(
      await t.safety.appVisible(
        null,
        "desk-test",
        new AbortController().signal,
      ),
    ).toBe(true);
  });

  it("drops a click an app-scoped provider refuses to look at", async () => {
    const t = await setup({
      answer: (action) =>
        action.type === "find"
          ? {
              ok: false,
              error: {
                code: "LOCAL_CONSENT_OFF",
                message: "app 'mail.exe' is not on the allow list",
              },
            }
          : undefined,
    });
    await t.start();
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    const summary = await t.stop();
    expect(t.kinds()).not.toContain("pointer");
    expect(summary).toMatchObject({ outside: 1 });
  });

  it("records a click without an element or a crop on a desk that cannot give them", async () => {
    const t = await setup({ kind: "macos", targetKinds: ["ref", "window"] });
    await t.start();
    await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
      button: "right",
      count: 2,
    });
    await t.until(() => t.kinds().includes("pointer"));
    const pointer = t.events.find((e) => e.event.kind === "pointer")!.event;
    expect(pointer).toEqual({
      kind: "pointer",
      at: expect.any(String),
      point: EDITOR,
      button: "right",
      count: 2,
    });
  });

  it("keeps no crop from a screenshot the desk could not mask", async () => {
    for (const [kind, text] of [
      ["x11", "masking failed"],
      [
        "windows",
        "secret fields were not masked: UI Automation is unavailable",
      ],
    ] as const) {
      const t = await setup({
        kind,
        answer: (action) =>
          action.type === "screenshot"
            ? { ok: true, screenshotPng: SCREEN, text }
            : undefined,
      });
      await t.start();
      await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
      await t.until(() => t.kinds().includes("pointer"));
      const pointer = t.events.find((e) => e.event.kind === "pointer")!.event;
      expect("cropPngBase64" in pointer).toBe(false);
    }
  });

  it("limits the rate to 10 events a second and counts what it drops", async () => {
    const t = await setup({ limits: { backlog: 100 } });
    await t.start();
    for (let i = 0; i < 15; i++)
      await t.takeover({ type: "key", keys: ["F5"] });
    const summary = await t.stop();
    expect(t.events.length).toBe(10);
    expect(summary).toMatchObject({ events: 10, dropped: 6 });
  });

  it("drops input when too much waits to be captured", async () => {
    const t = await setup({ limits: { backlog: 1 } });
    await t.start();
    await Promise.all([
      t.takeover({ type: "key", keys: ["F1"] }),
      t.takeover({ type: "key", keys: ["F2"] }),
      t.takeover({ type: "key", keys: ["F3"] }),
    ]);
    const summary = await t.stop();
    expect(summary["dropped"]).toBeGreaterThan(0);
  });

  it("removes the crop, then the selector, from an event over the size cap", async () => {
    const t = await setup({ limits: { eventBytes: 700 } });
    await t.start();
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    await t.until(() => t.kinds().includes("pointer"));
    const pointer = t.events.find((e) => e.event.kind === "pointer")!.event;
    expect("cropPngBase64" in pointer).toBe(false);
    const tiny = await setup({ limits: { eventBytes: 60 } });
    await tiny.start();
    await tiny.takeover({ type: "key", keys: ["F5"] });
    const summary = await tiny.stop();
    expect(summary).toMatchObject({ events: 0 });
    expect(summary["dropped"]).toBeGreaterThan(0);
  });

  it("keeps events while the bridge is down and sends them in order after", async () => {
    const t = await setup({ bridge: "closed", limits: { queueEvents: 2 } });
    await t.start();
    await t.takeover({ type: "key", keys: ["F1"] });
    await t.takeover({ type: "key", keys: ["F2"] });
    await t.takeover({ type: "key", keys: ["F3"] });
    await Bun.sleep(30);
    expect(t.events).toHaveLength(0);
    t.link.open = true;
    await t.until(() => t.events.length === 2);
    expect(t.events.map((e) => e.seq)).toEqual([3, 4]);
    const summary = await t.stop();
    expect(summary).toMatchObject({ events: 2 });
  });

  it("drops an event the agent refuses", async () => {
    const t = await setup();
    let refused = 0;
    const strict = new DeskRecorder({
      manager: t.manager,
      safety: t.safety,
      bridge: () => ({
        publishRecordEvent: () => {
          refused += 1;
          throw new Error("a desk.record.event needs an event of a known kind");
        },
      }),
    });
    cleanups.push(() => strict.stopAll());
    await strict.start({
      deskContractVersion: 3,
      deskId: "default",
      recordingId: "rec-x",
      subject: t.subject,
    });
    await t.takeover({ type: "key", keys: ["F1"] });
    const summary = await strict.stop({ recordingId: "rec-x" });
    // The window event and the key event: both refused, both dropped.
    expect(refused).toBe(2);
    expect(summary).toMatchObject({ events: 0, dropped: 2 });
  });
});

describe("recording the person at the machine", () => {
  it("records local input in detail from a provider that reports it", async () => {
    const t = await setup({ local: true, kind: "macos" });
    await t.start();
    t.local({ kind: "pointer", ...PASSWORD, button: "left" });
    t.local({ kind: "text", text: "s3cr" });
    t.local({ kind: "text", text: "et", secret: true });
    t.local({ kind: "key", keys: ["Tab"] });
    t.local({ kind: "pointer", ...EDITOR, button: "middle" });
    t.local({ kind: "key", keys: ["shift", "a"] });
    t.local({ kind: "key", keys: [" "] });
    t.local({ kind: "key", keys: ["\u0000bad"] });
    await t.until(() => t.kinds().filter((k) => k === "pointer").length === 2);
    await t.stop();
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("s3cr");
    // macOS unscoped screenshots are not vouched for: no crop leaves the machine.
    expect(json).not.toContain("cropPngBase64");
    const texts = t.events.map((e) => e.event).filter((e) => e.kind === "text");
    expect(texts[0]).toMatchObject({ masked: true });
    // Native `onRecordInput` `key` events carry no `fieldSecret` metadata and
    // therefore mask fail-closed even after clicking a named Edit field (DR10).
    expect(texts[1]).toMatchObject({
      masked: true,
      target: { name: "Text editor" },
    });
    expect("text" in texts[1]!).toBe(false);
    expect(t.hasLocal()).toBe(false);
  });
});

describe("ending a recording", () => {
  it("ends at once when the kill switch is pressed", async () => {
    const t = await setup();
    await t.start();
    t.safety.kill("test");
    await t.until(() => t.recorder.current() === null);
    expect(await t.stop()).toMatchObject({ ok: true, reason: "kill_switch" });
    expect(t.audit.some((a) => a.event === "desk.record.stopped")).toBe(true);
  });

  it("ends when the approval is withdrawn, or remote control is turned off", async () => {
    const t = await setup();
    await t.start();
    t.store.leaveRobot();
    await t.until(() => t.recorder.current() === null);
    expect(await t.stop()).toMatchObject({ reason: "consent_revoked" });
    const u = await setup();
    await u.start();
    u.config[DESK_CONFIG.remoteControl] = "off";
    await u.until(() => u.recorder.current() === null);
    expect(await u.stop()).toMatchObject({ reason: "remote_control_off" });
  });

  it("ends at its time limit and drops text not yet sent", async () => {
    const t = await setup();
    await t.start({ options: { maxSeconds: 1 } });
    await t.takeover({ type: "type", text: "unsent" });
    t.advance(2_000);
    await t.until(() => t.recorder.current() === null);
    expect(JSON.stringify(t.events)).not.toContain("unsent");
    expect(await t.stop()).toMatchObject({ reason: "time_limit" });
  });

  it("stops only for the recording's own requester, and answers an unknown id", async () => {
    const t = await setup();
    await t.start();
    const other = await t.stop({
      subject: { ...t.subject, subjectRef: "other" },
    });
    expect(other).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    expect(await t.stop({ subject: undefined })).toMatchObject({
      ok: true,
      reason: "stopped",
    });
    expect(await t.stop({ recordingId: "rec-9" })).toMatchObject({
      ok: false,
      error: { code: "TARGET_NOT_FOUND" },
    });
  });

  it("forgets the oldest ended recordings", async () => {
    const t = await setup({ limits: { endedRecordings: 1 } });
    await t.start();
    await t.stop();
    await t.start({ recordingId: "rec-2" });
    await t.stop({ recordingId: "rec-2" });
    expect(await t.stop()).toMatchObject({
      ok: false,
      error: { code: "TARGET_NOT_FOUND" },
    });
  });

  it("ends with the plugin and refuses to start after", async () => {
    const t = await setup();
    await t.start();
    t.recorder.stopAll();
    await t.until(() => t.recorder.current() === null);
    expect(await t.stop()).toMatchObject({ reason: "plugin_stopped" });
    expect(await t.start({ recordingId: "rec-3" })).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
    expect(await t.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
  });

  it("records for an approved Steward too", async () => {
    const t = await setup({ robot: false });
    const steward = {
      id: "stw-1",
      name: "Ada",
      grantId: "g1",
      grantVersion: "1",
      apps: [APP],
    };
    t.store.recordPending(steward);
    t.store.approve("stw-1", [APP]);
    const answer = await t.remote.recordStart({
      deskId: "default",
      recordingId: "rec-s",
      steward,
    });
    expect(answer).toMatchObject({ ok: true });
    expect(t.recorder.current()).toMatchObject({ holderKind: "steward" });
    expect(
      await t.remote.recordStop({ recordingId: "rec-s", steward }),
    ).toMatchObject({ ok: true });
  });
});

describe("picking an element", () => {
  it("answers the masked element at a named point, highlights it and adds a crop", async () => {
    const t = await setup();
    const answer = await t.pick({ mode: "point", ...EDITOR });
    expect(answer).toMatchObject({
      ok: true,
      point: EDITOR,
      match: { role: "Edit", name: "Text editor" },
    });
    const match = answer["match"] as DeskMatch;
    expect(match.value).toBeUndefined();
    expect(typeof answer["cropPngBase64"]).toBe("string");
    const highlight = t.seen.find((a) => a.type === "highlight");
    expect(highlight).toMatchObject({
      target: { by: "ref", ref: match.ref },
      durationMs: 1000,
    });
    expect(t.audit.some((a) => a.event === "desk.pick")).toBe(true);
  });

  it("takes the next takeover click, which never reaches the app", async () => {
    const t = await setup();
    const answer = t.pick();
    await Bun.sleep(30);
    const clicks = () => t.seen.filter((a) => a.type === "click").length;
    const input = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(input.ok).toBe(true);
    expect(await answer).toMatchObject({ ok: true, point: EDITOR });
    expect(clicks()).toBe(0);
    // Once picked, clicks reach the app again.
    await t.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    expect(clicks()).toBe(1);
  });

  it("uses the provider's own picker when it has one", async () => {
    const t = await setup({ pickPoint: async () => ({ x: 100, y: 100 }) });
    expect(await t.pick()).toMatchObject({ ok: true, point: EDITOR });
    const nobody = await setup({ pickPoint: async () => null });
    expect(await nobody.pick()).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT" },
    });
    const broken = await setup({
      pickPoint: async () => ({ x: Number.NaN, y: 1 }),
    });
    expect(await broken.pick({ timeoutMs: 1_000 })).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT" },
    });
    const fractional = await setup({
      pickPoint: async () => ({ x: 100.4, y: 99.6 }),
    });
    expect(await fractional.pick({ timeoutMs: 1_000 })).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT" },
    });
  });

  it("times out when nobody points, and stops when the request is cancelled", async () => {
    const t = await setup();
    expect(await t.pick({ timeoutMs: 1_000 })).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT" },
    });
    const abort = new AbortController();
    const pending = t.pick({ timeoutMs: 60_000 }, abort.signal);
    await Bun.sleep(20);
    abort.abort();
    expect(await pending).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT", message: "the pick was cancelled" },
    });
  });

  it("refuses a second pick, a desk without find, and a point with nothing there", async () => {
    const t = await setup();
    const first = t.pick({ timeoutMs: 1_000 });
    expect(await t.pick()).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    await first;
    const blind = await setup({ targetKinds: ["ref", "window"] });
    expect(await blind.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_ON_DESK" },
    });
    const empty = await setup({
      answer: (action) =>
        action.type === "find" ? { ok: true, matches: [] } : undefined,
    });
    expect(await empty.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "TARGET_NOT_FOUND", detail: { matches: 0 } },
    });
    const failing = await setup({
      answer: (action) =>
        action.type === "find"
          ? { ok: false, error: { code: "TIMEOUT", message: "slow" } }
          : undefined,
    });
    expect(await failing.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT" },
    });
  });

  it("refuses without approval, below the fence, or with an app off the list in front", async () => {
    const t = await setup({ robot: false });
    expect(await t.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "CONSENT_REQUIRED" },
    });
    const fenced = await setup();
    await fenced.manager.raiseFence("default", 9n, "desk-test");
    expect(await fenced.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "STALE_FENCING_TOKEN" },
    });
    const scopeless = await setup({ enforcesAppScope: false });
    expect(await scopeless.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
    expect(await scopeless.start()).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
    // A robot enrolled for every app has no list to keep to.
    const everyApp = await setup({
      enforcesAppScope: false,
      robot: { apps: null },
    });
    expect(await everyApp.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: true,
    });
    const outside = await setup({
      answer: (action) =>
        action.type === "find"
          ? {
              ok: false,
              error: {
                code: "LOCAL_CONSENT_OFF",
                message: "app 'mail.exe' is not on the allow list",
              },
            }
          : undefined,
    });
    expect(await outside.pick({ mode: "point", ...EDITOR })).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
  });

  it("refuses when the approval ends while the person points", async () => {
    const t = await setup({
      pickPoint: async () => {
        t2.store.leaveRobot();
        return EDITOR;
      },
    });
    const t2 = t;
    expect(await t.pick()).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
  });
});

describe("the agent's bridge service", () => {
  it("is read only when it can send recorder events", () => {
    expect(recordBridge(null)).toBeNull();
    expect(recordBridge({})).toBeNull();
    const sent: unknown[] = [];
    const bridge = recordBridge({
      publishRecordEvent(envelope: unknown) {
        sent.push(envelope);
        return sent.length === 1 ? "sent" : "maybe";
      },
    })!;
    const envelope: RecordEnvelope = {
      recordingId: "r",
      seq: 1,
      event: { kind: "key", at: "now", keys: ["F1"] },
    };
    expect(bridge.publishRecordEvent(envelope)).toBe("sent");
    expect(bridge.publishRecordEvent(envelope)).toBe("closed");
  });
});

describe("the takeover input tap", () => {
  it("lets input through when a tap fails, and inspect refuses what it is not for", async () => {
    const t = await setup();
    const stop = t.manager.tapInput({
      intercept: () => {
        throw new Error("broken");
      },
      applied: () => {
        throw new Error("broken");
      },
    });
    const result = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(result.ok).toBe(true);
    stop();
    const refused = await t.manager.inspect(
      "desk-test",
      "default",
      { type: "click", target: { by: "point", x: 1, y: 1 } },
      { timeoutMs: 100 },
    );
    expect(refused).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_ON_DESK" },
    });
    t.config[DESK_CONFIG.killSwitch] = "on";
    const killed = await t.manager.inspect(
      "desk-test",
      "default",
      { type: "screenshot" },
      { timeoutMs: 100 },
    );
    expect(killed).toMatchObject({ ok: false, error: { code: "KILL_SWITCH" } });
    t.config[DESK_CONFIG.killSwitch] = "off";
    t.config[DESK_CONFIG.remoteControl] = "off";
    const off = await t.manager.inspect(
      "desk-test",
      "default",
      { type: "screenshot" },
      { timeoutMs: 100 },
    );
    expect(off).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    t.manager.stop();
    const stopped = await t.manager.inspect(
      "desk-test",
      "default",
      { type: "screenshot" },
      { timeoutMs: 100 },
    );
    expect(stopped).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
  });

  it("reports which providers record and pick, and nothing for one that is gone", async () => {
    const t = await setup({ local: true, pickPoint: async () => EDITOR });
    expect(t.manager.recordsInput("desk-test")).toBe(true);
    expect(t.manager.picksPoints("desk-test")).toBe(true);
    expect(t.manager.recordsInput("gone")).toBe(false);
    expect(t.manager.watchRecordInput("gone", () => undefined)).toBeNull();
    expect(
      await t.manager.pickPoint("gone", new AbortController().signal),
    ).toBeNull();
    expect(t.manager.scriptActing("desk-test", "default")).toBe(false);
  });
});
