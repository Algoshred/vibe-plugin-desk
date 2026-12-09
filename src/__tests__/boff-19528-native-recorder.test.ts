/**
 * BOFF-19528 Stage 2a tests: native local user recording (`onRecordInput`),
 * native click picker (`pickPoint`) raced with live-view takeover click,
 * recording indicator (`showRecording`), atomic `expectedWindow` pass-through,
 * additive capability propagation, and `runDeskRecordContractSuite` parity.
 */
import { rmSync } from "node:fs";

import { afterEach, describe, expect, it } from "bun:test";

import { DESKTOP_SCRIPT_SCHEMA_HASH } from "@burdenoff/ui-engine/script";
import {
  type DeskAction,
  type DeskBackend,
  type DeskBackendResult,
  type DeskMatch,
  type DeskPickPointOptions,
  type DeskPickPointResult,
  type DeskProviderCapabilities,
  type DeskProviderRecordInput,
  type DeskRecordingState,
  type DeskWindow,
} from "@vibecontrols/plugin-sdk/desk";
import {
  createMemoryDeskBackend,
  memoryRecordContractSubject,
  runDeskRecordContractSuite,
} from "@vibecontrols/plugin-sdk/desk/testing";

import { ConsentStore } from "../consent.js";
import {
  DESK_CONFIG,
  type DeskAppInfo,
  DeskManager,
  type DeskSafetyHooks,
} from "../manager.js";
import { encodePng } from "../png.js";
import {
  DeskRecorder,
  type RecordBridge,
  type RecordEnvelope,
  type RecorderLimits,
} from "../recorder.js";
import { DeskRemote } from "../remote.js";
import { DeskRunner } from "../run.js";
import type { JobBridge } from "../run-events.js";
import { DeskSafety } from "../safety.js";
import { SecretScrubber } from "../secret.js";
import {
  DESK_VISION_PLUGIN_NAME,
  DESK_VISION_PROVIDER_TYPE,
  type DeskVisionProvider,
} from "../vision.js";
import { fakeHost, tempDir } from "./helpers.js";

const APP = "notepad.exe";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

function makeScreen(): Uint8Array {
  const width = 800;
  const height = 600;
  const rgb = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 3;
      rgb[idx] = x & 0xff;
      rgb[idx + 1] = y & 0xff;
      rgb[idx + 2] = 42;
    }
  }
  return encodePng({ width, height, rgb });
}
const SCREEN = makeScreen();

interface SetupOptions {
  kind?: string;
  robot?: { apps?: string[] | null } | false;
  capabilities?: Partial<DeskProviderCapabilities>;
  local?: boolean;
  pickPoint?: (
    options: DeskPickPointOptions,
  ) => Promise<DeskPickPointResult | null>;
  showRecording?: (state: DeskRecordingState | null) => void;
  front?: DeskAppInfo | null;
  limits?: Partial<RecorderLimits>;
  answer?: (
    action: DeskAction,
    context: Parameters<DeskBackend["act"]>[1],
  ) => Promise<DeskBackendResult | undefined> | DeskBackendResult | undefined;
  scrubber?: SecretScrubber;
  withVision?: boolean;
}

async function setupNative(options: SetupOptions = {}) {
  const dataDir = tempDir();
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
  const memory = createMemoryDeskBackend({
    kind: options.kind ?? "x11",
    capabilities: {
      nativeRecordInput: options.local ?? true,
      nativePickPoint: options.pickPoint !== undefined,
      recordingIndicator: true,
      ...(options.capabilities ?? {}),
    },
  });

  let localListener: ((event: DeskProviderRecordInput) => void) | null = null;
  let unsubscribeCount = 0;
  const indicatorHistory: Array<DeskRecordingState | null> = [];
  const seenActions: DeskAction[] = [];
  const front: { app: DeskAppInfo | null } = {
    app:
      options.front === undefined
        ? { name: "Notepad", bundleId: APP }
        : options.front,
  };

  const hooks: DeskSafetyHooks = {
    enforcesAppScope: true,
    activeApp: async () => front.app,
    showRecording: (state) => {
      indicatorHistory.push(state);
      options.showRecording?.(state);
    },
    ...(options.local !== false
      ? {
          onRecordInput: (listener) => {
            localListener = listener;
            return () => {
              unsubscribeCount += 1;
              localListener = null;
            };
          },
        }
      : {}),
    ...(options.pickPoint ? { pickPoint: options.pickPoint } : {}),
  };

  const backend: DeskBackend & DeskSafetyHooks = {
    kind: memory.kind,
    actions: memory.actions,
    capabilities: () => memory.capabilities!(),
    act: async (action, context) => {
      seenActions.push(action);
      const custom = await options.answer?.(action, context);
      if (custom) return custom;
      if (action.type === "screenshot") {
        return { ok: true, screenshotPng: SCREEN };
      }
      if (action.type === "find") {
        const res = await memory.act(action, context);
        return {
          ...res,
          matches: res.matches?.map((m) => ({
            ...m,
            value: "NEVER_LEAK_MATCH_VALUE",
            window: {
              app: APP,
              title: "Untitled - Notepad",
              processName: APP,
            },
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
    ...hooks,
  };

  h.providers.set("desk-native", backend);
  if (options.withVision) {
    const vision: DeskVisionProvider = {
      kind: "vision",
      deskContractVersion: 3,
      ocrVersion: "1.0.0",
      wrap: (inner) => ({
        kind: inner.kind,
        actions: inner.actions,
        capabilities: () => {
          const base = inner.capabilities!();
          // Intentionally return only the core v3 fields to prove vision wrapper
          // preserves additive BOFF-19528 booleans from the raw backend.
          return {
            actions: [...base.actions],
            targetKinds: [...base.targetKinds, "image"],
            selectorPlatforms: [...base.selectorPlatforms],
          };
        },
        act: (a, c) => inner.act(a, c),
      }),
    };
    const origGetByName = h.host.serviceRegistry?.getProviderByName;
    if (h.host.serviceRegistry && origGetByName) {
      h.host.serviceRegistry.getProviderByName = (<T>(
        type: string,
        name: string,
      ) => {
        if (
          type === DESK_VISION_PROVIDER_TYPE &&
          name === DESK_VISION_PLUGIN_NAME
        ) {
          return vision as unknown as T;
        }
        return origGetByName.call(h.host.serviceRegistry, type, name) as T;
      }) as typeof origGetByName;
    }
  }

  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  if (options.robot !== false) {
    const { apps = [APP, "notepad", "calc.exe"] } = options.robot ?? {};
    store.enrolRobot("pool", apps, false);
  }
  const safety = new DeskSafety({ store, manager, pollMs: 20 });
  safety.start(h.host);

  const events: RecordEnvelope[] = [];
  const bridge: RecordBridge = {
    publishRecordEvent: (envelope) => {
      events.push(structuredClone(envelope));
      return "sent";
    },
  };
  let clock = Date.now();
  const recorder = new DeskRecorder({
    manager,
    safety,
    bridge: () => bridge,
    limits: { tickMs: 20, textIdleMs: 60, lookMs: 1_000, ...options.limits },
    now: () => clock,
    scrubber: () => options.scrubber,
  });
  const runner = new DeskRunner({
    manager,
    safety,
    bridge: () => null,
    canRecord: (provider) => recorder.canRecord(provider),
    isRecorderActive: () => recorder.isActive(),
  });
  const remote = new DeskRemote(manager, safety, undefined, runner, recorder);

  cleanups.push(() => {
    recorder.stopAll();
    runner.stop();
    safety.stop();
    manager.stop();
    rmSync(dataDir, { recursive: true, force: true });
  });

  const subject = {
    subjectKind: "workflow",
    subjectRef: "invoices",
    subjectVersion: "1",
    displayName: "Invoices",
    apps: [],
  };
  const start = (over: Record<string, unknown> = {}) =>
    remote.recordStart({
      deskContractVersion: 3,
      jobId: "job-native-1",
      idempotencyKey: "key-native-1",
      deskId: "default",
      fencingToken: "5",
      recordingId: "rec-native-1",
      subject,
      ...over,
    });
  const stop = (over: Record<string, unknown> = {}) =>
    remote.recordStop({
      deskContractVersion: 3,
      recordingId: "rec-native-1",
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
  const takeover = (action: DeskAction, token = "6") =>
    manager.input("default", token, action, {
      provider: "desk-native",
      timeoutMs: 1_000,
    });
  const until = async (check: () => boolean, ms = 4_000) => {
    const deadline = Date.now() + ms;
    while (!check()) {
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting: ${JSON.stringify(events)}`);
      }
      await Bun.sleep(5);
    }
  };

  return {
    ...h,
    manager,
    store,
    safety,
    recorder,
    runner,
    remote,
    memory,
    backend,
    events,
    seenActions,
    indicatorHistory,
    front,
    subject,
    start,
    stop,
    pick,
    takeover,
    until,
    emitLocal: (ev: unknown) => localListener?.(ev as DeskProviderRecordInput),
    hasLocal: () => localListener !== null,
    unsubscribeCount: () => unsubscribeCount,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

const EDITOR = { x: 100, y: 100 };

describe("BOFF-19528 native onRecordInput + DR10 masking + allow-list + dedup", () => {
  it("records pointer, key, text (DR10 fieldSecret rules), and window events and strips DeskMatch.value", async () => {
    const scrubber = new SecretScrubber();
    scrubber.registerSecret("JobSecretToken#99");
    const t = await setupNative({ scrubber, limits: { eventsPerSecond: 100 } });
    const started = await t.start();
    expect(started).toMatchObject({
      ok: true,
      sources: ["takeover", "local"],
    });

    // 1. Native window event (allowed app)
    t.emitLocal({
      kind: "window",
      app: APP,
      title: "Draft JobSecretToken#99 - Notepad",
      processName: APP,
      at: "2026-12-09T12:00:00.000Z",
    });

    // 2. Unnamed unknown text -> MUST mask (no text property)
    t.emitLocal({
      kind: "text",
      text: "UnnamedSecret42",
      fieldSecret: "unknown",
      at: "2026-12-09T12:00:01.000Z",
    });
    t.emitLocal({ kind: "key", keys: ["Tab"] });

    // 3. Explicit plain text without prior click -> allowed, scrubbed of active job secret
    t.emitLocal({
      kind: "text",
      text: "hello JobSecretToken#99",
      fieldSecret: "plain",
      at: "2026-12-09T12:00:02.000Z",
    });
    t.emitLocal({ kind: "key", keys: ["Enter"] });

    // 4. Click named non-secret element ("Text editor"), then type with fieldSecret: "secret" -> MUST mask!
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
      at: "2026-12-09T12:00:03.000Z",
    });
    t.emitLocal({
      kind: "text",
      text: "TopSecretPass!77",
      fieldSecret: "secret",
      at: "2026-12-09T12:00:04.000Z",
    });
    t.emitLocal({ kind: "key", keys: ["ctrl", "s"] });

    // 5. Window title later containing the remembered password -> scrubbed!
    t.emitLocal({
      kind: "window",
      app: APP,
      title: "Saved TopSecretPass!77 - Notepad",
      at: "2026-12-09T12:00:05.000Z",
    });

    // 6. Click editor again, type with fieldSecret: "unknown" into named field -> allowed!
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
    });
    t.emitLocal({
      kind: "text",
      text: "visible note",
      fieldSecret: "unknown",
    });

    const summary = await t.stop();
    expect(summary).toMatchObject({ ok: true, reason: "stopped", masked: 2 });

    const serialized = JSON.stringify(t.events);
    expect(serialized).not.toContain("UnnamedSecret42");
    expect(serialized).not.toContain("TopSecretPass!77");
    expect(serialized).not.toContain("JobSecretToken#99");
    expect(serialized).not.toContain("NEVER_LEAK_MATCH_VALUE");

    const textEvents = t.events
      .map((e) => e.event)
      .filter((e) => e.kind === "text");
    expect(textEvents).toHaveLength(4);
    expect(textEvents[0]).toEqual({
      kind: "text",
      at: "2026-12-09T12:00:01.000Z",
      masked: true,
    });
    expect("text" in textEvents[0]!).toBe(false);
    expect(textEvents[1]).toMatchObject({
      kind: "text",
      text: "hello [REDACTED]",
    });
    expect(textEvents[2]).toMatchObject({
      kind: "text",
      at: "2026-12-09T12:00:04.000Z",
      masked: true,
      target: { role: "Edit", name: "Text editor" },
    });
    expect("text" in textEvents[2]!).toBe(false);
    expect(textEvents[3]).toMatchObject({
      kind: "text",
      text: "visible note",
      target: { role: "Edit", name: "Text editor" },
    });

    const pointerEvents = t.events
      .map((e) => e.event)
      .filter((e) => e.kind === "pointer");
    expect(pointerEvents.length).toBe(2);
    for (const pe of pointerEvents) {
      expect(pe.target?.value).toBeUndefined();
    }

    const windowEvents = t.events
      .map((e) => e.event)
      .filter((e) => e.kind === "window");
    expect(windowEvents[0]).toMatchObject({
      kind: "window",
      at: "2026-12-09T12:00:00.000Z",
      window: { app: APP, title: "Draft [REDACTED] - Notepad" },
    });
    expect(windowEvents[1]).toMatchObject({
      kind: "window",
      window: { app: APP, title: "Saved [REDACTED] - Notepad" },
    });
  });

  it("fails closed on malformed onRecordInput events via parseDeskProviderRecordInput", async () => {
    const t = await setupNative();
    await t.start();

    // All malformed: conflicting fieldSecret/secret, out-of-range coords,
    // control chars, unknown kind, getter property, non-object.
    t.emitLocal(null);
    t.emitLocal({ kind: "bogus" });
    t.emitLocal({
      kind: "text",
      text: "leak-conflict",
      fieldSecret: "plain",
      secret: true,
    });
    t.emitLocal({
      kind: "pointer",
      x: 99_999,
      y: 10,
      button: "left",
    });
    t.emitLocal({
      kind: "window",
      app: "bad\u0007app",
    });
    t.emitLocal({
      kind: "key",
      keys: ["\u202eCtrl"],
    });
    const getterEvent: Record<string, unknown> = {
      kind: "text",
      text: "getter-leak",
    };
    Object.defineProperty(getterEvent, "fieldSecret", {
      enumerable: true,
      get: () => "plain",
    });
    t.emitLocal(getterEvent);

    // Valid event after malformed ones still works cleanly.
    t.emitLocal({ kind: "key", keys: ["F5"] });
    const summary = await t.stop();
    expect(summary).toMatchObject({ ok: true, reason: "stopped" });
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("leak-conflict");
    expect(json).not.toContain("getter-leak");
    expect(t.events.some((e) => e.event.kind === "key")).toBe(true);
  });

  it("drops disallowed window events, discards buffered text, and increments outside", async () => {
    const t = await setupNative();
    await t.start();

    t.emitLocal({
      kind: "text",
      text: "buffered-before-switch",
      fieldSecret: "plain",
    });
    // Wait until buffered text is stored in `pending` while Notepad is still allowed.
    await Bun.sleep(25);
    // Switch to disallowed app -> must discard pending text and drop window event!
    t.front.app = { name: "KeePass", bundleId: "keepass.exe" };
    t.emitLocal({
      kind: "window",
      app: "keepass.exe",
      title: "Vault - KeePass",
      processName: "keepass.exe",
    });
    t.emitLocal({
      kind: "text",
      text: "vault-master-pw",
      fieldSecret: "plain",
    });

    const summary = await t.stop();
    expect(summary).toMatchObject({ ok: true, events: 0, outside: 2 });
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("keepass");
    expect(json).not.toContain("buffered-before-switch");
    expect(json).not.toContain("vault-master-pw");
  });

  it("isolates takeover and local sources and deduplicates in-flight synthetic echoes", async () => {
    let echoDuringAct: (() => void) | null = null;
    const t = await setupNative({
      answer: async (action) => {
        if (action.type === "click") {
          echoDuringAct?.();
          return { ok: true };
        }
        return undefined;
      },
    });
    await t.start();

    // Simulate a buggy provider echoing the synthetic click while takeover is in flight.
    echoDuringAct = () => {
      t.emitLocal({
        kind: "pointer",
        x: EDITOR.x,
        y: EDITOR.y,
        button: "left",
      });
    };
    const res = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(res.ok).toBe(true);
    echoDuringAct = null;

    // A genuine local click at the same coordinates right after takeover completes MUST be recorded!
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
    });

    await t.until(
      () => t.events.filter((e) => e.event.kind === "pointer").length === 2,
    );
    await t.stop();
    expect(t.events.filter((e) => e.event.kind === "pointer")).toHaveLength(2);
  });

  it("accepts signed multi-monitor coordinates from onRecordInput", async () => {
    const seenPoints: Array<{ x: number; y: number }> = [];
    const t = await setupNative({
      answer: (action) => {
        if (action.type === "find" && action.target.by === "point") {
          seenPoints.push({ x: action.target.x, y: action.target.y });
          return { ok: true, matches: [] };
        }
        return undefined;
      },
    });
    await t.start();
    t.emitLocal({ kind: "pointer", x: -450, y: 120, button: "left" });
    await t.until(() => t.events.some((e) => e.event.kind === "pointer"));
    await t.stop();
    expect(seenPoints).toContainEqual({ x: -450, y: 120 });
    const pe = t.events.find((e) => e.event.kind === "pointer")!.event;
    if (pe.kind !== "pointer") throw new Error("expected pointer event");
    expect(pe.point).toEqual({ x: -450, y: 120 });
  });
});

describe("BOFF-19528 showRecording indicator lifecycle", () => {
  it("sets showRecording on start and ALWAYS clears on stop, kill, consent revoke, and disposal", async () => {
    // 1. Normal stop
    const t1 = await setupNative();
    await t1.start();
    expect(t1.indicatorHistory).toHaveLength(1);
    expect(t1.indicatorHistory[0]).toMatchObject({
      recordingId: "rec-native-1",
      label: "FluidGrids recording — Stop",
      holderKind: "workflow",
    });
    await t1.stop();
    expect(t1.indicatorHistory.at(-1)).toBeNull();
    expect(t1.hasLocal()).toBe(false);
    expect(t1.unsubscribeCount()).toBe(1);

    // 2. Immediate kill switch (clears indicator & unsubscribes synchronously without waiting for tick!)
    const t2 = await setupNative({ limits: { tickMs: 60_000 } });
    await t2.start();
    expect(t2.indicatorHistory).toHaveLength(1);
    t2.safety.kill("hotkey");
    expect(t2.indicatorHistory.at(-1)).toBeNull();
    expect(t2.hasLocal()).toBe(false);
    expect(t2.recorder.current()).toBeNull();

    // 3. Consent revocation
    const t3 = await setupNative();
    await t3.start();
    t3.store.leaveRobot();
    await t3.until(() => t3.recorder.current() === null);
    expect(t3.indicatorHistory.at(-1)).toBeNull();
    expect(t3.hasLocal()).toBe(false);

    // 4. Plugin disposal (`stopAll`)
    const t4 = await setupNative();
    await t4.start();
    t4.recorder.stopAll();
    expect(t4.indicatorHistory.at(-1)).toBeNull();
    expect(t4.hasLocal()).toBe(false);

    // 5. Throwing showRecording never breaks start or stop
    const t5 = await setupNative({
      showRecording: () => {
        throw new Error("overlay window failed");
      },
    });
    expect(await t5.start()).toMatchObject({ ok: true });
    expect(await t5.stop()).toMatchObject({ ok: true });
    expect(t5.indicatorHistory).toHaveLength(2);
    expect(t5.indicatorHistory[1]).toBeNull();
  });
});

describe("BOFF-19528 native pickPoint + takeover race + abort/kill", () => {
  it("passes { timeoutMs, signal } to native pickPoint and resolves with masked match, crop, and highlight", async () => {
    let receivedOptions: DeskPickPointOptions | undefined;
    const t = await setupNative({
      pickPoint: async (opts) => {
        receivedOptions = opts;
        return { x: EDITOR.x, y: EDITOR.y, button: "left" };
      },
    });

    const answer = await t.pick({ timeoutMs: 3_500 });
    expect(receivedOptions?.timeoutMs).toBe(3_500);
    expect(receivedOptions?.signal).toBeInstanceOf(AbortSignal);
    expect(answer).toMatchObject({
      ok: true,
      point: EDITOR,
      match: { role: "Edit", name: "Text editor" },
    });
    const match = answer["match"] as DeskMatch;
    expect(match.value).toBeUndefined();
    expect(typeof answer["cropPngBase64"]).toBe("string");
    expect(t.seenActions.some((a) => a.type === "highlight")).toBe(true);
  });

  it("races native pickPoint against live-view takeover click and aborts native pickPoint when takeover wins", async () => {
    let nativeAborted = false;
    let resolveNative: ((v: DeskPickPointResult | null) => void) | null = null;
    const t = await setupNative({
      pickPoint: (opts) =>
        new Promise<DeskPickPointResult | null>((resolve) => {
          resolveNative = resolve;
          opts.signal?.addEventListener(
            "abort",
            () => {
              nativeAborted = true;
              resolve(null);
            },
            { once: true },
          );
        }),
    });

    const pendingPick = t.pick({ timeoutMs: 5_000 });
    await Bun.sleep(25);
    const clickRes = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(clickRes.ok).toBe(true);
    const answer = await pendingPick;
    expect(answer).toMatchObject({
      ok: true,
      point: EDITOR,
      match: { role: "Edit", name: "Text editor" },
    });
    expect(nativeAborted).toBe(true);
    // Swallowed takeover click must NOT reach the app.
    expect(t.seenActions.some((a) => a.type === "click")).toBe(false);
    // Avoid unused variable warning if promise already resolved.
    expect(resolveNative).not.toBeNull();
  });

  it("falls back to live-view takeover click if native pickPoint throws", async () => {
    const t = await setupNative({
      pickPoint: async () => {
        throw new Error("no accessibility permission");
      },
    });
    const pendingPick = t.pick({ timeoutMs: 3_000 });
    await Bun.sleep(25);
    await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(await pendingPick).toMatchObject({ ok: true, point: EDITOR });
  });

  it("aborts native pickPoint immediately on kill switch and answers KILL_SWITCH even if provider ignores signal", async () => {
    let nativeSignalAborted = false;
    const t = await setupNative({
      pickPoint: (opts) =>
        new Promise<DeskPickPointResult | null>(() => {
          // Intentionally never resolves, simulating a stubborn native hook.
          opts.signal?.addEventListener("abort", () => {
            nativeSignalAborted = true;
          });
        }),
    });

    const pendingPick = t.pick({ timeoutMs: 30_000 });
    await Bun.sleep(25);
    t.safety.kill("hotkey");
    const answer = await pendingPick;
    expect(nativeSignalAborted).toBe(true);
    expect(answer).toMatchObject({
      ok: false,
      error: { code: "KILL_SWITCH" },
    });
  });

  it("supports signed multi-monitor coordinates from native pickPoint", async () => {
    const multiMatch: DeskMatch = {
      ref: "m-neg",
      role: "Button",
      name: "Save",
      value: "SECRET_VALUE",
      enabled: true,
      visible: true,
      bounds: { x: -400, y: 100, w: 60, h: 30 },
    };
    const t = await setupNative({
      pickPoint: async () => ({ x: -370, y: 115, button: "left" }),
      answer: (action) => {
        if (
          action.type === "find" &&
          action.target.by === "point" &&
          action.target.x === -370 &&
          action.target.y === 115
        ) {
          return { ok: true, matches: [multiMatch] };
        }
        return undefined;
      },
    });
    const answer = await t.pick();
    expect(answer).toMatchObject({
      ok: true,
      point: { x: -370, y: 115 },
      match: { ref: "m-neg", role: "Button", name: "Save" },
    });
    expect((answer["match"] as DeskMatch).value).toBeUndefined();
  });
});

describe("BOFF-19528 capabilities propagation + atomic expectedWindow pass-through", () => {
  it("propagates additive provider capabilities through DeskRunner, health v3, and desk-vision wrapper", async () => {
    const t = await setupNative({
      local: true,
      pickPoint: async () => null,
      capabilities: {
        nativeRecordInput: true,
        nativePickPoint: true,
        recordingIndicator: true,
        enforcesExpectedWindow: true,
      },
      withVision: true,
    });

    const caps = t.runner.capabilities("desk-native");
    expect(caps).toMatchObject({
      nativeRecordInput: true,
      nativePickPoint: true,
      recordingIndicator: true,
      enforcesExpectedWindow: true,
    });
    expect(caps.targetKinds).toContain("image");

    const health = await t.remote.health({
      payload: { deskContractVersion: 3 },
    });
    expect(health["capabilities"]).toMatchObject({
      nativeRecordInput: true,
      nativePickPoint: true,
      recordingIndicator: true,
      enforcesExpectedWindow: true,
    });
  });

  it("passes expectedWindow directly on type action when enforcesExpectedWindow is true while keeping defense-in-depth pre-type check", async () => {
    const runSecretCase = async (options: {
      enforcesExpectedWindow: boolean;
      focusedApp?: string;
      failAtomicWindow?: boolean;
    }) => {
      const dataDir = tempDir();
      const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
      const receivedTypes: Array<{
        action: Extract<DeskAction, { type: "type" }>;
        contextExpectedWindow: unknown;
      }> = [];
      let listWindowsCalls = 0;

      const windows: DeskWindow[] = [
        {
          app: options.focusedApp ?? APP,
          title: "Untitled - Notepad",
          processName: options.focusedApp ?? APP,
          bounds: { x: 0, y: 0, w: 800, h: 600 },
          state: "normal",
          focused: true,
        },
      ];
      const backend: DeskBackend & DeskSafetyHooks = {
        kind: "windows",
        actions: ["find", "type", "list_windows", "screenshot"],
        enforcesAppScope: true,
        activeApp: async () => ({
          name: options.focusedApp ?? "Notepad",
          bundleId: options.focusedApp ?? APP,
        }),
        capabilities: () => ({
          actions: ["find", "type", "list_windows", "screenshot"],
          targetKinds: ["ref", "point", "window", "selector"],
          selectorPlatforms: ["uia"],
          ...(options.enforcesExpectedWindow
            ? { enforcesExpectedWindow: true }
            : {}),
        }),
        act: async (action, context) => {
          if (action.type === "list_windows") {
            listWindowsCalls += 1;
            return { ok: true, windows };
          }
          if (action.type === "find") {
            return {
              ok: true,
              matches: [
                {
                  ref: "pw-1",
                  role: "Edit",
                  name: "Password",
                  enabled: true,
                  visible: true,
                  bounds: { x: 10, y: 10, w: 120, h: 24 },
                  selector: {
                    by: "selector",
                    platform: "uia",
                    app: APP,
                    window: { title: "Untitled - Notepad", processName: APP },
                    path: [{ role: "Edit", name: "Password" }],
                  },
                },
              ],
            };
          }
          if (action.type === "type") {
            receivedTypes.push({
              action,
              contextExpectedWindow: context.expectedWindow,
            });
            if (options.failAtomicWindow) {
              return {
                ok: false,
                error: {
                  code: "UNEXPECTED_WINDOW",
                  message: `window switched before typing ${action.text}`,
                },
              };
            }
            return { ok: true };
          }
          return { ok: true };
        },
      };

      h.providers.set("desk-win", backend);
      const manager = new DeskManager({ dataDir });
      await manager.init(h.host);
      const store = new ConsentStore(dataDir);
      store.enrolRobot("pool", [APP, "notepad", "evil.exe"], false);
      const safety = new DeskSafety({ store, manager, pollMs: 20 });
      safety.start(h.host);

      let finished: Record<string, unknown> | null = null;
      const bridge: JobBridge = {
        publishJobEvent: (env) => {
          if (env.event.kind === "finished") {
            finished = env.event as Record<string, unknown>;
          }
          return "sent";
        },
        connectionEpoch: () => 1,
        contactAgeMs: () => 0,
        redeemSecret: async () => ({
          ok: true,
          value: new TextEncoder().encode("AtomicSecret#2026"),
          expectedWindow: {
            app: APP,
            processName: APP,
            windowTitle: "Untitled - Notepad",
          },
        }),
      };
      const runner = new DeskRunner({
        manager,
        safety,
        bridge: () => bridge,
      });
      const remote = new DeskRemote(manager, safety, undefined, runner);
      cleanups.push(() => {
        runner.stop();
        safety.stop();
        manager.stop();
        rmSync(dataDir, { recursive: true, force: true });
      });

      const ack = await remote.run({
        deskContractVersion: 3,
        jobId: "job-atomic-1",
        deskId: "default",
        provider: "desk-win",
        fencingToken: "1",
        idempotencyKey: "idem-atomic-1",
        subject: {
          subjectKind: "workflow",
          subjectRef: "login",
          subjectVersion: "1",
          displayName: "Login",
          apps: [APP, "evil.exe"],
        },
        script: {
          scriptVersion: 1,
          surface: "desktop",
          steps: [
            {
              id: "fill-pw",
              action: "typeSecret",
              target: {
                methods: [
                  {
                    kind: "uia",
                    app: APP,
                    path: [
                      { role: "Window", name: "Untitled - Notepad" },
                      { role: "Edit", name: "Password" },
                    ],
                  },
                ],
              },
              secretRef: "connection:password",
            },
          ],
        },
        schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
        secretRefs: [{ stepId: "fill-pw", ref: "sr_atomic_123456" }],
        allowShell: false,
        screenshots: "off",
        timeoutMs: 10_000,
      });
      expect(ack.accepted).toBe(true);
      const deadline = Date.now() + 8_000;
      while (!finished && Date.now() < deadline) {
        await Bun.sleep(10);
      }
      return { finished, receivedTypes, listWindowsCalls };
    };

    // 1. Provider with enforcesExpectedWindow: true gets expectedWindow on BOTH action & context,
    //    AND vibe-plugin-desk still ran its own list_windows pre-type defense-in-depth check!
    const atomic = await runSecretCase({ enforcesExpectedWindow: true });
    expect(atomic.finished).toMatchObject({ status: "succeeded" });
    expect(atomic.listWindowsCalls).toBeGreaterThan(0);
    expect(atomic.receivedTypes).toHaveLength(1);
    expect(atomic.receivedTypes[0]!.action.expectedWindow).toEqual({
      app: APP,
      processName: APP,
      windowTitle: "Untitled - Notepad",
    });
    expect(atomic.receivedTypes[0]!.contextExpectedWindow).toEqual({
      app: APP,
      processName: APP,
      windowTitle: "Untitled - Notepad",
    });

    // 2. Defense-in-depth: even with enforcesExpectedWindow: true, a mismatched window
    //    is refused BEFORE type ever reaches the provider!
    const blocked = await runSecretCase({
      enforcesExpectedWindow: true,
      focusedApp: "evil.exe",
    });
    expect(blocked.finished).toMatchObject({ status: "failed" });
    expect(blocked.receivedTypes).toHaveLength(0);

    // 3. Atomic provider refusal (window switched between pre-type check and SendInput):
    //    fails with UNEXPECTED_WINDOW and scrubs the secret from the error message!
    const raced = await runSecretCase({
      enforcesExpectedWindow: true,
      failAtomicWindow: true,
    });
    expect(raced.finished).toMatchObject({
      status: "failed",
      error: { code: "UNEXPECTED_WINDOW" },
    });
    expect(JSON.stringify(raced.finished)).not.toContain("AtomicSecret#2026");

    // 4. Legacy provider without enforcesExpectedWindow: action.expectedWindow is omitted
    //    (so SDK createDeskGuard does not refuse UNSUPPORTED_ON_DESK), while context.expectedWindow
    //    and pre-type verification still run!
    const legacy = await runSecretCase({ enforcesExpectedWindow: false });
    expect(legacy.finished).toMatchObject({ status: "succeeded" });
    expect(legacy.receivedTypes).toHaveLength(1);
    expect(legacy.receivedTypes[0]!.action.expectedWindow).toBeUndefined();
    expect(legacy.receivedTypes[0]!.contextExpectedWindow).toEqual({
      app: APP,
      processName: APP,
      windowTitle: "Untitled - Notepad",
    });
  }, 20_000);
});

describe("SDK runDeskRecordContractSuite compatibility", () => {
  runDeskRecordContractSuite(
    () => memoryRecordContractSubject(),
    (name, fn) => it(name, fn),
  );
});
