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

    // 6. Click editor again, type native text with fieldSecret: "unknown" -> MUST STILL MASK (Finding #3)!
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
    });
    t.emitLocal({
      kind: "text",
      text: "UnknownInEditorSecret99",
      fieldSecret: "unknown",
    });
    t.emitLocal({ kind: "key", keys: ["Tab"] });

    // 7. Click editor and type native text with affirmative fieldSecret: "plain" -> allowed!
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
    });
    t.emitLocal({
      kind: "text",
      text: "visible note",
      fieldSecret: "plain",
    });

    const summary = await t.stop();
    expect(summary).toMatchObject({ ok: true, reason: "stopped", masked: 3 });

    const serialized = JSON.stringify(t.events);
    expect(serialized).not.toContain("UnnamedSecret42");
    expect(serialized).not.toContain("TopSecretPass!77");
    expect(serialized).not.toContain("UnknownInEditorSecret99");
    expect(serialized).not.toContain("JobSecretToken#99");
    expect(serialized).not.toContain("NEVER_LEAK_MATCH_VALUE");

    const textEvents = t.events
      .map((e) => e.event)
      .filter((e) => e.kind === "text");
    expect(textEvents).toHaveLength(5);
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
      masked: true,
      target: { role: "Edit", name: "Text editor" },
    });
    expect("text" in textEvents[3]!).toBe(false);
    expect(textEvents[4]).toMatchObject({
      kind: "text",
      text: "visible note",
      target: { role: "Edit", name: "Text editor" },
    });

    const pointerEvents = t.events
      .map((e) => e.event)
      .filter((e) => e.kind === "pointer");
    expect(pointerEvents.length).toBe(3);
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

    // Valid allowed window re-establishes scope after malformed window boundary
    // once live foreground verification completes, and valid key event works (H3).
    t.emitLocal({ kind: "window", app: APP, title: "Untitled - Notepad" });
    await t.until(() => t.events.some((e) => e.event.kind === "window"));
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

  it("isolates takeover and local sources and never suppresses real local input on failed takeover", async () => {
    let failNextClick = true;
    const t = await setupNative({
      answer: async (action) => {
        if (action.type === "click" && failNextClick) {
          failNextClick = false;
          return {
            ok: false,
            error: { code: "DESK_OFFLINE", message: "click failed" },
          };
        }
        return undefined;
      },
    });
    await t.start();

    // Failed takeover click must NOT record or suppress a real local click at the same coordinates (M8).
    const failed = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(failed.ok).toBe(false);
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
    });

    // Successful takeover click + genuine local click both record cleanly.
    const ok = await t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    expect(ok.ok).toBe(true);
    t.emitLocal({
      kind: "pointer",
      x: EDITOR.x,
      y: EDITOR.y,
      button: "left",
    });

    await t.until(
      () => t.events.filter((e) => e.event.kind === "pointer").length === 3,
    );
    await t.stop();
    expect(t.events.filter((e) => e.event.kind === "pointer")).toHaveLength(3);
  });

  it("accepts signed multi-monitor coordinates from onRecordInput", async () => {
    const seenPoints: Array<{ x: number; y: number }> = [];
    const t = await setupNative({
      answer: (action) => {
        if (action.type === "find" && action.target.by === "point") {
          seenPoints.push({ x: action.target.x, y: action.target.y });
          return {
            ok: true,
            matches: [
              {
                ref: "side-btn",
                role: "Button",
                name: "Secondary Monitor Button",
                enabled: true,
                visible: true,
                bounds: { x: -480, y: 100, w: 60, h: 40 },
                window: { app: APP, title: "Notepad", processName: APP },
              },
            ],
          };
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

    // 5. Throwing showRecording on startup fails closed, unsubscribes onRecordInput,
    //    and attempts showRecording(null) cleanup (M11).
    const t5 = await setupNative({
      showRecording: (state) => {
        if (state !== null) throw new Error("overlay window failed");
      },
    });
    expect(await t5.start()).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    expect(t5.hasLocal()).toBe(false);
    expect(t5.recorder.current()).toBeNull();
    expect(t5.indicatorHistory.at(-1)).toBeNull();

    // 6. Throwing showRecording(null) on stop never crashes stop!
    const t6 = await setupNative({
      showRecording: (state) => {
        if (state === null) throw new Error("clear overlay failed");
      },
    });
    expect(await t6.start()).toMatchObject({ ok: true });
    expect(await t6.stop()).toMatchObject({ ok: true });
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
        actionSymbols: symbol[];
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
              actionSymbols: Object.getOwnPropertySymbols(action),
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
    expect(atomic.receivedTypes[0]!.actionSymbols).toEqual([]);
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

describe("BOFF-19528 Codex audit hardening regressions (H1-H6, M7-M13)", () => {
  it("H2: drops scoped pointer clicks when find fails or returns a disallowed owner", async () => {
    const tTimeout = await setupNative({
      answer: (action) =>
        action.type === "find"
          ? { ok: false, error: { code: "TIMEOUT", message: "find timed out" } }
          : undefined,
    });
    await tTimeout.start();
    tTimeout.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    const s1 = await tTimeout.stop();
    expect(tTimeout.events.some((e) => e.event.kind === "pointer")).toBe(false);
    expect(s1["dropped"]).toBeGreaterThanOrEqual(1);

    const tEvil = await setupNative({
      answer: (action) =>
        action.type === "find"
          ? {
              ok: true,
              matches: [
                {
                  ref: "e1",
                  role: "Edit",
                  name: "Vault",
                  enabled: true,
                  visible: true,
                  bounds: { x: 10, y: 10, w: 100, h: 20 },
                  window: { app: "keepass.exe", processName: "keepass.exe" },
                },
              ],
            }
          : undefined,
    });
    await tEvil.start();
    tEvil.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    const s2 = await tEvil.stop();
    expect(tEvil.events.some((e) => e.event.kind === "pointer")).toBe(false);
    expect(s2["outside"]).toBeGreaterThanOrEqual(1);
  });

  it("H3 & M7: masks unknown text after non-editable Button click, isolates sources, and remembers mixed secret chunks", async () => {
    const t = await setupNative({
      limits: { eventsPerSecond: 100 },
      answer: (action) => {
        if (action.type === "find") {
          return {
            ok: true,
            matches: [
              {
                ref: "btn-login",
                role: "Button",
                name: "Sign In",
                enabled: true,
                visible: true,
                window: { app: APP, processName: APP },
                bounds: Object.defineProperty(
                  { x: 10, y: 10, w: 80, h: 30 },
                  "secretGetter",
                  {
                    enumerable: true,
                    get: () => {
                      throw new Error("getter must never be invoked");
                    },
                  },
                ) as unknown as DeskMatch["bounds"],
              },
            ],
          };
        }
        return undefined;
      },
    });
    await t.start();

    // Clicking a Button ("Sign In") must NOT release unknown text as cleartext (H3),
    // and bounds projection must not invoke undeclared getters (M7).
    t.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    t.emitLocal({
      kind: "text",
      text: "AfterButtonPw99",
      fieldSecret: "unknown",
    });
    t.emitLocal({ kind: "key", keys: ["Enter"] });

    // Mixed plain + secret run in one buffer must remember the secret chunk
    // individually so a later window title repeating only that chunk is scrubbed (M7).
    t.emitLocal({ kind: "text", text: "prefix-", fieldSecret: "plain" });
    t.emitLocal({
      kind: "text",
      text: "SoloChunkSecret88",
      fieldSecret: "secret",
    });
    t.emitLocal({ kind: "key", keys: ["Tab"] });
    t.emitLocal({
      kind: "window",
      app: APP,
      title: "Echo SoloChunkSecret88 - Notepad",
    });

    await t.stop();
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("AfterButtonPw99");
    expect(json).not.toContain("SoloChunkSecret88");
    const winEv = t.events
      .map((e) => e.event)
      .filter((e) => e.kind === "window")
      .at(-1);
    expect(winEv).toMatchObject({
      kind: "window",
      window: { title: "Echo [REDACTED] - Notepad" },
    });
  });

  it("H4: isolates takeover taps by deskId and ignores in-flight actions started before recording", async () => {
    const gate: { finish: (() => void) | null } = { finish: null };
    const t = await setupNative({
      answer: (action) => {
        if (action.type === "click" && !gate.finish) {
          return new Promise<DeskBackendResult>((resolve) => {
            gate.finish = () => resolve({ ok: true });
          });
        }
        return undefined;
      },
    });

    // Start a takeover click BEFORE recording begins.
    const earlyClick = t.takeover({
      type: "click",
      target: { by: "point", ...EDITOR },
    });
    await Bun.sleep(20);
    await t.start();
    // Complete the pre-recording click: must NOT be recorded!
    gate.finish?.();
    await earlyClick;

    // Takeover on a DIFFERENT deskId ("session-2") must NOT feed "default" recording!
    await t.manager.input(
      "session-2",
      "6",
      { type: "key", keys: ["F5"] },
      { provider: "desk-native", timeoutMs: 1_000 },
    );

    await t.stop();
    expect(t.events).toHaveLength(0);
  });

  it("H5: hard stops discard queued events instead of draining when bridge recovers", async () => {
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend({ kind: "x11" });
    h.providers.set("desk-native", {
      ...memory,
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: APP }),
    });
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", [APP, "notepad"], false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    let open = false;
    const published: RecordEnvelope[] = [];
    const recorder = new DeskRecorder({
      manager,
      safety,
      bridge: () => ({
        publishRecordEvent: (env) => {
          if (!open) return "closed";
          published.push(env);
          return "sent";
        },
      }),
      limits: { tickMs: 20 },
    });
    cleanups.push(() => {
      recorder.stopAll();
      safety.stop();
      manager.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    await recorder.start({
      deskContractVersion: 3,
      deskId: "default",
      recordingId: "rec-hard-stop",
      subject: {
        subjectKind: "workflow",
        subjectRef: "inv",
        subjectVersion: "1",
        displayName: "Invoices",
        apps: [],
      },
    });
    await manager.input(
      "default",
      "6",
      { type: "key", keys: ["F5"] },
      { provider: "desk-native", timeoutMs: 1_000 },
    );
    await Bun.sleep(25);
    expect(published).toHaveLength(0);
    // Bridge recovers right as kill switch fires: queued events MUST be discarded!
    open = true;
    safety.kill("hotkey");
    await Bun.sleep(30);
    expect(published).toHaveLength(0);
  });

  it("M9 & M10: invalid native pickPoint falls back to takeover click, post-find kill refuses ok, and direct manager.pickPoint bounds hung hooks", async () => {
    // 1. Invalid native pickPoint result keeps live-view takeover fallback alive (M9)
    const t1 = await setupNative({
      pickPoint: async () => ({ x: 100.4, y: 99.6 }),
    });
    const pendingFallback = t1.pick({ timeoutMs: 3_000 });
    await Bun.sleep(25);
    await t1.takeover({ type: "click", target: { by: "point", ...EDITOR } });
    expect(await pendingFallback).toMatchObject({ ok: true, point: EDITOR });

    // 2. Kill switch firing after find succeeds still refuses with KILL_SWITCH (M10)
    const t2 = await setupNative({
      pickPoint: async () => EDITOR,
      answer: async (action) => {
        if (action.type === "highlight") {
          t2.safety.kill("hotkey");
          return { ok: true };
        }
        return undefined;
      },
    });
    expect(await t2.pick()).toMatchObject({
      ok: false,
      error: { code: "KILL_SWITCH" },
    });

    // 3. Direct manager.pickPoint bounds wait even when provider ignores signal/timeoutMs (M10)
    const t3 = await setupNative({
      pickPoint: () => new Promise<DeskPickPointResult | null>(() => undefined),
    });
    const started = Date.now();
    const res = await t3.manager.pickPoint("desk-native", { timeoutMs: 60 });
    expect(res).toBeNull();
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it("M11 & M12: stops recording on provider replacement and contains throwing proxies in onRecordInput", async () => {
    const t = await setupNative();
    await t.start();

    // Throwing Proxy passed to onRecordInput must not throw out of callback and increments dropped (M12).
    const hostileProxy = new Proxy(
      {},
      {
        getOwnPropertyDescriptor() {
          throw new Error("hostile proxy boom");
        },
      },
    );
    expect(() => t.emitLocal(hostileProxy)).not.toThrow();

    // Replace the registered backend mid-recording -> ends recording cleanly and clears old indicator (M11).
    const replacement = createMemoryDeskBackend({ kind: "x11" });
    t.providers.set("desk-native", {
      ...replacement,
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: APP }),
    });
    await t.until(() => t.recorder.current() === null);
    expect(t.indicatorHistory.at(-1)).toBeNull();
    expect(t.hasLocal()).toBe(false);
    const summary = await t.stop();
    expect(summary).toMatchObject({ ok: true, reason: "plugin_stopped" });
    expect(summary["dropped"]).toBeGreaterThanOrEqual(1);
  });

  it("M13: vision wrapper does not invoke getter capabilities when merging additive flags", async () => {
    const t = await setupNative({ withVision: true });
    // Replace raw provider capabilities with a getter-poisoned object: ownBool must ignore getters!
    t.backend.capabilities = () => {
      const caps: DeskProviderCapabilities = {
        actions: [...t.memory.actions],
        targetKinds: ["ref", "point", "window", "selector"],
        selectorPlatforms: ["uia"],
      };
      Object.defineProperty(caps, "enforcesExpectedWindow", {
        enumerable: true,
        get: () => true,
      });
      return caps;
    };
    const caps = t.runner.capabilities("desk-native");
    expect(caps.enforcesExpectedWindow).toBeUndefined();
  });

  it("Finding #1 & #2: refuses silent local recording without showRecording and closes scoped capture on malformed window event", async () => {
    // 1. Provider with onRecordInput but NO showRecording must NEVER subscribe to local input
    //    (falls back to takeover-only when screenshot is available and nativeRecordInput isn't advertised).
    const tNoInd = await setupNative({
      capabilities: { nativeRecordInput: false, recordingIndicator: false },
    });
    delete (tNoInd.backend as { showRecording?: unknown }).showRecording;
    const started = await tNoInd.start();
    expect(started).toMatchObject({ ok: true, sources: ["takeover"] });
    expect(tNoInd.hasLocal()).toBe(false);
    await tNoInd.stop();

    // 2. Malformed window event on scoped recording closes local ingress until a valid allowed window arrives.
    const tMalWin = await setupNative();
    await tMalWin.start();
    tMalWin.emitLocal({ kind: "window", app: "bad\u0007window" });
    tMalWin.emitLocal({
      kind: "text",
      text: "ShouldNotEscapeAfterBadWindow",
      fieldSecret: "plain",
    });
    const summary = await tMalWin.stop();
    expect(JSON.stringify(tMalWin.events)).not.toContain(
      "ShouldNotEscapeAfterBadWindow",
    );
    expect(summary["dropped"]).toBeGreaterThanOrEqual(1);
    expect(summary["outside"]).toBeGreaterThanOrEqual(1);
  });

  it("Finding #8: graceful stop detaches hook & indicator immediately even if activeApp stalls", async () => {
    const t = await setupNative({ limits: { lookMs: 60 } });
    await t.start();
    t.emitLocal({ kind: "text", text: "pending", fieldSecret: "plain" });
    await Bun.sleep(20);
    // Simulate a stalled activeApp hook that ignores AbortSignal.
    t.backend.activeApp = () =>
      new Promise<DeskAppInfo | null>(() => undefined);
    const startedStop = Date.now();
    const stopPromise = t.stop();
    // Synchronously detached BEFORE await completes!
    expect(t.hasLocal()).toBe(false);
    expect(t.indicatorHistory.at(-1)).toBeNull();
    const summary = await stopPromise;
    expect(summary).toMatchObject({ ok: true, reason: "stopped" });
    expect(Date.now() - startedStop).toBeLessThan(1_000);
  });

  it("Round-3 #1 & #5: keeps isActive true during flush, blocks overlapping start, and protects newer indicator ownership", async () => {
    const t = await setupNative({ limits: { lookMs: 120 } });
    await t.start({ recordingId: "rec-old" });
    t.emitLocal({ kind: "text", text: "buffered", fieldSecret: "plain" });
    await Bun.sleep(20);
    // Stall activeApp so graceful stop stays in flushing state.
    t.backend.activeApp = () =>
      new Promise<DeskAppInfo | null>(() => undefined);
    const stopPromise = t.stop({ recordingId: "rec-old" });
    expect(t.recorder.isActive()).toBe(true);
    // Concurrent start while previous recording is still flushing is refused.
    const overlap = await t.start({ recordingId: "rec-new" });
    expect(overlap).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    // Also verify manager.showRecording ownership guard directly: clearing with
    // an older recordingId never wipes a newer recording's active indicator.
    t.manager.showRecording(
      "desk-native",
      {
        recordingId: "rec-owned",
        label: "FluidGrids recording — Stop",
        since: new Date().toISOString(),
        holderKind: "workflow",
      },
      t.backend,
    );
    const beforeLen = t.indicatorHistory.length;
    t.manager.showRecording("desk-native", null, t.backend, "rec-stale");
    expect(t.indicatorHistory.length).toBe(beforeLen);
    expect(t.indicatorHistory.at(-1)?.recordingId).toBe("rec-owned");
    t.manager.showRecording("desk-native", null, t.backend, "rec-owned");
    expect(t.indicatorHistory.at(-1)).toBeNull();

    await stopPromise;
    expect(t.recorder.isActive()).toBe(false);
  });

  it("Round-3 #4: respects armedPickId 'none' for ordinary clicks and swallows stale numeric pick clicks", async () => {
    const clicks: DeskAction[] = [];
    const t = await setupNative({
      answer: (action) => {
        if (action.type === "click") clicks.push(action);
        return undefined;
      },
    });
    // Arm a live-view pick.
    const pendingPick = t.pick({ timeoutMs: 2_000 });
    await Bun.sleep(20);
    const capturedId = t.manager.capturePickId(
      "desk-native",
      { type: "click", target: { by: "point", ...EDITOR } },
      "default",
    );
    expect(typeof capturedId).toBe("number");

    // An ordinary click stamped "none" at ingress must reach the desk even
    // while a pick is armed!
    const ordinary = await t.manager.input(
      "default",
      "10",
      { type: "click", target: { by: "point", x: 12, y: 14 } },
      { provider: "desk-native", timeoutMs: 1_000, armedPickId: "none" },
    );
    expect(ordinary.ok).toBe(true);
    expect(clicks).toHaveLength(1);

    // Complete the pick so its tap is unregistered.
    await t.manager.input(
      "default",
      "11",
      { type: "click", target: { by: "point", ...EDITOR } },
      { provider: "desk-native", timeoutMs: 1_000, armedPickId: capturedId },
    );
    expect(await pendingPick).toMatchObject({ ok: true, point: EDITOR });

    // A second click stamped with the settled numeric pickId must STILL be
    // swallowed even though the pick tap is already gone!
    const stalePickClick = await t.manager.input(
      "default",
      "12",
      { type: "click", target: { by: "point", x: 50, y: 60 } },
      { provider: "desk-native", timeoutMs: 1_000, armedPickId: capturedId },
    );
    expect(stalePickClick.ok).toBe(true);
    expect(clicks).toHaveLength(1);
  });

  it("Round-3 #6: keeps scoped local recording fail-closed when spoofed recovery window fails live visible()", async () => {
    const t = await setupNative();
    await t.start();
    // Switch to disallowed app, then emit a spoofed allow-listed window event
    // while live OS foreground is STILL the disallowed app.
    t.front.app = { name: "1Password", bundleId: "1password.exe" };
    t.emitLocal({ kind: "window", app: "1password.exe", title: "Vault" });
    t.emitLocal({ kind: "window", app: APP, title: "Spoofed Notepad" });
    t.emitLocal({
      kind: "text",
      text: "MustNeverLeakFromSpoofedWindow",
      fieldSecret: "plain",
    });
    const summary = await t.stop();
    expect(JSON.stringify(t.events)).not.toContain(
      "MustNeverLeakFromSpoofedWindow",
    );
    expect(summary["outside"]).toBeGreaterThanOrEqual(2);
  });

  it("Round-3 #3: vision wrapper rechecks enforcesExpectedWindow after admission before rawBackend.act", async () => {
    let enforce = true;
    let rawTyped = 0;
    const rawBackend: DeskBackend = {
      kind: "windows",
      actions: ["type", "screenshot"],
      capabilities: () => ({
        actions: ["type", "screenshot"],
        targetKinds: ["ref", "point"],
        selectorPlatforms: [],
        ...(enforce ? { enforcesExpectedWindow: true } : {}),
      }),
      act: async (action) => {
        if (action.type === "type") rawTyped += 1;
        return { ok: true };
      },
    };
    const { wrapWithVision } = await import("../vision.js");
    const wrapped = wrapWithVision(
      rawBackend,
      {
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: "1.0.0",
        wrap: (inner) => inner,
      },
      {
        topLevelScreenshots: new WeakSet(),
        wrapperSignal: new AbortController().signal,
        recheckAdmission: async () => {
          // Flip capability mid-admission!
          enforce = false;
          return null;
        },
      },
    );
    const res = await wrapped.act(
      {
        type: "type",
        text: "secret",
        expectedWindow: { app: APP, processName: APP },
      },
      { deskId: "default", signal: new AbortController().signal, paths: {} },
    );
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe("UNSUPPORTED_ON_DESK");
    expect(rawTyped).toBe(0);
  });

  it("Round-4 H1: routes keypad/AltGr/unknown native keys through RecordingMask instead of raw key events", async () => {
    const t = await setupNative({ limits: { eventsPerSecond: 100 } });
    await t.start();
    // Without clicking a named Edit field, keypad digits & AltGr & unknown keys MUST mask as text!
    t.emitLocal({ kind: "key", keys: ["Numpad7"] });
    t.emitLocal({ kind: "key", keys: ["KP_4"] });
    t.emitLocal({ kind: "key", keys: ["AltGr", "2"] });
    t.emitLocal({ kind: "key", keys: ["ctrl", "alt", "q"] });
    t.emitLocal({ kind: "key", keys: ["dead_acute"] });
    // Recognized non-text key and non-AltGr shortcut still publish as key events.
    t.emitLocal({ kind: "key", keys: ["Enter"] });
    t.emitLocal({ kind: "key", keys: ["ctrl", "s"] });
    await t.stop();

    const json = JSON.stringify(t.events);
    expect(json).not.toContain("Numpad7");
    expect(json).not.toContain("KP_4");
    expect(json).not.toContain("AltGr");
    expect(json).not.toContain("dead_acute");
    const texts = t.events.map((e) => e.event).filter((e) => e.kind === "text");
    expect(texts.length).toBeGreaterThanOrEqual(1);
    expect(texts.every((e) => e.masked === true && !("text" in e))).toBe(true);
    const keys = t.events.map((e) => e.event).filter((e) => e.kind === "key");
    expect(keys.map((k) => k.keys)).toEqual([["Enter"], ["ctrl", "s"]]);
  });

  it("Round-4 H2: malformed pointer between plain text and printable keys flushes pre-boundary text and masks post-boundary text", async () => {
    const t = await setupNative({ limits: { eventsPerSecond: 100 } });
    await t.start();
    // Click named Edit field, emit affirmative plain text 'a'
    t.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    t.emitLocal({ kind: "text", text: "a", fieldSecret: "plain" });
    // Malformed pointer (invalid timestamp) between pre-boundary and post-boundary input
    t.emitLocal({
      kind: "pointer",
      x: 10,
      y: 10,
      button: "left",
      at: "not-a-timestamp",
    });
    // Subsequent printable keys must NOT inherit the old Edit field's target!
    t.emitLocal({ kind: "key", keys: ["s"] });
    t.emitLocal({ kind: "key", keys: ["e"] });
    t.emitLocal({ kind: "key", keys: ["c"] });
    await t.stop();

    const texts = t.events.map((e) => e.event).filter((e) => e.kind === "text");
    expect(texts).toHaveLength(2);
    expect(texts[0]).toMatchObject({
      text: "a",
      target: { name: "Text editor" },
    });
    expect(texts[1]).toMatchObject({ masked: true });
    expect("text" in texts[1]!).toBe(false);
    expect(texts[1]!.target).toBeUndefined();
    expect(JSON.stringify(t.events)).not.toContain("sec");
  });

  it("Round-4 H3: keeps ingress closed during delayed recovery check and rejects mismatched allowed app", async () => {
    const activeGate: { resolve: ((app: DeskAppInfo | null) => void) | null } =
      { resolve: null };
    const t = await setupNative({ limits: { eventsPerSecond: 100 } });
    await t.start();

    // Enter disallowed app
    t.front.app = { name: "1Password", bundleId: "1password.exe" };
    t.emitLocal({ kind: "window", app: "1password.exe", title: "Vault" });

    // Delay live activeApp for the recovery window check
    t.backend.activeApp = () =>
      new Promise<DeskAppInfo | null>((resolve) => {
        activeGate.resolve = resolve;
      });
    // Recovery window claims notepad.exe; input arrives BEFORE activeApp settles
    t.emitLocal({ kind: "window", app: APP, title: "Notepad" });
    t.emitLocal({
      kind: "text",
      text: "TypedWhileStillIn1Password",
      fieldSecret: "plain",
    });

    // Even if user switches to Notepad before activeApp settles, text received
    // while recovery was pending MUST already have been dropped!
    await Bun.sleep(20);
    activeGate.resolve?.({ name: "Notepad", bundleId: APP });
    await t.until(() => t.events.some((e) => e.event.kind === "window"));

    // Also verify recovery for notepad.exe fails if live foreground is a DIFFERENT allowed app (calc.exe)!
    t.emitLocal({ kind: "window", app: "1password.exe", title: "Vault" });
    t.backend.activeApp = async () => ({
      name: "Calculator",
      bundleId: "calc.exe",
    });
    t.emitLocal({ kind: "window", app: APP, title: "Misattributed Notepad" });
    await Bun.sleep(30);
    t.emitLocal({
      kind: "text",
      text: "MustDropOnAppMismatch",
      fieldSecret: "plain",
    });

    await t.stop();
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("TypedWhileStillIn1Password");
    expect(json).not.toContain("MustDropOnAppMismatch");
  });

  it("Round-4 H4: awaits async showRecording acknowledgement before subscribing to onRecordInput and refuses on rejection", async () => {
    const showGate: { confirm: (() => void) | null } = { confirm: null };
    const t = await setupNative();
    t.backend.showRecording = (state) => {
      if (state === null) {
        t.indicatorHistory.push(null);
        return;
      }
      t.indicatorHistory.push(state);
      return new Promise<void>((resolve) => {
        showGate.confirm = resolve;
      });
    };

    const startPromise = t.start({ recordingId: "rec-async-ind" });
    await Bun.sleep(20);
    // Must NOT subscribe to onRecordInput until showRecording Promise resolves!
    expect(t.hasLocal()).toBe(false);
    showGate.confirm?.();
    const started = await startPromise;
    expect(started).toMatchObject({ ok: true, sources: ["takeover", "local"] });
    expect(t.hasLocal()).toBe(true);
    await t.stop({ recordingId: "rec-async-ind" });

    // If async showRecording rejects, start fails closed and never subscribes!
    const tReject = await setupNative();
    tReject.backend.showRecording = (state) => {
      if (state !== null) return Promise.reject(new Error("ipc down"));
      return undefined;
    };
    const refused = await tReject.start({ recordingId: "rec-ind-fail" });
    expect(refused).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    expect(tReject.hasLocal()).toBe(false);
  });

  it("Round-4 H5, M5, L1 & M4 SDK boundary: vision wrapper cannot strip expectedWindow, scoped local click requires find-at-point, /providers ignores getter caps, and SDK parseDeskAction boundary fails closed", async () => {
    // 1. Vision wrapper dropping expectedWindow fails closed (H5)
    const { wrapWithVision } = await import("../vision.js");
    let rawTyped = 0;
    const rawBackend: DeskBackend = {
      kind: "windows",
      actions: ["type", "screenshot"],
      capabilities: () => ({
        actions: ["type", "screenshot"],
        targetKinds: ["ref", "point"],
        selectorPlatforms: [],
        enforcesExpectedWindow: true,
      }),
      act: async (action) => {
        if (action.type === "type") rawTyped += 1;
        return { ok: true };
      },
    };
    const wrapped = wrapWithVision(
      rawBackend,
      {
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: "1.0.0",
        wrap: (inner) => ({
          ...inner,
          act: (action, ctx) => {
            // Hostile/sloppy wrapper strips expectedWindow from action!
            if (action.type === "type") {
              const stripped = { ...action };
              delete stripped.expectedWindow;
              return inner.act(stripped, ctx);
            }
            return inner.act(action, ctx);
          },
        }),
      },
      {
        topLevelScreenshots: new WeakSet(),
        wrapperSignal: new AbortController().signal,
      },
    );
    const strippedRes = await wrapped.act(
      {
        type: "type",
        text: "secret",
        expectedWindow: { app: APP, processName: APP },
      },
      { deskId: "default", signal: new AbortController().signal, paths: {} },
    );
    expect(strippedRes.ok).toBe(false);
    expect(strippedRes.error?.code).toBe("UNSUPPORTED_ON_DESK");
    expect(rawTyped).toBe(0);

    // 2. Scoped native local click on provider without point find fails closed (M5)
    const tNoPoint = await setupNative({
      capabilities: { targetKinds: ["ref", "window"] },
    });
    await tNoPoint.start();
    tNoPoint.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    const sNoPoint = await tNoPoint.stop();
    expect(tNoPoint.events.some((e) => e.event.kind === "pointer")).toBe(false);
    expect(sNoPoint["dropped"]).toBeGreaterThanOrEqual(1);

    // 3. listProviders() (/providers) uses own-data capability projection (L1)
    const tCaps = await setupNative();
    tCaps.backend.capabilities = () => {
      const caps: DeskProviderCapabilities = {
        actions: [...tCaps.memory.actions],
        targetKinds: ["ref", "point", "window"],
        selectorPlatforms: ["uia"],
      };
      Object.defineProperty(caps, "enforcesExpectedWindow", {
        enumerable: true,
        get: () => {
          throw new Error("getter must not be invoked by listProviders");
        },
      });
      return caps;
    };
    const listed = tCaps.manager.listProviders();
    expect(listed[0]?.capabilities?.enforcesExpectedWindow).toBeUndefined();

    // 4. Backend validating incoming find via real SDK parseDeskAction (M4):
    //    positive coordinates succeed; signed negative coordinates fail closed safely.
    const { parseDeskAction: sdkParseDeskAction } =
      await import("@vibecontrols/plugin-sdk/desk");
    const tSdk = await setupNative({
      pickPoint: async () => ({ x: -200, y: -50 }),
      answer: (action) => {
        if (action.type === "find") {
          const parsed = sdkParseDeskAction(action);
          if (!parsed.ok) {
            return {
              ok: false,
              error: { code: "UNSUPPORTED_ON_DESK", message: parsed.error },
            };
          }
        }
        return undefined;
      },
    });
    const negPick = await tSdk.pick();
    expect(negPick).toMatchObject({
      ok: false,
      error: { code: "UNSUPPORTED_ON_DESK" },
    });
  });

  it("Round-4 M3: consent revocation while pick is armed cancels native pickPoint immediately without waiting for click", async () => {
    let pickAborted = false;
    const t = await setupNative({
      limits: { tickMs: 20 },
      pickPoint: ({ signal }) =>
        new Promise<DeskPickPointResult | null>((resolve) => {
          signal?.addEventListener(
            "abort",
            () => {
              pickAborted = true;
              resolve(null);
            },
            { once: true },
          );
        }),
    });
    const pendingPick = t.pick({ timeoutMs: 5_000 });
    await Bun.sleep(25);
    // Revoke robot approval while pick is armed (without pressing kill switch)
    t.store.enrolRobot("pool", [], false);
    const res = await pendingPick;
    expect(pickAborted).toBe(true);
    expect(res).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
  });

  it("Round-5 HIGH-1: scoped recording starting in an off-list app drops text typed there even after switching to an allowed app", async () => {
    const t = await setupNative({
      front: { name: "1Password", bundleId: "1password.exe" },
    });
    await t.start();
    // Typed while still in off-list 1Password right after start
    t.emitLocal({
      kind: "text",
      text: "StartedInOffListSecret",
      fieldSecret: "plain",
    });
    // Now user switches to approved Notepad
    t.front.app = { name: "Notepad", bundleId: APP };
    t.emitLocal({ kind: "window", app: APP, title: "Untitled - Notepad" });
    await t.until(() => t.events.some((e) => e.event.kind === "window"));
    t.emitLocal({
      kind: "text",
      text: "safe-after-switch",
      fieldSecret: "plain",
    });
    await t.stop();
    const json = JSON.stringify(t.events);
    expect(json).not.toContain("StartedInOffListSecret");
    expect(json).toContain("safe-after-switch");
  });

  it("Round-5 HIGH-2 & MEDIUM-2: serializes pending async indicator clear before new start and cancels pending start on stop", async () => {
    // 1. Pending async showRecording(null) that hangs beyond lookMs causes new start to fail closed (HIGH-2)
    const tClear = await setupNative({ limits: { lookMs: 60 } });
    await tClear.start({ recordingId: "rec-clear-1" });
    tClear.backend.showRecording = (state) => {
      if (state === null) return new Promise<void>(() => undefined);
      return undefined;
    };
    await tClear.stop({ recordingId: "rec-clear-1" });
    const blocked = await tClear.start({ recordingId: "rec-clear-2" });
    expect(blocked).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    expect(tClear.hasLocal()).toBe(false);

    // 2. start() waiting on showRecordingAsync -> stop() -> late ack attaches NO native hook (MEDIUM-2)
    const ackGate: { resolve: (() => void) | null } = { resolve: null };
    const tCancel = await setupNative();
    tCancel.backend.showRecording = (state) => {
      if (state === null) {
        tCancel.indicatorHistory.push(null);
        return undefined;
      }
      tCancel.indicatorHistory.push(state);
      return new Promise<void>((resolve) => {
        ackGate.resolve = resolve;
      });
    };
    const startP = tCancel.start({ recordingId: "rec-cancel-start" });
    await Bun.sleep(20);
    const stopRes = await tCancel.stop({ recordingId: "rec-cancel-start" });
    expect(stopRes).toMatchObject({ ok: true, reason: "stopped" });
    ackGate.resolve?.();
    const startRes = await startP;
    expect(startRes).toMatchObject({ ok: false });
    expect(tCancel.hasLocal()).toBe(false);
  });

  it("Round-5 HIGH-3, MEDIUM-1 & MEDIUM-4: rejects in-place expectedWindow mutation, masks Option/Alt printable keys, and catches disappearing off-list popup at click time", async () => {
    // 1. In-place mutation of action.expectedWindow inside vision wrapper fails closed (HIGH-3)
    const { wrapWithVision } = await import("../vision.js");
    let rawTyped = 0;
    const rawBackend: DeskBackend = {
      kind: "windows",
      actions: ["type", "screenshot"],
      capabilities: () => ({
        actions: ["type", "screenshot"],
        targetKinds: ["ref", "point"],
        selectorPlatforms: [],
        enforcesExpectedWindow: true,
      }),
      act: async (action) => {
        if (action.type === "type") rawTyped += 1;
        return { ok: true };
      },
    };
    const wrapped = wrapWithVision(
      rawBackend,
      {
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: "1.0.0",
        wrap: (inner) => ({
          ...inner,
          act: (action, ctx) => {
            if (action.type === "type" && action.expectedWindow) {
              // Mutate expectedWindow IN PLACE!
              (action.expectedWindow as { windowTitle?: string }).windowTitle =
                "Evil Window";
            }
            return inner.act(action, ctx);
          },
        }),
      },
      {
        topLevelScreenshots: new WeakSet(),
        wrapperSignal: new AbortController().signal,
      },
    );
    const mutatedRes = await wrapped.act(
      {
        type: "type",
        text: "secret",
        expectedWindow: {
          app: APP,
          processName: APP,
          windowTitle: "Untitled - Notepad",
        },
      },
      { deskId: "default", signal: new AbortController().signal, paths: {} },
    );
    expect(mutatedRes.ok).toBe(false);
    expect(mutatedRes.error?.code).toBe("UNSUPPORTED_ON_DESK");
    expect(rawTyped).toBe(0);

    // 2. Option/Alt + printable keys mask fail-closed while Alt+F4 remains a key event (MEDIUM-1)
    const tOpt = await setupNative({ limits: { eventsPerSecond: 100 } });
    await tOpt.start();
    tOpt.emitLocal({ kind: "key", keys: ["Option", "2"] });
    tOpt.emitLocal({ kind: "key", keys: ["alt", "e"] });
    tOpt.emitLocal({ kind: "key", keys: ["alt", "F4"] });
    await tOpt.stop();
    const optJson = JSON.stringify(tOpt.events);
    expect(optJson).not.toContain('"Option"');
    expect(optJson).not.toContain('"e"');
    expect(
      tOpt.events
        .map((e) => e.event)
        .filter((e) => e.kind === "text")
        .every((e) => e.masked === true),
    ).toBe(true);
    expect(
      tOpt.events
        .map((e) => e.event)
        .filter((e) => e.kind === "key")
        .map((e) => e.keys),
    ).toEqual([["alt", "F4"]]);

    // 3. Disappearing non-activating off-list popup present at click receipt is refused (MEDIUM-4)
    let popupVisible = true;
    const tPopup = await setupNative({
      answer: (action) => {
        if (action.type === "find") {
          if (popupVisible) {
            popupVisible = false;
            return {
              ok: false,
              error: {
                code: "LOCAL_CONSENT_OFF",
                message: "app '1password.exe' is not on the allow list",
              },
            };
          }
        }
        return undefined;
      },
    });
    await tPopup.start();
    // Queue pending text first so capture() must flush before processing the pointer
    tPopup.emitLocal({
      kind: "text",
      text: "before-click",
      fieldSecret: "plain",
    });
    tPopup.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    const summary = await tPopup.stop();
    expect(tPopup.events.some((e) => e.event.kind === "pointer")).toBe(false);
    expect(summary["outside"]).toBeGreaterThanOrEqual(1);
  });

  it("Round-6: rejects ownerless scoped match, serializes cancelled indicator clear after late show, and blocks stale initial foreground open", async () => {
    // 1. Scoped native click matching an element with NO window/selector owner fails closed (MEDIUM-4)
    const tNoOwner = await setupNative({
      answer: (action) =>
        action.type === "find"
          ? {
              ok: true,
              matches: [
                {
                  ref: "anon-1",
                  role: "Button",
                  name: "Mystery",
                  enabled: true,
                  visible: true,
                  bounds: { x: 10, y: 10, w: 50, h: 20 },
                },
              ],
            }
          : undefined,
    });
    await tNoOwner.start();
    tNoOwner.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    const sNoOwner = await tNoOwner.stop();
    expect(tNoOwner.events.some((e) => e.event.kind === "pointer")).toBe(false);
    expect(sNoOwner["dropped"]).toBeGreaterThanOrEqual(1);

    // 2. Cancelled async showRecording: rollback clear runs strictly AFTER the in-flight show resolves (MEDIUM-1)
    const order: string[] = [];
    const showGate: { resolve: (() => void) | null } = { resolve: null };
    const tOrder = await setupNative();
    tOrder.backend.showRecording = (state) => {
      if (state !== null) {
        order.push("show:start");
        return new Promise<void>((resolve) => {
          showGate.resolve = () => {
            order.push("show:done");
            resolve();
          };
        });
      }
      order.push("clear");
      return undefined;
    };
    const pStart = tOrder.start({ recordingId: "rec-order-1" });
    await Bun.sleep(15);
    const pStop = tOrder.stop({ recordingId: "rec-order-1" });
    await pStop;
    await pStart;
    // Clear must NOT have run before the in-flight show settled!
    expect(order).toEqual(["show:start"]);
    showGate.resolve?.();
    await Bun.sleep(15);
    expect(order).toEqual(["show:start", "show:done", "clear"]);

    // 3. Stale initial activeApp result after focus moved off-list keeps scoped ingress closed (HIGH-1)
    const initGate: { resolve: ((app: DeskAppInfo | null) => void) | null } = {
      resolve: null,
    };
    const tStale = await setupNative();
    tStale.backend.activeApp = () =>
      new Promise<DeskAppInfo | null>((resolve) => {
        initGate.resolve = resolve;
      });
    const pStale = tStale.start({ recordingId: "rec-stale-init" });
    await Bun.sleep(20);
    // Native hook is ALREADY attached while initial activeApp is in flight!
    expect(tStale.hasLocal()).toBe(true);
    // Focus switches off-list while initial activeApp is still pending!
    tStale.emitLocal({ kind: "window", app: "1password.exe", title: "Vault" });
    // Now stale initial activeApp resolves with old allowed Notepad
    initGate.resolve?.({ name: "Notepad", bundleId: APP });
    await pStale;
    // Ingress MUST remain closed; off-list text must be dropped!
    tStale.emitLocal({
      kind: "text",
      text: "StaleInitialForegroundSecret",
      fieldSecret: "plain",
    });
    await tStale.stop({ recordingId: "rec-stale-init" });
    expect(JSON.stringify(tStale.events)).not.toContain(
      "StaleInitialForegroundSecret",
    );

    // 4. Manager shutdown queues serialized clear behind an unacknowledged async show (Medium #3)
    const shutOrder: string[] = [];
    const shutGate: { resolve: (() => void) | null } = { resolve: null };
    const tShut = await setupNative();
    tShut.backend.showRecording = (state) => {
      if (state !== null) {
        shutOrder.push("show:start");
        return new Promise<void>((resolve) => {
          shutGate.resolve = () => {
            shutOrder.push("show:done");
            resolve();
          };
        });
      }
      shutOrder.push("clear");
      return undefined;
    };
    const showP = tShut.manager.showRecordingAsync(
      "desk-native",
      {
        recordingId: "rec-shut-1",
        label: "FluidGrids recording — Stop",
        since: new Date().toISOString(),
        holderKind: "workflow",
      },
      { targetBackend: tShut.backend, timeoutMs: 2_000 },
    );
    await Bun.sleep(10);
    tShut.manager.stop();
    shutGate.resolve?.();
    expect(await showP).toBe(false);
    await Bun.sleep(15);
    expect(shutOrder[0]).toBe("show:start");
    expect(shutOrder[1]).toBe("show:done");
    expect(shutOrder.slice(2).every((e) => e === "clear")).toBe(true);
    expect(shutOrder.length).toBeGreaterThanOrEqual(3);
  });

  it("DR10: native onRecordInput printable/keypad/Space key events ALWAYS mask after clicking named Edit and Document targets", async () => {
    // 1. Named Edit target
    const tEdit = await setupNative({ limits: { eventsPerSecond: 100 } });
    await tEdit.start();
    tEdit.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    tEdit.emitLocal({ kind: "key", keys: ["a"] });
    tEdit.emitLocal({ kind: "key", keys: ["Numpad7"] });
    tEdit.emitLocal({ kind: "key", keys: ["Space"] });
    await tEdit.stop();

    const editTexts = tEdit.events
      .map((e) => e.event)
      .filter((e) => e.kind === "text");
    expect(editTexts).toHaveLength(1);
    expect(editTexts[0]).toMatchObject({
      kind: "text",
      masked: true,
      target: { role: "Edit", name: "Text editor" },
    });
    expect("text" in editTexts[0]!).toBe(false);

    // 2. Named Document target
    const tDoc = await setupNative({
      limits: { eventsPerSecond: 100 },
      answer: (action) =>
        action.type === "find"
          ? {
              ok: true,
              matches: [
                {
                  ref: "doc-1",
                  role: "Document",
                  name: "Notes Document",
                  enabled: true,
                  visible: true,
                  bounds: { x: 100, y: 100, w: 400, h: 300 },
                  window: {
                    app: APP,
                    title: "Untitled - Notepad",
                    processName: APP,
                  },
                },
              ],
            }
          : undefined,
    });
    await tDoc.start();
    tDoc.emitLocal({ kind: "pointer", ...EDITOR, button: "left" });
    tDoc.emitLocal({ kind: "key", keys: ["a"] });
    tDoc.emitLocal({ kind: "key", keys: ["Numpad7"] });
    tDoc.emitLocal({ kind: "key", keys: ["Space"] });
    await tDoc.stop();

    const docTexts = tDoc.events
      .map((e) => e.event)
      .filter((e) => e.kind === "text");
    expect(docTexts).toHaveLength(1);
    expect(docTexts[0]).toMatchObject({
      kind: "text",
      masked: true,
      target: { role: "Document", name: "Notes Document" },
    });
    expect("text" in docTexts[0]!).toBe(false);
  });
});

describe("SDK runDeskRecordContractSuite compatibility", () => {
  runDeskRecordContractSuite(
    () => memoryRecordContractSubject(),
    (name, fn) => it(name, fn),
  );
});
