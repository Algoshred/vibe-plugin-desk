import { afterAll, afterEach, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";

import type {
  DeskAction,
  DeskBackendResult,
} from "@vibecontrols/plugin-sdk/desk";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import {
  BRIDGE_STREAM_LIMITS,
  type BridgeFrame,
  type BridgeFrameSink,
  bridgeFrameSink,
  type BridgeStreamLimits,
  DeskBridgeStreams,
  DeskStreamError,
  type FrameEncoder,
  type FrameSendResult,
  frameSize,
  type LiveViewTerms,
  parseStreamInput,
  parseStreamStart,
  runtimeFrameEncoder,
  type StreamInputState,
  translateEvent,
} from "../bridge-stream.js";
import { DESK_CONFIG, DeskManager, type DeskViewingState } from "../manager.js";
import { DeskRemote, DeskRemoteError } from "../remote.js";
import type { DeskSafety } from "../safety.js";
import { fakeBackend, fakeHost, solidPng, tempDir } from "./helpers.js";

const dirs: string[] = [];
const running: DeskBridgeStreams[] = [];
afterEach(() => {
  for (const streams of running.splice(0)) streams.stopAll("plugin_stopped");
});
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function until(check: () => boolean, ms = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error("timed out");
    await wait(5);
  }
}

/** A PNG header of the given size: enough for `pngSize`, not decodable. */
function pngHeader(width: number, height: number, salt = 0): Uint8Array {
  const bytes = new Uint8Array(34);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const view = new DataView(bytes.buffer);
  view.setUint32(16, width);
  view.setUint32(20, height);
  bytes[33] = salt;
  return bytes;
}

const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);

/** An encoder that records what it was asked for and answers a tiny JPEG. */
function fakeEncoder(size: (quality: number) => number = () => JPEG.length) {
  const calls: Array<{ width: number; height: number; quality: number }> = [];
  const encoder: FrameEncoder = async (_png, out) => {
    calls.push(out);
    const bytes = new Uint8Array(size(out.quality));
    bytes.set(JPEG.subarray(0, Math.min(JPEG.length, bytes.length)));
    return bytes;
  };
  return { encoder, calls };
}

function fakeSink(answer: () => FrameSendResult = () => "sent") {
  const frames: BridgeFrame[] = [];
  /** When each frame was handed over, sent or not. */
  const handed: number[] = [];
  let connected = true;
  let epoch = 1;
  const sink: BridgeFrameSink = {
    publishFrame: (frame) => {
      handed.push(Date.now());
      const result = answer();
      if (result === "sent") frames.push(frame);
      return result;
    },
    isConnected: () => connected,
    connectionEpoch: () => epoch,
  };
  return {
    sink,
    frames,
    handed,
    disconnect: () => {
      connected = false;
    },
    reconnect: () => {
      epoch += 1;
    },
  };
}

/** Fast frames and keyframes so the tests run in milliseconds. */
const FAST: BridgeStreamLimits = {
  ...BRIDGE_STREAM_LIMITS,
  keyframeMs: 60_000,
};

interface SetupOptions {
  config?: Record<string, string>;
  kind?: string;
  screen?: () => Uint8Array;
  act?: (action: DeskAction) => Promise<DeskBackendResult>;
  sink?: BridgeFrameSink | null;
  encoder?: FrameEncoder | null;
  limits?: BridgeStreamLimits;
  actions?: DeskAction["type"][];
  /** The terms without the approval; the setup adds a test approval. */
  liveView?: () => Omit<LiveViewTerms, "consent"> | null;
  /** Whether the test approval still holds (default: it does). */
  consentHolds?: () => boolean;
  /** Pause on input for the session's holder kind (default: off). */
  pauseOnInput?: boolean;
  enforcesAppScope?: boolean;
}

/** The approval every test session runs under. */
const CONSENT = { holderKind: "steward" as const };

async function setup(options: SetupOptions = {}) {
  const dataDir = tempDir();
  dirs.push(dataDir);
  const h = fakeHost(options.config ?? { [DESK_CONFIG.remoteControl]: "on" });
  const calls: DeskAction[] = [];
  const scopes: Array<unknown> = [];
  const viewing: Array<DeskViewingState | null> = [];
  const fake = fakeBackend(options.kind ?? "x11", {
    ...(options.actions ? { actions: options.actions } : {}),
    async act(action, context): Promise<DeskBackendResult> {
      calls.push(action);
      if (action.type === "screenshot") {
        // The meta adds `appScope` to the SDK's context type (DeskAppScopedContext).
        scopes.push((context as { appScope?: unknown }).appScope);
      }
      if (options.act) return options.act(action);
      return action.type === "screenshot"
        ? {
            ok: true,
            screenshotPng: (options.screen ?? (() => pngHeader(2560, 1440)))(),
          }
        : { ok: true };
    },
  });
  const backend = Object.assign(fake.backend, {
    showViewing: (state: DeskViewingState | null) => void viewing.push(state),
    enforcesAppScope: options.enforcesAppScope ?? false,
  });
  h.host.serviceRegistry?.registerProvider?.("desk", backend, "desk-x11");
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const sink = fakeSink();
  const encoder = fakeEncoder();
  const live = options.liveView ?? (() => ({ key: "session-1", apps: null }));
  // The person's input listeners, as DeskSafety.watchTakeover keeps them.
  const personWatchers = new Set<{ kind: string; onInput: () => void }>();
  const personInput = () => {
    if (!options.pauseOnInput) return;
    for (const w of [...personWatchers]) w.onInput();
  };
  const streams = new DeskBridgeStreams(manager, {
    sink: () => (options.sink === undefined ? sink.sink : options.sink),
    encoder: options.encoder === undefined ? encoder.encoder : options.encoder,
    limits: options.limits ?? FAST,
    log: new BoundLogger(undefined, "test"),
    liveView: () => {
      const terms = live();
      return terms && { ...terms, consent: CONSENT };
    },
    consentHolds: (consent) =>
      consent === CONSENT && (options.consentHolds ?? (() => true))(),
    watchPersonInput: (kind, onInput) => {
      const watcher = { kind, onInput };
      personWatchers.add(watcher);
      return () => void personWatchers.delete(watcher);
    },
  });
  running.push(streams);
  return {
    ...h,
    manager,
    streams,
    calls,
    scopes,
    viewing,
    sink,
    encoder,
    personInput,
    personWatchers,
  };
}

const START = {
  streamId: "ds-1",
  sessionKey: "default",
  viewer: { holderKind: "steward", holderRef: "user-1" },
};

async function code(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof DeskStreamError || err instanceof DeskRemoteError) {
      return err.code;
    }
    throw err;
  }
  return "OK";
}

describe("parseStreamStart", () => {
  it("reads a start and applies the OD-10 caps", () => {
    expect(
      parseStreamStart({
        ...START,
        maxFps: 30,
        maxWidth: 4000,
        quality: 90,
        provider: "desk-x11",
      }),
    ).toEqual({
      streamId: "ds-1",
      sessionKey: "default",
      viewer: { holderKind: "steward", holderRef: "user-1" },
      fps: 5,
      maxWidth: 1280,
      quality: 60,
      provider: "desk-x11",
    });
  });

  it("defaults to the caps and keeps lower values", () => {
    expect(parseStreamStart(START)).toMatchObject({
      fps: 5,
      maxWidth: 1280,
      quality: 60,
    });
    expect(
      parseStreamStart({ ...START, maxFps: 2, maxWidth: 640, quality: 40 }),
    ).toMatchObject({ fps: 2, maxWidth: 640, quality: 40 });
  });

  it.each([
    ["not an object", null],
    ["a bad stream id", { ...START, streamId: "a b" }],
    ["no session", { ...START, sessionKey: undefined }],
    ["no viewer", { ...START, viewer: undefined }],
    [
      "an unknown holder kind",
      { ...START, viewer: { holderKind: "robot", holderRef: "x" } },
    ],
    [
      "a bad holder ref",
      { ...START, viewer: { holderKind: "person", holderRef: "" } },
    ],
    ["a bad provider", { ...START, provider: "a b" }],
    ["a zero frame rate", { ...START, maxFps: 0 }],
    ["a fractional width", { ...START, maxWidth: 1.5 }],
  ])("refuses %s", (_label, payload) => {
    expect(() => parseStreamStart(payload)).toThrow(DeskStreamError);
  });
});

describe("parseStreamInput", () => {
  const base = {
    streamId: "ds-1",
    sessionKey: "default",
    fencingToken: "9",
  };

  it("reads every event kind and drops unknown fields", () => {
    const parsed = parseStreamInput({
      ...base,
      events: [
        { kind: "pointer_move", x: 1, y: 2, extra: true },
        { kind: "pointer_down", x: 1, y: 2, button: "left" },
        { kind: "pointer_up", x: 1, y: 2, button: "middle" },
        { kind: "wheel", x: 1, y: 2, dx: 0, dy: -3 },
        { kind: "key_down", key: "Enter" },
        { kind: "key_up", key: "Enter" },
        { kind: "text", text: "hello" },
      ],
    });
    expect(parsed.events).toEqual([
      { kind: "pointer_move", x: 1, y: 2 },
      { kind: "pointer_down", x: 1, y: 2, button: "left" },
      { kind: "pointer_up", x: 1, y: 2, button: "middle" },
      { kind: "wheel", x: 1, y: 2, dx: 0, dy: -3 },
      { kind: "key_down", key: "Enter" },
      { kind: "key_up", key: "Enter" },
      { kind: "text", text: "hello" },
    ]);
  });

  const event = { kind: "pointer_move", x: 1, y: 1 };
  it.each([
    ["not an object", "x"],
    ["no events", { ...base, events: [] }],
    [
      "101 events",
      { ...base, events: Array.from({ length: 101 }, () => event) },
    ],
    ["a bad token", { ...base, fencingToken: "-1", events: [event] }],
    ["a bad stream id", { ...base, streamId: "", events: [event] }],
    ["a bad session", { ...base, sessionKey: 5, events: [event] }],
    ["an unknown kind", { ...base, events: [{ kind: "drag" }] }],
    [
      "a negative coordinate",
      { ...base, events: [{ kind: "pointer_move", x: -1, y: 0 }] },
    ],
    [
      "a bad button",
      { ...base, events: [{ kind: "pointer_down", x: 1, y: 1, button: "x" }] },
    ],
    [
      "a huge wheel",
      { ...base, events: [{ kind: "wheel", x: 1, y: 1, dx: 1e9, dy: 0 }] },
    ],
    [
      "a long key",
      { ...base, events: [{ kind: "key_down", key: "k".repeat(33) }] },
    ],
    [
      "too much text",
      { ...base, events: [{ kind: "text", text: "t".repeat(1001) }] },
    ],
    ["an event that is not an object", { ...base, events: [1] }],
  ])("refuses %s", (_label, payload) => {
    expect(() => parseStreamInput(payload)).toThrow(DeskStreamError);
  });

  it("never repeats the typed text in an error", () => {
    try {
      parseStreamInput({
        ...base,
        events: [{ kind: "text", text: `secret-${"x".repeat(1000)}` }],
      });
    } catch (err) {
      expect(String(err)).not.toContain("secret");
    }
  });
});

describe("frameSize", () => {
  it("scales a wide screen to 1,280 px wide", () => {
    expect(frameSize({ width: 2560, height: 1440 }, 1280)).toEqual({
      width: 1280,
      height: 720,
    });
  });

  it("never enlarges a small screen", () => {
    expect(frameSize({ width: 800, height: 600 }, 1280)).toEqual({
      width: 800,
      height: 600,
    });
  });

  it("keeps a tall screen within the height cap", () => {
    expect(frameSize({ width: 1000, height: 10_000 }, 1280)).toEqual({
      width: 410,
      height: 4096,
    });
  });
});

describe("translateEvent", () => {
  const geometry = {
    frame: { width: 1280, height: 720 },
    screen: { width: 2560, height: 1440 },
  };
  const fresh = (): StreamInputState => ({
    pressed: null,
    modifiers: new Set(),
  });

  it("turns a press and release into a click in screen pixels", () => {
    const state = fresh();
    expect(
      translateEvent({ kind: "pointer_move", x: 5, y: 5 }, state, geometry),
    ).toBeNull();
    expect(
      translateEvent(
        { kind: "pointer_down", x: 100, y: 50, button: "left" },
        state,
        geometry,
      ),
    ).toBeNull();
    expect(
      translateEvent(
        { kind: "pointer_up", x: 100, y: 50, button: "left" },
        state,
        geometry,
      ),
    ).toEqual({ type: "click", target: { by: "point", x: 200, y: 100 } });
  });

  it("clicks the right button and clamps to the screen", () => {
    const state = fresh();
    translateEvent(
      { kind: "pointer_down", x: 0, y: 0, button: "right" },
      state,
      geometry,
    );
    expect(
      translateEvent(
        { kind: "pointer_up", x: 5000, y: 5000, button: "right" },
        state,
        geometry,
      ),
    ).toEqual({
      type: "click",
      target: { by: "point", x: 2559, y: 1439 },
      button: "right",
    });
  });

  it("ignores the middle button and a release without its press", () => {
    const state = fresh();
    translateEvent(
      { kind: "pointer_down", x: 1, y: 1, button: "middle" },
      state,
      geometry,
    );
    expect(
      translateEvent(
        { kind: "pointer_up", x: 1, y: 1, button: "middle" },
        state,
        geometry,
      ),
    ).toBeNull();
    expect(
      translateEvent(
        { kind: "pointer_up", x: 1, y: 1, button: "left" },
        state,
        geometry,
      ),
    ).toBeNull();
    translateEvent(
      { kind: "pointer_down", x: 1, y: 1, button: "left" },
      state,
      geometry,
    );
    expect(
      translateEvent(
        { kind: "pointer_up", x: 1, y: 1, button: "right" },
        state,
        geometry,
      ),
    ).toBeNull();
  });

  it("scrolls at a point and skips an empty wheel", () => {
    const state = fresh();
    expect(
      translateEvent(
        { kind: "wheel", x: 10, y: 10, dx: 0.2, dy: -0.2 },
        state,
        geometry,
      ),
    ).toBeNull();
    expect(
      translateEvent(
        { kind: "wheel", x: 10, y: 10, dx: 0, dy: 3 },
        state,
        geometry,
      ),
    ).toEqual({
      type: "scroll",
      target: { by: "point", x: 20, y: 20 },
      dx: 0,
      dy: 3,
    });
  });

  it("types printable keys and sends chords as one combination", () => {
    const state = fresh();
    expect(
      translateEvent({ kind: "key_down", key: "a" }, state, geometry),
    ).toEqual({
      type: "type",
      text: "a",
    });
    expect(
      translateEvent({ kind: "key_down", key: "Enter" }, state, geometry),
    ).toEqual({ type: "key", keys: ["Enter"] });
    expect(
      translateEvent({ kind: "key_down", key: "Shift" }, state, geometry),
    ).toBeNull();
    expect(
      translateEvent({ kind: "key_down", key: "Control" }, state, geometry),
    ).toBeNull();
    expect(
      translateEvent({ kind: "key_down", key: "s" }, state, geometry),
    ).toEqual({
      type: "key",
      keys: ["Control+Shift+s"],
    });
    expect(
      translateEvent({ kind: "key_up", key: "Control" }, state, geometry),
    ).toBeNull();
    expect(
      translateEvent({ kind: "key_down", key: "S" }, state, geometry),
    ).toEqual({
      type: "type",
      text: "S",
    });
  });

  it("types text as it is", () => {
    expect(
      translateEvent({ kind: "text", text: "héllo" }, fresh(), geometry),
    ).toEqual({ type: "type", text: "héllo" });
  });
});

describe("DeskBridgeStreams.start", () => {
  it("refuses while nobody the person approved is in control", async () => {
    const t = await setup({ liveView: () => null });
    expect(await code(t.streams.start(START))).toBe("LOCAL_CONSENT_OFF");
    expect(t.calls).toEqual([]);
  });

  it("ends a view once no session is in control, and keeps a takeover that keeps typing", async () => {
    const SESSION = { key: "session-1", apps: null };
    let inControl: typeof SESSION | null = SESSION;
    const t = await setup({ liveView: () => inControl });
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    inControl = null;
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "session_ended",
    });

    inControl = SESSION;
    let salt = 0;
    const u = await setup({
      liveView: () => inControl,
      screen: () => pngHeader(2560, 1440, salt++ % 200),
      limits: { ...FAST, takeoverIdleMs: 400 },
    });
    await u.streams.start(START);
    await until(() => u.sink.frames.length === 1);
    await u.manager.raiseFence("default", "7", "desk-x11");
    await u.streams.input(
      {
        streamId: "ds-1",
        sessionKey: "default",
        fencingToken: "7",
        events: [{ kind: "text", text: "a" }],
      },
      { signal: new AbortController().signal },
    );
    inControl = null;
    const frames = u.sink.frames.length;
    await until(() => u.sink.frames.length > frames);
    expect(u.streams.size).toBe(1);
    await until(() => u.streams.size === 0);
  });

  it("ends every stream when the session ends, but not when it goes idle", async () => {
    const t = await setup();
    await t.streams.start(START);
    t.streams.sessionEnded("idle");
    t.streams.sessionEnded(undefined);
    expect(t.streams.size).toBe(1);
    for (const reason of [
      "kill_switch",
      "consent_revoked",
      "preempted",
      "superseded",
    ]) {
      await t.streams.start(START);
      t.streams.sessionEnded(reason);
      expect(t.streams.size).toBe(0);
    }
    // View-only streams end on script_ended, while active takeovers survive.
    await t.streams.start(START);
    t.streams.sessionEnded("script_ended");
    expect(t.streams.size).toBe(0);
    expect(
      t.audit.filter((a) => a.event === "desk.stream").at(-1)?.payload,
    ).toMatchObject({
      reason: "session_ended",
    });

    await t.manager.raiseFence("default", "10");
    const framesBefore = t.sink.frames.length;
    await t.streams.start(START);
    await until(() => t.sink.frames.length > framesBefore);
    await t.streams.input(
      {
        streamId: START.streamId,
        sessionKey: "default",
        fencingToken: "10",
        events: [{ kind: "text", text: "a" }],
      },
      { signal: new AbortController().signal },
    );
    t.streams.sessionEnded("script_ended");
    expect(t.streams.size).toBe(1);
    t.streams.stop({ streamId: START.streamId });
  });

  it("refuses without a frame sink or an encoder", async () => {
    expect(await code((await setup({ sink: null })).streams.start(START))).toBe(
      "UNSUPPORTED_ON_DESK",
    );
    expect(
      await code((await setup({ encoder: null })).streams.start(START)),
    ).toBe("UNSUPPORTED_ON_DESK");
  });

  it("refuses while remote control is off or the kill switch is on", async () => {
    expect(await code((await setup({ config: {} })).streams.start(START))).toBe(
      "LOCAL_CONSENT_OFF",
    );
    const killed = await setup({
      config: {
        [DESK_CONFIG.remoteControl]: "on",
        [DESK_CONFIG.killSwitch]: "on",
      },
    });
    expect(await code(killed.streams.start(START))).toBe("KILL_SWITCH");
  });

  it("refuses an unknown provider and one without screenshots", async () => {
    const t = await setup();
    expect(
      await code(t.streams.start({ ...START, provider: "desk-missing" })),
    ).toBe("DESK_OFFLINE");
    const blind = await setup({ actions: ["click"] });
    expect(await code(blind.streams.start(START))).toBe("UNSUPPORTED_ON_DESK");
  });

  it("sends a scaled JPEG frame at once, audits and shows the viewing state", async () => {
    const t = await setup();
    const answer = await t.streams.start({ ...START, quality: 50 });
    expect(answer).toEqual({
      ok: true,
      streamId: "ds-1",
      maxFps: 5,
      maxWidth: 1280,
      quality: 50,
    });
    await until(() => t.sink.frames.length === 1);
    const frame = t.sink.frames[0]!;
    expect(frame).toMatchObject({ streamId: "ds-1", seq: 0, w: 1280, h: 720 });
    expect([...frame.jpeg.subarray(0, 3)]).toEqual([0xff, 0xd8, 0xff]);
    expect(t.encoder.calls[0]).toEqual({
      width: 1280,
      height: 720,
      quality: 50,
    });
    expect(
      t.audit.find((a) => a.event === "desk.stream.started")?.payload,
    ).toEqual({
      transport: "bridge",
      streamId: "ds-1",
      sessionKey: "default",
      provider: "desk-x11",
      viewerKind: "steward",
      viewerRef: "user-1",
    });
    expect(t.viewing[0]).toMatchObject({ viewers: ["steward"] });
    expect(t.streams.size).toBe(1);
  });

  it("is idempotent for the same stream and refuses its id on another session", async () => {
    const t = await setup();
    await t.streams.start(START);
    expect(await t.streams.start(START)).toMatchObject({ streamId: "ds-1" });
    expect(t.streams.size).toBe(1);
    expect(await code(t.streams.start({ ...START, sessionKey: "other" }))).toBe(
      "BAD_REQUEST",
    );
  });

  it("runs at most two streams", async () => {
    const t = await setup();
    await t.streams.start(START);
    await t.streams.start({ ...START, streamId: "ds-2" });
    expect(await code(t.streams.start({ ...START, streamId: "ds-3" }))).toBe(
      "TOO_MANY_REQUESTS",
    );
  });
});

describe("DeskBridgeStreams frames", () => {
  it("skips an unchanged screen and sends a changed one", async () => {
    let salt = 0;
    const t = await setup({ screen: () => pngHeader(800, 600, salt) });
    await t.streams.start({ ...START, maxFps: 5 });
    await until(() => t.sink.frames.length === 1);
    await wait(450);
    expect(t.sink.frames.length).toBe(1);
    salt = 1;
    await until(() => t.sink.frames.length === 2);
    expect(t.sink.frames[1]!.seq).toBe(1);
  });

  it("sends at most the requested frames a second", async () => {
    let salt = 0;
    const t = await setup({ screen: () => pngHeader(800, 600, salt++ % 250) });
    await t.streams.start({ ...START, maxFps: 5 });
    await wait(1000);
    // The first frame goes at once, then one every 200 ms.
    expect(t.sink.frames.length).toBeGreaterThanOrEqual(3);
    expect(t.sink.frames.length).toBeLessThanOrEqual(6);
  });

  it("sends an unchanged screen again as a keyframe", async () => {
    const t = await setup({
      screen: () => pngHeader(800, 600),
      limits: { ...FAST, keyframeMs: 300 },
    });
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 2);
    // The keyframe reuses the encoded frame.
    expect(t.encoder.calls.length).toBe(1);
    expect(t.sink.frames[1]!.seq).toBe(1);
  });

  it("lowers the quality until the frame fits, or skips the screen", async () => {
    const big = BRIDGE_STREAM_LIMITS.maxJpegBytes + 1;
    const t = await setup({
      encoder: fakeEncoder((q) => (q > 30 ? big : 10)).encoder,
    });
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    expect(t.sink.frames[0]!.jpeg.byteLength).toBe(10);

    const never = fakeEncoder(() => big);
    const u = await setup({ encoder: never.encoder });
    await u.streams.start(START);
    await until(() => never.calls.length >= 4);
    expect(u.sink.frames.length).toBe(0);
    expect(never.calls.map((c) => c.quality).slice(0, 4)).toEqual([
      60, 36, 21, 20,
    ]);
  });

  it("sends a dropped screen again", async () => {
    let n = 0;
    const sink = fakeSink(() => (n++ === 0 ? "dropped" : "sent"));
    const t = await setup({
      sink: sink.sink,
      screen: () => pngHeader(800, 600),
    });
    await t.streams.start(START);
    await until(() => sink.frames.length === 1);
    expect(sink.frames[0]!.seq).toBe(0);
  });

  it("ends when the bridge closes", async () => {
    const t = await setup();
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    t.sink.disconnect();
    await until(() => t.streams.size === 0);
    const summary = t.audit.find((a) => a.event === "desk.stream")?.payload;
    expect(summary).toMatchObject({ reason: "bridge_closed", frames: 1 });
    expect(t.viewing.at(-1)).toBeNull();
  });

  it("ends when the agent says the bridge closed", async () => {
    const sink = fakeSink(() => "closed");
    const t = await setup({ sink: sink.sink });
    await t.streams.start(START);
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "bridge_closed",
    });
  });

  it("ends on the kill switch and when remote control is turned off", async () => {
    const t = await setup();
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    t.manager.engageKillSwitch();
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "kill_switch",
    });

    const u = await setup();
    await u.streams.start(START);
    await until(() => u.sink.frames.length === 1);
    delete u.config[DESK_CONFIG.remoteControl];
    await until(() => u.streams.size === 0);
    expect(
      u.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "remote_control_off",
    });
  });

  it("ends after repeated capture failures", async () => {
    const t = await setup({
      act: async () => ({
        ok: false,
        error: { code: "TIMEOUT", message: "slow" },
      }),
      limits: { ...FAST, maxCaptureFailures: 2 },
    });
    await t.streams.start(START);
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "capture_failed",
      frames: 0,
    });
  });

  it("ends when the encoder keeps failing", async () => {
    const t = await setup({
      encoder: async () => {
        throw new Error("no codec");
      },
      limits: { ...FAST, maxCaptureFailures: 2 },
    });
    await t.streams.start(START);
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "capture_failed",
    });
  });

  it("ends at the hard ceiling", async () => {
    const t = await setup({ limits: { ...FAST, maxStreamMs: 0 } });
    await t.streams.start(START);
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "max_duration",
    });
  });

  it("stops on request, idempotently, and sends nothing after", async () => {
    const t = await setup();
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    expect(t.streams.stop({ streamId: "ds-1" })).toEqual({
      ok: true,
      streamId: "ds-1",
      stopped: true,
    });
    expect(t.streams.stop({ streamId: "ds-1" })).toEqual({
      ok: true,
      streamId: "ds-1",
      stopped: false,
    });
    const sent = t.sink.frames.length;
    await wait(450);
    expect(t.sink.frames.length).toBe(sent);
    expect(() => t.streams.stop({ streamId: "a b" })).toThrow(DeskStreamError);
    expect(() => t.streams.stop(null)).toThrow(DeskStreamError);
  });
});

describe("DeskBridgeStreams.input", () => {
  const signal = () => ({ signal: new AbortController().signal });
  const input = (over: Record<string, unknown> = {}) => ({
    streamId: "ds-1",
    sessionKey: "default",
    fencingToken: "7",
    events: [
      { kind: "pointer_down", x: 100, y: 50, button: "left" },
      { kind: "pointer_up", x: 100, y: 50, button: "left" },
      { kind: "text", text: "hunter2" },
    ],
    ...over,
  });

  async function streaming(options: SetupOptions = {}) {
    const t = await setup(options);
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    return t;
  }

  it("refuses input on an unknown stream or another session", async () => {
    const t = await streaming();
    expect(
      await code(t.streams.input(input({ streamId: "ds-9" }), signal())),
    ).toBe("STREAM_CLOSED");
    expect(
      await code(t.streams.input(input({ sessionKey: "other" }), signal())),
    ).toBe("STREAM_CLOSED");
  });

  it("refuses input unless the token is the desk's current fence", async () => {
    const t = await streaming();
    expect(await code(t.streams.input(input(), signal()))).toBe(
      "STALE_FENCING_TOKEN",
    );
    await t.manager.raiseFence("default", "7", "desk-x11");
    expect(
      await code(t.streams.input(input({ fencingToken: "6" }), signal())),
    ).toBe("STALE_FENCING_TOKEN");
    expect(
      await code(t.streams.input(input({ fencingToken: "8" }), signal())),
    ).toBe("STALE_FENCING_TOKEN");
    expect(t.calls.filter((c) => c.type !== "screenshot")).toEqual([]);
  });

  it("runs the takeover's input in screen pixels and never records the text", async () => {
    const t = await streaming();
    await t.manager.raiseFence("default", "7", "desk-x11");
    expect(await t.streams.input(input(), signal())).toEqual({
      ok: true,
      applied: 2,
    });
    expect(t.calls.filter((c) => c.type !== "screenshot")).toEqual([
      { type: "click", target: { by: "point", x: 200, y: 100 } },
      { type: "type", text: "hunter2" },
    ]);
    t.streams.stop({ streamId: "ds-1" });
    const summary = t.audit.find((a) => a.event === "desk.stream")?.payload;
    expect(summary).toMatchObject({ inputs: 2, reason: "stopped" });
    expect(JSON.stringify(t.audit)).not.toContain("hunter2");
  });

  it("refuses input before the first frame", async () => {
    const t = await setup({ sink: fakeSink(() => "dropped").sink });
    await t.streams.start(START);
    await t.manager.raiseFence("default", "7", "desk-x11");
    expect(await code(t.streams.input(input(), signal()))).toBe(
      "DESK_UNAVAILABLE",
    );
  });

  it("refuses a system shortcut on an own machine before anything runs", async () => {
    const t = await streaming();
    await t.manager.raiseFence("default", "7", "desk-x11");
    const events = [
      { kind: "text", text: "a" },
      { kind: "key_down", key: "Control" },
      { kind: "key_down", key: "Alt" },
      { kind: "key_down", key: "t" },
    ];
    expect(await code(t.streams.input(input({ events }), signal()))).toBe(
      "LOCAL_CONSENT_OFF",
    );
    expect(t.calls.filter((c) => c.type !== "screenshot")).toEqual([]);
  });

  it("lets a browser desk take its own key chords", async () => {
    const t = await streaming({ kind: "browser" });
    await t.manager.raiseFence("default", "7", "desk-x11");
    const events = [
      { kind: "key_down", key: "Control" },
      { kind: "key_down", key: "t" },
    ];
    expect(await t.streams.input(input({ events }), signal())).toEqual({
      ok: true,
      applied: 1,
    });
  });

  it("passes the desk's refusals on and maps the others", async () => {
    let answer: DeskBackendResult = {
      ok: false,
      error: { code: "TARGET_NOT_FOUND", message: "nothing there" },
    };
    const t = await streaming({
      act: async (action) =>
        action.type === "screenshot"
          ? { ok: true, screenshotPng: pngHeader(2560, 1440) }
          : answer,
    });
    await t.manager.raiseFence("default", "7", "desk-x11");
    expect(await code(t.streams.input(input(), signal()))).toBe(
      "DESK_UNAVAILABLE",
    );
    answer = { ok: false, error: { code: "DESK_OFFLINE", message: "gone" } };
    expect(await code(t.streams.input(input(), signal()))).toBe("DESK_OFFLINE");
    t.manager.engageKillSwitch();
    expect(await code(t.streams.input(input(), signal()))).toBe("KILL_SWITCH");
  });

  it("refuses a message whose stream ended while it waited", async () => {
    const t = await streaming();
    await t.manager.raiseFence("default", "7", "desk-x11");
    const aborted = new AbortController();
    aborted.abort();
    // A request that timed out is not a stream that ended.
    expect(
      await code(t.streams.input(input(), { signal: aborted.signal })),
    ).toBe("DESK_UNAVAILABLE");
    expect(t.streams.size).toBe(1);
    const pending = t.streams.input(input(), signal());
    t.streams.stop({ streamId: "ds-1" });
    expect(await code(pending)).toBe("STREAM_CLOSED");
  });
});

describe("bridgeFrameSink", () => {
  it("is null without the agent's frame publisher", () => {
    expect(bridgeFrameSink(undefined)).toBeNull();
    const h = fakeHost();
    // The registry is generic over the service type; this stand-in returns an old agent's service.
    h.host.serviceRegistry!.getService = <T>() =>
      ({ publishEvent: () => {} }) as T;
    expect(bridgeFrameSink(h.host)).toBeNull();
  });

  it("calls the agent and reads an unknown answer as closed", () => {
    const h = fakeHost();
    let answer: unknown = "sent";
    let epoch: unknown = 3;
    const service = {
      publishFrame: () => answer,
      isConnected: () => true,
      connectionEpoch: () => epoch,
    };
    h.host.serviceRegistry!.getService = <T>() => service as T;
    const sink = bridgeFrameSink(h.host)!;
    const frame = { streamId: "s", seq: 0, ts: 1, w: 1, h: 1, jpeg: JPEG };
    expect(sink.publishFrame(frame)).toBe("sent");
    answer = "dropped";
    expect(sink.publishFrame(frame)).toBe("dropped");
    answer = 42;
    expect(sink.publishFrame(frame)).toBe("closed");
    expect(sink.isConnected()).toBe(true);
    expect(sink.connectionEpoch()).toBe(3);
    epoch = "x";
    expect(sink.connectionEpoch()).toBe(-1);
  });

  it("is null for an agent without connection epochs", () => {
    const h = fakeHost();
    const service = { publishFrame: () => "sent", isConnected: () => true };
    // As above: a stand-in for the generic registry.
    h.host.serviceRegistry!.getService = <T>() => service as T;
    expect(bridgeFrameSink(h.host)).toBeNull();
  });
});

describe("DeskBridgeStreams review fixes", () => {
  const signal = () => ({ signal: new AbortController().signal });
  const STEWARD = { key: "session-1", apps: ["chrome"] };

  it("shows only the session's apps, and refuses a provider that cannot hide the others", async () => {
    const t = await setup({ liveView: () => STEWARD, enforcesAppScope: true });
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    expect(t.scopes[0]).toEqual({ apps: ["chrome"] });

    const old = await setup({ liveView: () => STEWARD });
    expect(await code(old.streams.start(START))).toBe("UNSUPPORTED_ON_DESK");

    const browser = await setup({ liveView: () => STEWARD, kind: "browser" });
    await browser.streams.start(START);
    await until(() => browser.sink.frames.length === 1);
    expect(browser.scopes[0]).toBeUndefined();
  });

  it("ends when another session takes control", async () => {
    let terms: Omit<LiveViewTerms, "consent"> = {
      key: "session-1",
      apps: null,
    };
    const t = await setup({ liveView: () => terms });
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    terms = { key: "session-2", apps: null };
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "session_ended",
    });
  });

  it("ends when the bridge reconnects", async () => {
    const t = await setup();
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    t.sink.reconnect();
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({
      reason: "bridge_closed",
    });
  });

  it("registers nothing when the start request ended first", async () => {
    const t = await setup();
    const aborted = new AbortController();
    aborted.abort();
    expect(await code(t.streams.start(START, aborted.signal))).toBe(
      "DESK_UNAVAILABLE",
    );
    expect(t.streams.size).toBe(0);
    expect(t.audit.some((a) => a.event === "desk.stream.started")).toBe(false);
  });

  it("leaves no key held after a refused message", async () => {
    const t = await setup();
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    await t.manager.raiseFence("default", "7", "desk-x11");
    const send = (events: unknown[]) =>
      t.streams.input(
        { streamId: "ds-1", sessionKey: "default", fencingToken: "7", events },
        signal(),
      );
    expect(
      await code(
        send([
          { kind: "key_down", key: "Meta" },
          { kind: "key_down", key: "r" },
          { kind: "key_up", key: "r" },
          { kind: "key_up", key: "Meta" },
        ]),
      ),
    ).toBe("LOCAL_CONSENT_OFF");
    expect(await send([{ kind: "key_down", key: "a" }])).toEqual({
      ok: true,
      applied: 1,
    });
    expect(t.calls.filter((c) => c.type !== "screenshot")).toEqual([
      { type: "type", text: "a" },
    ]);
  });

  it("answers DESK_OFFLINE when the provider went away", async () => {
    const t = await setup();
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    t.providers.delete("desk-x11");
    expect(
      await code(
        t.streams.input(
          {
            streamId: "ds-1",
            sessionKey: "default",
            fencingToken: "7",
            events: [{ kind: "text", text: "a" }],
          },
          signal(),
        ),
      ),
    ).toBe("DESK_OFFLINE");
  });

  it("shares the frame rate between two streams so both get frames", async () => {
    let salt = 0;
    const t = await setup({ screen: () => pngHeader(800, 600, salt++ % 250) });
    await t.streams.start(START);
    await t.streams.start({ ...START, streamId: "ds-2" });
    await wait(1200);
    const one = t.sink.frames.filter((f) => f.streamId === "ds-1");
    const two = t.sink.frames.filter((f) => f.streamId === "ds-2");
    expect(one.length).toBeGreaterThan(0);
    expect(two.length).toBeGreaterThan(0);
    const times = t.sink.handed;
    for (let i = 1; i < times.length; i++) {
      expect(times[i]! - times[i - 1]!).toBeGreaterThanOrEqual(200);
    }
  });
});

describe("runtimeFrameEncoder", () => {
  it("encodes a PNG as a JPEG of the asked size", async () => {
    const encoder = runtimeFrameEncoder();
    expect(encoder).not.toBeNull();
    const jpeg = await encoder!(solidPng(64, 32), {
      width: 32,
      height: 16,
      quality: 60,
    });
    expect([...jpeg.subarray(0, 3)]).toEqual([0xff, 0xd8, 0xff]);
    const meta = await new Bun.Image(jpeg).metadata();
    expect({ width: meta.width, height: meta.height }).toEqual({
      width: 32,
      height: 16,
    });
  });
});

describe("DeskRemote stream methods", () => {
  it("delegates to the bridge streams and reports viewers in health", async () => {
    const t = await setup();
    const safety = { current: () => null, pauseOnInput: () => ({}) };
    // The remote reads only these two members of the safety layer here.
    const remote = new DeskRemote(
      t.manager,
      safety as unknown as DeskSafety,
      t.streams,
    );
    expect(await remote.health()).not.toHaveProperty("viewing");
    await remote.streamStart(START);
    expect(await remote.health()).toMatchObject({ viewing: 1 });
    expect(
      await code(
        remote.input(
          {
            ...START,
            fencingToken: "1",
            events: [{ kind: "text", text: "x" }],
          },
          { signal: new AbortController().signal },
        ),
      ),
    ).toBe("STALE_FENCING_TOKEN");
    expect(await remote.streamStop({ streamId: "ds-1" })).toMatchObject({
      stopped: true,
    });
  });

  it("answers DESK_OFFLINE without bridge streams", async () => {
    const t = await setup();
    const safety = { current: () => null, pauseOnInput: () => ({}) };
    // As above: only the two read members are needed.
    const remote = new DeskRemote(t.manager, safety as unknown as DeskSafety);
    expect(await code(remote.streamStart(START))).toBe("DESK_OFFLINE");
    expect(await code(remote.streamStop({ streamId: "x" }))).toBe(
      "DESK_OFFLINE",
    );
    expect(
      await code(remote.input({}, { signal: new AbortController().signal })),
    ).toBe("DESK_OFFLINE");
  });
});

describe("DeskManager viewing state", () => {
  it("calls only providers that draw it and survives one that throws", async () => {
    const t = await setup();
    const plain = fakeBackend("browser");
    t.host.serviceRegistry?.registerProvider?.(
      "desk",
      plain.backend,
      "desk-browser",
    );
    const broken = Object.assign(fakeBackend("windows").backend, {
      showViewing: () => {
        throw new Error("no window");
      },
    });
    t.host.serviceRegistry?.registerProvider?.("desk", broken, "desk-windows");
    const state = {
      since: new Date(0).toISOString(),
      viewers: ["person" as const],
    };
    t.manager.showViewing(state);
    expect(t.viewing).toEqual([state]);
  });

  it("captures without a token for the bridge view, whatever the fence", async () => {
    const t = await setup();
    await t.manager.raiseFence("default", "99", "desk-x11");
    const frame = await t.manager.capture("default", null, {
      provider: "desk-x11",
      timeoutMs: 1000,
    });
    expect(frame.ok).toBe(true);
    const stale = await t.manager.capture("default", "1", {
      provider: "desk-x11",
      timeoutMs: 1000,
    });
    expect(stale.error?.code).toBe("STALE_FENCING_TOKEN");
  });
});

describe("a takeover that outlives its session (BOFF-19310)", () => {
  const signal = () => ({ signal: new AbortController().signal });
  const typing = (text: string, fencingToken = "7") => ({
    streamId: "ds-1",
    sessionKey: "default",
    fencingToken,
    events: [{ kind: "text", text }],
  });

  /** A stream in takeover: one frame sent and the fence raised to 7. */
  async function takeover(options: SetupOptions = {}) {
    let inControl = true;
    let holds = true;
    const t = await setup({
      liveView: () => (inControl ? { key: "session-1", apps: null } : null),
      consentHolds: () => holds,
      ...options,
    });
    await t.streams.start(START);
    await until(() => t.sink.frames.length === 1);
    await t.manager.raiseFence("default", "7", "desk-x11");
    return {
      ...t,
      idle: () => {
        inControl = false;
      },
      revoke: () => {
        holds = false;
      },
    };
  }

  it("ends on a revocation after the session went idle, on the next frame", async () => {
    const t = await takeover();
    expect(await t.streams.input(typing("a"), signal())).toMatchObject({
      applied: 1,
    });
    t.idle();
    t.revoke();
    await until(() => t.streams.size === 0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({ reason: "consent_revoked" });
    expect(t.personWatchers.size).toBe(0);
  });

  it("refuses input once the approval is withdrawn, before anything runs", async () => {
    const t = await takeover();
    t.idle();
    t.revoke();
    expect(await code(t.streams.input(typing("secret"), signal()))).toBe(
      "LOCAL_CONSENT_OFF",
    );
    expect(t.calls.some((c) => c.type === "type")).toBe(false);
    expect(t.streams.size).toBe(0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({ reason: "consent_revoked" });
  });

  it("stops a long message when the approval is withdrawn while it runs", async () => {
    let revoke = () => {};
    const t = await takeover({
      act: async (action) => {
        if (action.type === "type") revoke();
        return action.type === "screenshot"
          ? { ok: true, screenshotPng: pngHeader(2560, 1440) }
          : { ok: true };
      },
    });
    revoke = t.revoke;
    const message = {
      ...typing("a"),
      events: [
        { kind: "text", text: "a" },
        { kind: "text", text: "b" },
      ],
    };
    expect(await code(t.streams.input(message, signal()))).toBe(
      "LOCAL_CONSENT_OFF",
    );
    expect(t.calls.filter((c) => c.type === "type")).toHaveLength(1);
    expect(t.streams.size).toBe(0);
  });

  it("ends on the person's own input when pause on input is on", async () => {
    const t = await takeover({ pauseOnInput: true });
    expect(t.personWatchers.size).toBe(1);
    t.idle();
    t.personInput();
    expect(t.streams.size).toBe(0);
    expect(
      t.audit.find((a) => a.event === "desk.stream")?.payload,
    ).toMatchObject({ reason: "preempted" });
    expect(t.personWatchers.size).toBe(0);
    expect(await code(t.streams.input(typing("a"), signal()))).toBe(
      "STREAM_CLOSED",
    );
  });

  it("keeps running on the person's input when pause on input is off", async () => {
    const t = await takeover({ pauseOnInput: false });
    t.idle();
    t.personInput();
    expect(t.streams.size).toBe(1);
    expect(await t.streams.input(typing("a"), signal())).toMatchObject({
      applied: 1,
    });
  });

  it("stops listening when a stream ends for any reason", async () => {
    const t = await takeover();
    expect(t.personWatchers.size).toBe(1);
    t.streams.stop({ streamId: "ds-1" });
    expect(t.personWatchers.size).toBe(0);
  });
});
