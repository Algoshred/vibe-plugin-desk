import { afterAll, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";
import { deflateSync } from "node:zlib";

import type {
  DeskAction,
  DeskBackendResult,
} from "@vibecontrols/plugin-sdk/desk";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";
import { Elysia } from "elysia";

import { DESK_CONFIG, DeskManager } from "../manager.js";
import {
  createDeskStreamService,
  DESK_STREAM_CLOSE,
  DeskStreamSession,
  type DeskStreamConnection,
  type DeskStreamOptions,
  type DeskStreamRequest,
  newInputState,
  parseStreamHeaders,
  pngSize,
  runtimeJpegEncoder,
  translateInput,
} from "../stream.js";
import { fakeBackend, fakeHost, tempDir } from "./helpers.js";

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

/** A PNG header of the given size (enough for `pngSize`). */
function png(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(33);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const view = new DataView(bytes.buffer);
  view.setUint32(16, width);
  view.setUint32(20, height);
  return bytes;
}

/** A real, decodable PNG: a solid grey image of the given size. */
function realPng(width: number, height: number): Uint8Array {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (bytes: Uint8Array) => {
    let c = 0xffffffff;
    for (const b of bytes) c = crcTable[(c ^ b) & 0xff]! ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type: string, data: Uint8Array) => {
    const out = new Uint8Array(12 + data.length);
    const view = new DataView(out.buffer);
    view.setUint32(0, data.length);
    out.set(new TextEncoder().encode(type), 4);
    out.set(data, 8);
    view.setUint32(8 + data.length, crc(out.subarray(4, 8 + data.length)));
    return out;
  };
  const header = new Uint8Array(13);
  const hv = new DataView(header.buffer);
  hv.setUint32(0, width);
  hv.setUint32(4, height);
  header.set([8, 0, 0, 0, 0], 8); // 8-bit greyscale
  const raw = new Uint8Array(height * (width + 1)).fill(128);
  for (let y = 0; y < height; y += 1) raw[y * (width + 1)] = 0; // filter: none
  const parts = [
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("IDAT", new Uint8Array(deflateSync(raw))),
    chunk("IEND", new Uint8Array()),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

const isJpeg = (bytes: Uint8Array) =>
  bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function until(check: () => boolean, ms = 2000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error("timed out");
    await wait(5);
  }
}

async function setup(
  config: Record<string, string> = { [DESK_CONFIG.remoteControl]: "on" },
  act?: (action: DeskAction) => Promise<DeskBackendResult>,
  screen: () => Uint8Array = () => png(1001, 501),
) {
  const dataDir = tempDir();
  dirs.push(dataDir);
  const h = fakeHost(config);
  const fake = fakeBackend("browser", {
    async act(action): Promise<DeskBackendResult> {
      calls.push(action);
      if (act) return act(action);
      return action.type === "screenshot"
        ? { ok: true, screenshotPng: screen() }
        : { ok: true };
    },
  });
  const calls: DeskAction[] = [];
  h.host.serviceRegistry?.registerProvider?.(
    "desk",
    fake.backend,
    "desk-browser",
  );
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  return { ...h, manager, calls };
}

function fakeSocket(buffered = 0) {
  const sent: Uint8Array[] = [];
  const closes: Array<{ code: number; reason: string }> = [];
  return {
    sent,
    closes,
    buffered,
    socket: {
      sendBinary: (data: Uint8Array) => void sent.push(data),
      bufferedAmount: () => buffered,
      close: (code: number, reason: string) =>
        void closes.push({ code, reason }),
    },
  };
}

const view: DeskStreamRequest = {
  deskId: "desk-1",
  fencingToken: "5",
  mode: "view",
  holder: "RUN",
};
const control: DeskStreamRequest = {
  deskId: "desk-1",
  fencingToken: "7",
  mode: "control",
  holder: "PERSON",
};
/** Fast frames, sent as captured (the fake PNG headers cannot be decoded). */
const fast: DeskStreamOptions = { frameIntervalMs: 100, frameFormat: "png" };

describe("parseStreamHeaders", () => {
  const base = {
    "x-desk-id": "desk-1",
    "x-desk-fencing-token": "12",
    "x-desk-stream-mode": "view",
    "x-desk-lease-holder": "RUN",
  };

  it("accepts a view of a Steward's lease", () => {
    expect(parseStreamHeaders(base)).toEqual({
      ok: true,
      value: {
        deskId: "desk-1",
        fencingToken: "12",
        mode: "view",
        holder: "RUN",
      },
    });
  });

  it("keeps a named provider", () => {
    const parsed = parseStreamHeaders({
      ...base,
      "x-desk-provider": "desk-x11",
    });
    expect(parsed.ok && parsed.value.provider).toBe("desk-x11");
  });

  it("refuses control of a lease a person does not hold", () => {
    expect(
      parseStreamHeaders({ ...base, "x-desk-stream-mode": "control" }),
    ).toEqual({ ok: false, code: 4403 });
  });

  it("accepts control of a person's lease", () => {
    const parsed = parseStreamHeaders({
      ...base,
      "x-desk-stream-mode": "control",
      "x-desk-lease-holder": "PERSON",
    });
    expect(parsed.ok).toBe(true);
  });

  it.each([
    { "x-desk-id": undefined },
    { "x-desk-id": "desk 1" },
    { "x-desk-fencing-token": "-1" },
    { "x-desk-fencing-token": undefined },
    { "x-desk-stream-mode": "watch" },
    { "x-desk-lease-holder": "ROBOT" },
    { "x-desk-provider": "../x" },
  ])("refuses malformed headers %#", (over) => {
    expect(parseStreamHeaders({ ...base, ...over })).toEqual({
      ok: false,
      code: 4400,
    });
  });
});

describe("pngSize", () => {
  it("reads a PNG header", () => {
    expect(pngSize(png(640, 480))).toEqual({ width: 640, height: 480 });
  });

  it("ignores anything else", () => {
    expect(pngSize(new Uint8Array([0xff, 0xd8, 0xff]))).toBeNull();
    expect(pngSize(new Uint8Array(40))).toBeNull();
    expect(pngSize(png(0, 10))).toBeNull();
  });
});

describe("translateInput", () => {
  const sized = () => {
    const state = newInputState();
    state.screen = { width: 1001, height: 501 };
    return state;
  };

  it("turns a press and release into a click in pixels", () => {
    const state = sized();
    expect(
      translateInput(
        { type: "pointer", action: "down", x: 0.5, y: 0.5, button: 0 },
        state,
      ),
    ).toEqual({ action: null });
    expect(
      translateInput(
        { type: "pointer", action: "up", x: 0.5, y: 0.5, button: 0 },
        state,
      ),
    ).toEqual({
      action: { type: "click", target: { by: "point", x: 500, y: 250 } },
    });
  });

  it("clicks the right button", () => {
    const state = sized();
    translateInput(
      { type: "pointer", action: "down", x: 1, y: 1, button: 2 },
      state,
    );
    expect(
      translateInput(
        { type: "pointer", action: "up", x: 1, y: 1, button: 2 },
        state,
      ),
    ).toEqual({
      action: {
        type: "click",
        target: { by: "point", x: 1000, y: 500 },
        button: "right",
      },
    });
  });

  it("ignores moves, unmatched releases, middle clicks and an unknown screen", () => {
    const state = sized();
    expect(
      translateInput(
        { type: "pointer", action: "move", x: 0, y: 0, button: 0 },
        state,
      ),
    ).toEqual({ action: null });
    expect(
      translateInput(
        { type: "pointer", action: "up", x: 0, y: 0, button: 0 },
        state,
      ),
    ).toEqual({ action: null });
    translateInput(
      { type: "pointer", action: "down", x: 0, y: 0, button: 1 },
      state,
    );
    expect(
      translateInput(
        { type: "pointer", action: "up", x: 0, y: 0, button: 1 },
        state,
      ),
    ).toEqual({ action: null });
    const blind = newInputState();
    translateInput(
      { type: "pointer", action: "down", x: 0, y: 0, button: 0 },
      blind,
    );
    expect(
      translateInput(
        { type: "pointer", action: "up", x: 0, y: 0, button: 0 },
        blind,
      ),
    ).toEqual({ action: null });
  });

  it("refuses malformed pointer input", () => {
    expect(
      "error" in
        translateInput(
          { type: "pointer", action: "down", x: 2, y: 0, button: 0 },
          sized(),
        ),
    ).toBe(true);
    expect(
      "error" in
        translateInput(
          { type: "pointer", action: "tap", x: 0, y: 0, button: 0 },
          sized(),
        ),
    ).toBe(true);
  });

  it("scrolls at the pointer, clamped", () => {
    expect(
      translateInput({ type: "wheel", x: 0, y: 0, dx: 0, dy: 1e9 }, sized()),
    ).toEqual({
      action: {
        type: "scroll",
        target: { by: "point", x: 0, y: 0 },
        dx: 0,
        dy: 10_000,
      },
    });
    expect(
      translateInput(
        { type: "wheel", x: 0, y: 0, dx: 3, dy: 0 },
        newInputState(),
      ),
    ).toEqual({ action: { type: "scroll", dx: 3, dy: 0 } });
    expect(
      translateInput({ type: "wheel", x: 0, y: 0, dx: 0.2, dy: 0 }, sized()),
    ).toEqual({ action: null });
    expect(
      "error" in
        translateInput({ type: "wheel", x: 0, y: 0, dx: "1", dy: 0 }, sized()),
    ).toBe(true);
  });

  it("types printable characters and presses chords", () => {
    const state = sized();
    expect(
      translateInput(
        { type: "key", action: "down", key: "a", code: "KeyA" },
        state,
      ),
    ).toEqual({ action: { type: "type", text: "a" } });
    expect(
      translateInput(
        { type: "key", action: "up", key: "a", code: "KeyA" },
        state,
      ),
    ).toEqual({ action: null });
    expect(
      translateInput(
        { type: "key", action: "down", key: "Enter", code: "Enter" },
        state,
      ),
    ).toEqual({ action: { type: "key", keys: ["Enter"] } });
    translateInput(
      { type: "key", action: "down", key: "Control", code: "ControlLeft" },
      state,
    );
    translateInput(
      { type: "key", action: "down", key: "Shift", code: "ShiftLeft" },
      state,
    );
    expect(
      translateInput(
        { type: "key", action: "down", key: "T", code: "KeyT" },
        state,
      ),
    ).toEqual({ action: { type: "key", keys: ["Control", "Shift", "T"] } });
    translateInput(
      { type: "key", action: "up", key: "Control", code: "ControlLeft" },
      state,
    );
    expect(
      translateInput(
        { type: "key", action: "down", key: "B", code: "KeyB" },
        state,
      ),
    ).toEqual({ action: { type: "type", text: "B" } });
    expect(
      "error" in
        translateInput(
          { type: "key", action: "press", key: "a", code: "" },
          state,
        ),
    ).toBe(true);
  });

  it("passes keepalives and refuses unknown input", () => {
    expect(translateInput({ type: "keepalive" }, sized())).toEqual({
      action: null,
    });
    expect("error" in translateInput({ type: "paste" }, sized())).toBe(true);
    expect("error" in translateInput("x", sized())).toBe(true);
  });
});

describe("DeskStreamSession", () => {
  it("streams frames at a bounded rate and audits a summary on close", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, view, fast);
    session.start();
    await until(() => s.sent.length >= 2);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(s.closes).toEqual([{ code: 4410, reason: "lease ended" }]);
    const frames = s.sent.length;
    await wait(250);
    expect(s.sent.length).toBe(frames);
    const summary = ctx.audit.find((a) => a.event === "desk.stream");
    expect(summary?.payload).toMatchObject({
      deskId: "desk-1",
      mode: "view",
      holder: "RUN",
      code: 4410,
    });
    // A frame is not an action: no per-frame audit, no fence moved.
    expect(ctx.audit.some((a) => a.event === "desk.act")).toBe(false);
    expect(await ctx.manager.fenceOf("desk-1")).toBeNull();
  });

  it("skips frames while the viewer is behind", async () => {
    const ctx = await setup();
    const s = fakeSocket(10 * 1024 * 1024);
    const session = new DeskStreamSession(ctx.manager, s.socket, view, fast);
    session.start();
    await wait(250);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(s.sent).toHaveLength(0);
    expect(ctx.calls).toHaveLength(0);
    const summary = ctx.audit.find((a) => a.event === "desk.stream");
    expect(Number(summary?.payload?.["framesSkipped"])).toBeGreaterThan(0);
  });

  it("ends with 4410 once the desk's fence passes the stream's token", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, view, fast);
    session.start();
    await until(() => s.sent.length >= 1);
    await ctx.manager.raiseFence("desk-1", "6");
    await until(() => s.closes.length === 1);
    expect(s.closes[0]?.code).toBe(4410);
    expect(session.isClosed).toBe(true);
  });

  it("refuses to open on a token that is already fenced out", async () => {
    const ctx = await setup();
    await ctx.manager.raiseFence("desk-1", "9");
    const s = fakeSocket();
    new DeskStreamSession(ctx.manager, s.socket, view, fast).start();
    await until(() => s.closes.length === 1);
    expect(s.closes[0]?.code).toBe(4410);
    expect(s.sent).toHaveLength(0);
  });

  it("ends with 4503 when remote control is off or the kill switch is pressed", async () => {
    const off = await setup({});
    const s1 = fakeSocket();
    new DeskStreamSession(off.manager, s1.socket, view, fast).start();
    await until(() => s1.closes.length === 1);
    expect(s1.closes[0]?.code).toBe(4503);

    const ctx = await setup();
    const s2 = fakeSocket();
    new DeskStreamSession(ctx.manager, s2.socket, view, fast).start();
    await until(() => s2.sent.length >= 1);
    ctx.manager.engageKillSwitch();
    await until(() => s2.closes.length === 1);
    expect(s2.closes[0]?.code).toBe(4503);
  });

  it("ends with 4503 when there is no provider", async () => {
    const dataDir = tempDir();
    dirs.push(dataDir);
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const s = fakeSocket();
    new DeskStreamSession(manager, s.socket, view, fast).start();
    await until(() => s.closes.length === 1);
    expect(s.closes[0]?.code).toBe(4503);
  });

  it("ends with 4503 after repeated capture failures", async () => {
    const ctx = await setup(undefined, async () => ({
      ok: false,
      error: { code: "TIMEOUT", message: "slow" },
    }));
    const s = fakeSocket();
    new DeskStreamSession(ctx.manager, s.socket, view, {
      frameIntervalMs: 100,
      maxCaptureFailures: 2,
    }).start();
    await until(() => s.closes.length === 1);
    expect(s.closes[0]?.code).toBe(4503);
  });

  it("closes a view stream on any input, but not on a keepalive", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, view, fast);
    session.start();
    session.message('{"type":"keepalive"}');
    expect(s.closes).toHaveLength(0);
    session.message({ type: "key", action: "down", key: "a", code: "KeyA" });
    expect(s.closes[0]?.code).toBe(4403);
  });

  it("runs a person's input under the takeover token and fences the Steward out", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, control, fast);
    session.start();
    await until(() => s.sent.length >= 1);
    session.message({
      type: "pointer",
      action: "down",
      x: 0.5,
      y: 0.5,
      button: 0,
    });
    session.message(
      JSON.stringify({
        type: "pointer",
        action: "up",
        x: 0.5,
        y: 0.5,
        button: 0,
      }),
    );
    session.message(
      new TextEncoder().encode(
        JSON.stringify({ type: "key", action: "down", key: "s", code: "KeyS" }),
      ),
    );
    session.message({ type: "wheel", x: 0, y: 0, dx: 0, dy: 40 });
    await until(
      () => ctx.calls.filter((c) => c.type !== "screenshot").length === 3,
    );
    expect(ctx.calls.filter((c) => c.type !== "screenshot")).toEqual([
      { type: "click", target: { by: "point", x: 500, y: 250 } },
      { type: "type", text: "s" },
      { type: "scroll", target: { by: "point", x: 0, y: 0 }, dx: 0, dy: 40 },
    ]);
    // The takeover's token is now the desk's fence: the Steward's (lower) token is stale.
    expect(await ctx.manager.fenceOf("desk-1")).toBe(7n);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
  });

  it("never audits or logs what the person typed", async () => {
    const ctx = await setup();
    const logs: string[] = [];
    const record = (_source: string, message: string, meta?: unknown) =>
      void logs.push(`${message} ${JSON.stringify(meta ?? {})}`);
    const log = new BoundLogger(
      { info: record, warn: record, error: record, debug: record },
      "desk",
    );
    const s = fakeSocket();
    const session = new DeskStreamSession(
      ctx.manager,
      s.socket,
      control,
      fast,
      log,
    );
    session.start();
    for (const key of ["h", "u", "n", "t", "e", "r", "2"]) {
      session.message({ type: "key", action: "down", key, code: "" });
    }
    await until(() => ctx.calls.filter((c) => c.type === "type").length === 7);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    const everything = JSON.stringify(ctx.audit) + logs.join("\n");
    for (const key of ["h", "u", "n", "t", "e", "r", "2"]) {
      expect(everything).not.toContain(`"${key}"`);
    }
    expect(everything).not.toContain("hunter2");
    // Not even one event per key: the count and timing of keystrokes would
    // leak the length and rhythm of a password.
    expect(ctx.audit.some((a) => a.event === "desk.act")).toBe(false);
    const summary = ctx.audit.find((a) => a.event === "desk.stream");
    expect(summary?.payload?.["inputs"]).toBe(7);
  });

  it("drops a frame taken while the fence moved", async () => {
    let raise: () => Promise<void> = async () => undefined;
    const ctx = await setup(undefined, async (action) => {
      if (action.type === "screenshot") await raise();
      return { ok: true, screenshotPng: png(10, 10) };
    });
    raise = () => ctx.manager.raiseFence("desk-1", "9");
    const result = await ctx.manager.capture("desk-1", "5", {
      timeoutMs: 1000,
    });
    expect(result.ok).toBe(false);
    expect(result.error?.code).toBe("STALE_FENCING_TOKEN");
    expect(result.screenshotPng).toBeUndefined();
  });

  it("aborts the input in flight when the stream ends", async () => {
    let seen: AbortSignal | undefined;
    const ctx = await setup(undefined, async (action) => {
      if (action.type === "screenshot") return { ok: true };
      // Never finishes on its own: only the abort ends it.
      return new Promise<DeskBackendResult>(() => undefined);
    });
    const original = ctx.manager.input.bind(ctx.manager);
    ctx.manager.input = (deskId, token, action, options) => {
      seen = options.signal;
      return original(deskId, token, action, options);
    };
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, control, {
      frameIntervalMs: 5_000,
    });
    session.message({
      type: "key",
      action: "down",
      key: "Enter",
      code: "Enter",
    });
    await until(() => seen !== undefined);
    expect(seen?.aborted).toBe(false);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(seen?.aborted).toBe(true);
  });

  it("closes with 4410 when input meets a higher fence", async () => {
    const ctx = await setup();
    await ctx.manager.raiseFence("desk-1", "7");
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, control, {
      frameIntervalMs: 5_000,
    });
    // Not started: drive input alone.
    await ctx.manager.raiseFence("desk-1", "8");
    session.message({ type: "key", action: "down", key: "x", code: "KeyX" });
    await until(() => s.closes.length === 1);
    expect(s.closes[0]?.code).toBe(4410);
  });

  it("closes with 4400 on input that is not valid", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, control, fast);
    session.message("not json");
    expect(s.closes[0]?.code).toBe(4400);
    const s2 = fakeSocket();
    new DeskStreamSession(ctx.manager, s2.socket, control, fast).message({
      type: "paste",
    });
    expect(s2.closes[0]?.code).toBe(4400);
    const s3 = fakeSocket();
    new DeskStreamSession(ctx.manager, s3.socket, control, fast).message(
      "x".repeat(10_000),
    );
    expect(s3.closes[0]?.code).toBe(4400);
  });

  it("closes with 4429 when input piles up", async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const ctx = await setup(undefined, async (action) => {
      if (action.type !== "screenshot") await gate;
      return { ok: true };
    });
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, control, {
      frameIntervalMs: 5_000,
      maxPendingInputs: 2,
    });
    for (let i = 0; i < 3; i++) {
      session.message({
        type: "key",
        action: "down",
        key: "Enter",
        code: "Enter",
      });
    }
    expect(s.closes[0]?.code).toBe(4429);
    release();
  });

  it("ends at the session ceiling", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    new DeskStreamSession(ctx.manager, s.socket, view, {
      frameIntervalMs: 5_000,
      maxSessionMs: 50,
    }).start();
    await until(() => s.closes.length === 1);
    expect(s.closes[0]?.code).toBe(4410);
  });

  it("treats a close from the other side as the end", async () => {
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(ctx.manager, s.socket, view, fast);
    session.start();
    session.ended();
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(s.closes).toHaveLength(0);
    expect(
      ctx.audit.find((a) => a.event === "desk.stream")?.payload?.["code"],
    ).toBe(1000);
  });
});

describe("frame encoding", () => {
  it("sends JPEG frames and still scales input to the captured screen", async () => {
    const encoder = runtimeJpegEncoder();
    expect(encoder).not.toBeNull();
    const ctx = await setup(undefined, undefined, () => realPng(201, 101));
    const s = fakeSocket();
    const session = new DeskStreamSession(
      ctx.manager,
      s.socket,
      control,
      { frameIntervalMs: 100 },
      undefined,
      encoder,
    );
    session.start();
    await until(() => s.sent.length >= 1);
    expect(isJpeg(s.sent[0]!)).toBe(true);
    session.message({ type: "pointer", action: "down", x: 1, y: 1, button: 0 });
    session.message({ type: "pointer", action: "up", x: 1, y: 1, button: 0 });
    await until(() => ctx.calls.some((c) => c.type === "click"));
    expect(ctx.calls.find((c) => c.type === "click")).toEqual({
      type: "click",
      target: { by: "point", x: 200, y: 100 },
    });
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
  });

  it("passes the quality through, clamped", async () => {
    const qualities: number[] = [];
    const ctx = await setup();
    const s = fakeSocket();
    const session = new DeskStreamSession(
      ctx.manager,
      s.socket,
      view,
      { frameIntervalMs: 100, jpegQuality: 250 },
      undefined,
      async (_png, quality) => {
        qualities.push(quality);
        return new Uint8Array([0xff, 0xd8, 0xff]);
      },
    );
    session.start();
    await until(() => s.sent.length >= 1);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(qualities[0]).toBe(100);
    expect([...s.sent[0]!]).toEqual([0xff, 0xd8, 0xff]);
  });

  it("falls back to PNG for the rest of the stream when encoding fails", async () => {
    const ctx = await setup();
    const warnings: string[] = [];
    const record = (_source: string, message: string) =>
      void warnings.push(message);
    const log = new BoundLogger(
      {
        info: () => undefined,
        warn: record,
        error: record,
        debug: () => undefined,
      },
      "desk",
    );
    let attempts = 0;
    const s = fakeSocket();
    const session = new DeskStreamSession(
      ctx.manager,
      s.socket,
      view,
      { frameIntervalMs: 100 },
      log,
      async () => {
        attempts += 1;
        throw new Error("no codec");
      },
    );
    session.start();
    await until(() => s.sent.length >= 2);
    session.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(attempts).toBe(1);
    expect(pngSize(s.sent[1]!)).toEqual({ width: 1001, height: 501 });
    expect(warnings.filter((w) => w.includes("fall back to PNG"))).toHaveLength(
      1,
    );
  });

  it("sends a non-PNG capture unchanged, and PNG when asked to", async () => {
    let encoded = 0;
    const encoder = async () => {
      encoded += 1;
      return new Uint8Array([0xff, 0xd8, 0xff]);
    };
    const other = await setup(
      undefined,
      undefined,
      () => new Uint8Array([1, 2, 3, 4]),
    );
    const s1 = fakeSocket();
    const first = new DeskStreamSession(
      other.manager,
      s1.socket,
      view,
      { frameIntervalMs: 100 },
      undefined,
      encoder,
    );
    first.start();
    await until(() => s1.sent.length >= 1);
    first.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect([...s1.sent[0]!]).toEqual([1, 2, 3, 4]);

    const ctx = await setup();
    const s2 = fakeSocket();
    const second = new DeskStreamSession(
      ctx.manager,
      s2.socket,
      view,
      { frameIntervalMs: 100, frameFormat: "png" },
      undefined,
      encoder,
    );
    second.start();
    await until(() => s2.sent.length >= 1);
    second.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    expect(pngSize(s2.sent[0]!)).not.toBeNull();
    expect(encoded).toBe(0);
  });
});

describe("DeskManager.input", () => {
  it("fences the Steward out without an audit event or an idempotency slot", async () => {
    const ctx = await setup();
    const result = await ctx.manager.input(
      "desk-1",
      "7",
      { type: "type", text: "secret" },
      { timeoutMs: 1000 },
    );
    expect(result).toMatchObject({ ok: true, provenance: "UNTRUSTED" });
    expect(await ctx.manager.fenceOf("desk-1")).toBe(7n);
    expect(ctx.audit).toHaveLength(0);
    // The Steward's own action with a lower token is now stale.
    const steward = await ctx.manager.act({
      deskId: "desk-1",
      fencingToken: "5",
      idempotencyKey: "k1",
      timeoutMs: 1000,
      action: { type: "screenshot" },
    });
    expect(steward.error?.code).toBe("STALE_FENCING_TOKEN");
  });

  it("refuses what a takeover cannot send, and every safety stop", async () => {
    const ctx = await setup();
    const shell = await ctx.manager.input(
      "desk-1",
      "7",
      { type: "shell", command: "id", timeoutMs: 1000 },
      { timeoutMs: 1000 },
    );
    expect(shell.error?.code).toBe("DESK_OFFLINE");
    expect(ctx.calls).toHaveLength(0);

    await ctx.manager.raiseFence("desk-1", "9");
    const stale = await ctx.manager.input(
      "desk-1",
      "7",
      { type: "key", keys: ["Enter"] },
      { timeoutMs: 1000 },
    );
    expect(stale.error?.code).toBe("STALE_FENCING_TOKEN");

    ctx.manager.engageKillSwitch();
    const killed = await ctx.manager.input(
      "desk-1",
      "9",
      { type: "key", keys: ["Enter"] },
      { timeoutMs: 1000 },
    );
    expect(killed.error?.code).toBe("KILL_SWITCH");

    const off = await setup({});
    const consent = await off.manager.input(
      "desk-1",
      "1",
      { type: "key", keys: ["Enter"] },
      { timeoutMs: 1000 },
    );
    expect(consent.error?.code).toBe("LOCAL_CONSENT_OFF");

    off.manager.stop();
    const stopped = await off.manager.input(
      "desk-1",
      "1",
      { type: "key", keys: ["Enter"] },
      { timeoutMs: 1000 },
    );
    expect(stopped.error?.code).toBe("DESK_OFFLINE");
  });

  it("refuses an action the provider cannot do, and a provider that fails", async () => {
    const ctx = await setup(undefined, async (action) => {
      if (action.type === "key") throw new Error("xdotool died");
      return { ok: true };
    });
    const failed = await ctx.manager.input(
      "desk-1",
      "1",
      { type: "key", keys: ["Enter"] },
      { timeoutMs: 1000 },
    );
    expect(failed.error).toEqual({
      code: "DESK_OFFLINE",
      message: "xdotool died",
    });

    const dataDir = tempDir();
    dirs.push(dataDir);
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    h.host.serviceRegistry?.registerProvider?.(
      "desk",
      {
        kind: "view-only",
        actions: ["screenshot"],
        act: async () => ({ ok: true }),
      },
      "desk-view",
    );
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const cannot = await manager.input(
      "desk-1",
      "1",
      { type: "click", target: { by: "point", x: 1, y: 1 } },
      { timeoutMs: 1000 },
    );
    expect(cannot.error?.code).toBe("DESK_OFFLINE");
  });
});

describe("the desk/stream service over a real WebSocket", () => {
  /**
   * A stand-in for the agent's `/api/desk/stream` socket
   * (vibecontrols-agent src/ws/desk-stream.ws.ts), which owns the upgrade
   * and calls the plugin's service.
   */
  async function serve() {
    const ctx = await setup();
    const service = createDeskStreamService(ctx.manager, {
      options: { frameIntervalMs: 100 },
      encoder: null,
    });
    const connections = new Map<object, DeskStreamConnection>();
    interface Raw {
      send(data: Uint8Array): number;
      getBufferedAmount(): number;
      close(code?: number, reason?: string): void;
    }
    const rawOf = (ws: unknown) => (ws as { raw: Raw }).raw;
    const headersOf = (ws: unknown) =>
      (ws as { data: { headers: Record<string, string | undefined> } }).data
        .headers;
    const app = new Elysia().ws("/api/desk/stream", {
      open(ws) {
        const raw = rawOf(ws);
        const connection = service.open(
          {
            sendBinary: (data) => void raw.send(data),
            bufferedAmount: () => raw.getBufferedAmount(),
            close: (code, reason) => raw.close(code, reason),
          },
          headersOf(ws),
        );
        if (connection) connections.set(raw, connection);
      },
      message(ws, message) {
        connections.get(rawOf(ws))?.message(message);
      },
      close(ws) {
        connections.get(rawOf(ws))?.ended();
        connections.delete(rawOf(ws));
      },
    });
    app.listen({ port: 0, hostname: "127.0.0.1" });
    const port = app.server?.port;
    return { ctx, app, url: `ws://127.0.0.1:${port}/api/desk/stream` };
  }

  function open(url: string, headers: Record<string, string>) {
    const ws = new WebSocket(url, { headers });
    ws.binaryType = "arraybuffer";
    const frames: ArrayBuffer[] = [];
    let closed: { code: number } | null = null;
    ws.addEventListener("message", (e) => {
      if (e.data instanceof ArrayBuffer) frames.push(e.data);
    });
    ws.addEventListener("close", (e) => {
      closed = { code: e.code };
    });
    return { ws, frames, closed: () => closed };
  }

  it("streams frames and takes control input", async () => {
    const { ctx, app, url } = await serve();
    try {
      const c = open(url, {
        "x-desk-id": "desk-1",
        "x-desk-fencing-token": "3",
        "x-desk-stream-mode": "control",
        "x-desk-lease-holder": "PERSON",
      });
      await until(() => c.frames.length >= 1);
      expect(pngSize(new Uint8Array(c.frames[0]!))).toEqual({
        width: 1001,
        height: 501,
      });
      c.ws.send(
        JSON.stringify({
          type: "key",
          action: "down",
          key: "Tab",
          code: "Tab",
        }),
      );
      await until(() => ctx.calls.some((a) => a.type === "key"));
      c.ws.close(1000);
      await until(() => c.closed() !== null);
      await until(() => ctx.audit.some((a) => a.event === "desk.stream"));
    } finally {
      await app.stop(true);
    }
  });

  it("refuses bad headers with 4400 and control of a Steward's lease with 4403", async () => {
    const { app, url } = await serve();
    try {
      const bad = open(url, { "x-desk-id": "desk-1" });
      await until(() => bad.closed() !== null);
      expect(bad.closed()?.code).toBe(4400);
      const steal = open(url, {
        "x-desk-id": "desk-1",
        "x-desk-fencing-token": "3",
        "x-desk-stream-mode": "control",
        "x-desk-lease-holder": "RUN",
      });
      await until(() => steal.closed() !== null);
      expect(steal.closed()?.code).toBe(4403);
    } finally {
      await app.stop(true);
    }
  });
});
