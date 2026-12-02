/**
 * Live view and takeover stream (BOFF-16552): `GET /api/desk/stream`, a
 * WebSocket, behind the agent's own authentication like every other desk
 * route.
 *
 * On a cloud desk the chain is:
 *
 *   browser -> wspace-public-gateway `/steward-desk` (token, session, RBAC)
 *           -> wspace-botmanor-svc (the desk lease, checked and polled)
 *           -> wspace-sandbox-svc (the desk pod, with the desk's agent key)
 *           -> this route
 *
 * Every hop before this one has checked who the person is and that the lease
 * named in the headers holds the desk. This route cannot see the lease table,
 * so it checks what it can see: the fencing token against the desk's fence.
 *
 * Request headers:
 *
 *   x-desk-id             the desk
 *   x-desk-fencing-token  the lease's fencing token (decimal)
 *   x-desk-stream-mode    `view` or `control`
 *   x-desk-lease-holder   `RUN` (a Steward) or `PERSON` (a takeover)
 *   x-desk-provider       optional: the desk provider plugin to use
 *
 * Frames to the client: each frame is one binary message holding a screen
 * image (PNG from the providers), sent at a bounded rate and only when the
 * client keeps up. Nothing else is sent.
 *
 * Frames from the client (control mode only): small JSON messages, the
 * viewer's input vocabulary, with pointer positions as fractions of the
 * screen. They become desk actions (`click`, `scroll`, `type`, `key`) under
 * the stream's fencing token, so a takeover's input fences the Steward out
 * exactly as its actions would. In view mode any input closes the stream.
 *
 * Close codes: 4400 bad request, 4403 input or control not allowed, 4410 the
 * lease ended (the desk's fence moved past the stream's token), 4429 too much
 * input, 4503 the desk cannot stream (kill switch, remote control off, no
 * provider, repeated capture failures).
 *
 * Privacy: what the person types during a takeover can be a password or a
 * one-time code. It is passed to the provider and nowhere else: it is never
 * logged, never audited (the audit holds action types and counts) and never
 * kept by the stream.
 */
import { randomUUID } from "node:crypto";

import type { DeskAction } from "@vibecontrols/plugin-sdk/desk";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";
import { Elysia } from "elysia";

import { DESK_LIMITS, parseDeskAction } from "./actions.js";
import type { DeskManager } from "./manager.js";

/** Close codes, shared with the relay chain (wspace-public-gateway `stream-source.ts`). */
export const DESK_STREAM_CLOSE = {
  BAD_REQUEST: 4400,
  NOT_ALLOWED: 4403,
  LEASE_ENDED: 4410,
  TOO_MUCH_INPUT: 4429,
  UNAVAILABLE: 4503,
} as const;

export type DeskStreamCloseCode =
  (typeof DESK_STREAM_CLOSE)[keyof typeof DESK_STREAM_CLOSE];

const CLOSE_REASONS: Record<DeskStreamCloseCode, string> = {
  4400: "bad request",
  4403: "not allowed",
  4410: "lease ended",
  4429: "too much input",
  4503: "desk unavailable",
};

export type DeskStreamMode = "view" | "control";
export type DeskLeaseHolder = "RUN" | "PERSON";

export interface DeskStreamRequest {
  deskId: string;
  fencingToken: string;
  mode: DeskStreamMode;
  holder: DeskLeaseHolder;
  provider?: string;
}

export interface DeskStreamOptions {
  /** Time between frames. Bounded to 100 ms .. 5 s; default 500 ms (2 per second). */
  frameIntervalMs?: number;
  /** Longest a single screenshot may take. */
  captureTimeoutMs?: number;
  /** Longest a single input action may take. */
  inputTimeoutMs?: number;
  /** Skip a frame while the client has this much unsent. */
  maxBufferedBytes?: number;
  /** Close after this many captures in a row fail. */
  maxCaptureFailures?: number;
  /** Input frames waiting to run before the stream closes with 4429. */
  maxPendingInputs?: number;
  /** Hard ceiling on one stream, whatever the hops before it allow. */
  maxSessionMs?: number;
}

const DEFAULTS: Required<DeskStreamOptions> = {
  frameIntervalMs: 500,
  captureTimeoutMs: 5_000,
  inputTimeoutMs: 10_000,
  maxBufferedBytes: 4 * 1024 * 1024,
  maxCaptureFailures: 5,
  maxPendingInputs: 32,
  maxSessionMs: 15 * 60_000,
};

const MIN_INTERVAL_MS = 100;
const MAX_INTERVAL_MS = 5_000;
/** Longest input frame accepted; real ones are under 200 bytes. */
const MAX_INPUT_BYTES = 4_096;

const ID = /^[A-Za-z0-9._:-]{1,256}$/;
const TOKEN = /^\d{1,30}$/;

type Headers = Record<string, string | undefined>;

/** The stream request from the upgrade headers, or why it is refused. */
export function parseStreamHeaders(
  headers: Headers,
):
  | { ok: true; value: DeskStreamRequest }
  | { ok: false; code: DeskStreamCloseCode } {
  const deskId = headers["x-desk-id"];
  const fencingToken = headers["x-desk-fencing-token"];
  const mode = headers["x-desk-stream-mode"];
  const holder = headers["x-desk-lease-holder"];
  const provider = headers["x-desk-provider"];
  if (
    !deskId ||
    !ID.test(deskId) ||
    !fencingToken ||
    !TOKEN.test(fencingToken) ||
    (mode !== "view" && mode !== "control") ||
    (holder !== "RUN" && holder !== "PERSON") ||
    (provider !== undefined && !ID.test(provider))
  ) {
    return { ok: false, code: DESK_STREAM_CLOSE.BAD_REQUEST };
  }
  // Control is a takeover: only a person's lease may send input.
  if (mode === "control" && holder !== "PERSON") {
    return { ok: false, code: DESK_STREAM_CLOSE.NOT_ALLOWED };
  }
  return {
    ok: true,
    value: {
      deskId,
      fencingToken,
      mode,
      holder,
      ...(provider ? { provider } : {}),
    },
  };
}

/** Width and height of a PNG from its header, or null for anything else. */
export function pngSize(
  bytes: Uint8Array,
): { width: number; height: number } | null {
  const signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (bytes.length < 24 || !signature.every((b, i) => bytes[i] === b)) {
    return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const width = view.getUint32(16);
  const height = view.getUint32(20);
  return width > 0 && height > 0 ? { width, height } : null;
}

/** Keys that only modify the next key. */
const MODIFIERS = new Set(["Shift", "Control", "Alt", "Meta"]);

/** What the translator remembers between input frames. */
export interface InputState {
  /** Screen size of the last frame, to turn fractions into pixels. */
  screen: { width: number; height: number } | null;
  /** Pointer button held down, and where. */
  pressed: { button: number; x: number; y: number } | null;
  /** Modifier keys held down. */
  modifiers: Set<string>;
}

export function newInputState(): InputState {
  return { screen: null, pressed: null, modifiers: new Set() };
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const fraction = (value: unknown): number | null =>
  typeof value === "number" &&
  Number.isFinite(value) &&
  value >= 0 &&
  value <= 1
    ? value
    : null;

function toPixel(
  state: InputState,
  x: number,
  y: number,
): { by: "point"; x: number; y: number } | null {
  if (!state.screen) return null;
  const px = Math.min(
    state.screen.width - 1,
    Math.round(x * (state.screen.width - 1)),
  );
  const py = Math.min(
    state.screen.height - 1,
    Math.round(y * (state.screen.height - 1)),
  );
  if (px > DESK_LIMITS.maxCoordinate || py > DESK_LIMITS.maxCoordinate) {
    return null;
  }
  return { by: "point", x: px, y: py };
}

const clampScroll = (value: number): number =>
  Math.max(
    -DESK_LIMITS.maxScroll,
    Math.min(DESK_LIMITS.maxScroll, Math.round(value)),
  );

/**
 * Turn one viewer input frame into a desk action.
 *
 * Returns `{ action }` for an input that does something, `{ action: null }`
 * for one that only updates state (a pointer move, a modifier press, a
 * keepalive), and `{ error }` for a frame that is not valid input. The typed
 * text is in the returned action only; callers must not log it.
 */
export function translateInput(
  value: unknown,
  state: InputState,
): { action: DeskAction | null } | { error: string } {
  if (!isObject(value)) return { error: "input must be a JSON object" };
  switch (value["type"]) {
    case "keepalive":
      return { action: null };

    case "pointer": {
      const x = fraction(value["x"]);
      const y = fraction(value["y"]);
      const button = value["button"];
      const kind = value["action"];
      if (
        x === null ||
        y === null ||
        typeof button !== "number" ||
        !Number.isInteger(button) ||
        (kind !== "move" && kind !== "down" && kind !== "up")
      ) {
        return { error: "pointer input is not valid" };
      }
      if (kind === "move") return { action: null };
      if (kind === "down") {
        state.pressed = { button, x, y };
        return { action: null };
      }
      const pressed = state.pressed;
      state.pressed = null;
      // A click is a press and a release of the same button. Only the left
      // and right buttons exist in the desk vocabulary.
      if (!pressed || pressed.button !== button) return { action: null };
      if (button !== 0 && button !== 2) return { action: null };
      const target = toPixel(state, x, y);
      if (!target) return { action: null };
      return {
        action: {
          type: "click",
          target,
          ...(button === 2 ? { button: "right" as const } : {}),
        },
      };
    }

    case "wheel": {
      const x = fraction(value["x"]);
      const y = fraction(value["y"]);
      const dx = value["dx"];
      const dy = value["dy"];
      if (
        x === null ||
        y === null ||
        typeof dx !== "number" ||
        typeof dy !== "number" ||
        !Number.isFinite(dx) ||
        !Number.isFinite(dy)
      ) {
        return { error: "wheel input is not valid" };
      }
      const sx = clampScroll(dx);
      const sy = clampScroll(dy);
      if (sx === 0 && sy === 0) return { action: null };
      const target = toPixel(state, x, y);
      return {
        action: target
          ? { type: "scroll", target, dx: sx, dy: sy }
          : { type: "scroll", dx: sx, dy: sy },
      };
    }

    case "key": {
      const key = value["key"];
      const kind = value["action"];
      if (
        typeof key !== "string" ||
        key.length === 0 ||
        key.length > 64 ||
        (kind !== "down" && kind !== "up")
      ) {
        return { error: "key input is not valid" };
      }
      if (MODIFIERS.has(key)) {
        if (kind === "down") state.modifiers.add(key);
        else state.modifiers.delete(key);
        return { action: null };
      }
      if (kind === "up") return { action: null };
      const chord = ["Control", "Alt", "Meta"].some((m) =>
        state.modifiers.has(m),
      );
      // A printable character with no command modifier is text: the browser
      // already applied Shift to it.
      if (!chord && [...key].length === 1) {
        return { action: { type: "type", text: key } };
      }
      const held = ["Control", "Alt", "Shift", "Meta"].filter((m) =>
        state.modifiers.has(m),
      );
      return { action: { type: "key", keys: [...held, key] } };
    }

    default:
      return { error: "unknown input type" };
  }
}

/** What the session needs from a WebSocket. */
export interface StreamSocket {
  sendBinary(data: Uint8Array): void;
  bufferedAmount(): number;
  close(code: number, reason: string): void;
}

/**
 * One open stream. Independent of the WebSocket library so it can be driven
 * directly by tests.
 */
export class DeskStreamSession {
  private readonly options: Required<DeskStreamOptions>;
  private readonly state = newInputState();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private deadline: ReturnType<typeof setTimeout> | null = null;
  private capturing = false;
  private closed = false;
  private failures = 0;
  private pendingInputs = 0;
  private inputChain: Promise<void> = Promise.resolve();
  /** Aborts the input action in flight when the stream ends. */
  private readonly inputAbort = new AbortController();
  private frames = 0;
  private skipped = 0;
  private inputs = 0;

  constructor(
    private readonly manager: DeskManager,
    private readonly socket: StreamSocket,
    readonly request: DeskStreamRequest,
    options: DeskStreamOptions = {},
    private readonly log?: BoundLogger,
  ) {
    const merged = { ...DEFAULTS, ...options };
    merged.frameIntervalMs = Math.min(
      MAX_INTERVAL_MS,
      Math.max(MIN_INTERVAL_MS, merged.frameIntervalMs),
    );
    this.options = merged;
  }

  /** Begin sending frames. */
  start(): void {
    this.deadline = setTimeout(
      () => this.close(DESK_STREAM_CLOSE.LEASE_ENDED),
      this.options.maxSessionMs,
    );
    void this.tick();
  }

  get isClosed(): boolean {
    return this.closed;
  }

  private schedule(): void {
    if (this.closed) return;
    this.timer = setTimeout(
      () => void this.tick(),
      this.options.frameIntervalMs,
    );
  }

  private async tick(): Promise<void> {
    this.timer = null;
    if (this.closed || this.capturing) return;
    this.capturing = true;
    try {
      await this.captureOnce();
    } finally {
      this.capturing = false;
      this.schedule();
    }
  }

  private async captureOnce(): Promise<void> {
    const { deskId, fencingToken, provider } = this.request;
    // The lease moved on when the desk's fence passed this stream's token.
    let fence: bigint | null;
    try {
      fence = await this.manager.fenceOf(deskId, provider);
    } catch {
      this.close(DESK_STREAM_CLOSE.UNAVAILABLE);
      return;
    }
    if (fence !== null && BigInt(fencingToken) < fence) {
      this.close(DESK_STREAM_CLOSE.LEASE_ENDED);
      return;
    }
    // A viewer that is not keeping up skips frames instead of queueing them.
    if (this.socket.bufferedAmount() > this.options.maxBufferedBytes) {
      this.skipped += 1;
      return;
    }
    let result;
    try {
      result = await this.manager.capture(deskId, fencingToken, {
        ...(provider ? { provider } : {}),
        timeoutMs: this.options.captureTimeoutMs,
      });
    } catch {
      this.close(DESK_STREAM_CLOSE.UNAVAILABLE);
      return;
    }
    if (this.closed) return;
    if (result.ok && result.screenshotPng && result.screenshotPng.length > 0) {
      this.failures = 0;
      const size = pngSize(result.screenshotPng);
      if (size) this.state.screen = size;
      this.frames += 1;
      this.socket.sendBinary(result.screenshotPng);
      return;
    }
    const code = result.error?.code;
    if (code === "STALE_FENCING_TOKEN" || code === "LEASE_PREEMPTED") {
      this.close(DESK_STREAM_CLOSE.LEASE_ENDED);
      return;
    }
    if (
      code === "KILL_SWITCH" ||
      code === "LOCAL_CONSENT_OFF" ||
      code === "DESK_OFFLINE"
    ) {
      this.close(DESK_STREAM_CLOSE.UNAVAILABLE);
      return;
    }
    this.failures += 1;
    if (this.failures >= this.options.maxCaptureFailures) {
      this.close(DESK_STREAM_CLOSE.UNAVAILABLE);
    }
  }

  /** A frame from the client. Text or bytes; never logged. */
  message(data: unknown): void {
    if (this.closed) return;
    const value = decodeInput(data);
    if (value === undefined) {
      this.close(DESK_STREAM_CLOSE.BAD_REQUEST);
      return;
    }
    if (isObject(value) && value["type"] === "keepalive") return;
    if (this.request.mode !== "control") {
      // A view stream accepts no input at all.
      this.close(DESK_STREAM_CLOSE.NOT_ALLOWED);
      return;
    }
    const translated = translateInput(value, this.state);
    if ("error" in translated) {
      this.close(DESK_STREAM_CLOSE.BAD_REQUEST);
      return;
    }
    if (!translated.action) return;
    // Re-validate with the same parser the HTTP API uses.
    const parsed = parseDeskAction(translated.action);
    if (!parsed.ok) return;
    if (this.pendingInputs >= this.options.maxPendingInputs) {
      this.close(DESK_STREAM_CLOSE.TOO_MUCH_INPUT);
      return;
    }
    this.pendingInputs += 1;
    const action = parsed.value;
    // Input runs one at a time, in the order it was sent.
    this.inputChain = this.inputChain
      .then(() => this.runInput(action))
      .finally(() => {
        this.pendingInputs -= 1;
      });
  }

  private async runInput(action: DeskAction): Promise<void> {
    if (this.closed) return;
    const { deskId, fencingToken, provider } = this.request;
    let result;
    try {
      result = await this.manager.act(
        {
          deskId,
          fencingToken,
          idempotencyKey: `stream-${randomUUID()}`,
          timeoutMs: this.options.inputTimeoutMs,
          action,
        },
        provider,
        { signal: this.inputAbort.signal },
      );
    } catch {
      this.close(DESK_STREAM_CLOSE.UNAVAILABLE);
      return;
    }
    this.inputs += 1;
    const code = result.error?.code;
    if (code === "STALE_FENCING_TOKEN" || code === "LEASE_PREEMPTED") {
      this.close(DESK_STREAM_CLOSE.LEASE_ENDED);
    } else if (code === "KILL_SWITCH" || code === "LOCAL_CONSENT_OFF") {
      this.close(DESK_STREAM_CLOSE.UNAVAILABLE);
    }
  }

  /** The socket closed from the other side. */
  ended(): void {
    this.finish(1000);
  }

  /** Close from this side with a stream close code. Idempotent. */
  close(code: DeskStreamCloseCode): void {
    if (this.closed) return;
    this.finish(code);
    try {
      this.socket.close(code, CLOSE_REASONS[code]);
    } catch {
      /* already closed */
    }
  }

  private finish(code: number): void {
    if (this.closed) return;
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    if (this.deadline) clearTimeout(this.deadline);
    this.timer = null;
    this.deadline = null;
    // An input already running for this lease must not land after it ended.
    this.inputAbort.abort();
    // Ids, mode and counts only: never a frame or what was typed.
    const summary = {
      deskId: this.request.deskId,
      mode: this.request.mode,
      holder: this.request.holder,
      frames: this.frames,
      framesSkipped: this.skipped,
      inputs: this.inputs,
      code,
    };
    this.manager.audit("desk.stream", summary);
    this.log?.info(
      `desk stream closed (desk ${summary.deskId}, ${summary.mode}, code ${code}, ${summary.frames} frames, ${summary.inputs} inputs)`,
    );
  }
}

/**
 * The client frame as a value: Elysia hands a JSON text frame over already
 * parsed. Undefined when it is not JSON or is too large to be input.
 */
function decodeInput(data: unknown): unknown {
  if (typeof data === "string") {
    if (data.length > MAX_INPUT_BYTES) return undefined;
    try {
      return JSON.parse(data) as unknown;
    } catch {
      return undefined;
    }
  }
  if (data instanceof Uint8Array) {
    if (data.byteLength > MAX_INPUT_BYTES) return undefined;
    return decodeInput(new TextDecoder().decode(data));
  }
  if (isObject(data)) return data;
  return undefined;
}

/**
 * The parts of Elysia's socket wrapper the route uses. Elysia types `ws` with
 * the whole route context, so the handlers narrow it to this shape; `raw` is
 * Bun's socket, used directly because Elysia's own `send` would JSON-encode
 * binary frames.
 */
interface WsLike {
  data: unknown;
  raw: {
    send(data: Uint8Array): number;
    getBufferedAmount(): number;
    close(code?: number, reason?: string): void;
  };
}

function headersOf(ws: WsLike): Headers {
  const data = ws.data as { headers?: Headers } | undefined;
  return data?.headers ?? {};
}

/**
 * The `/stream` WebSocket route. The agent mounts it under `/api/desk`,
 * behind its API-key authentication.
 */
export function createDeskStreamRoute(
  manager: DeskManager,
  deps: { options?: DeskStreamOptions; log?: BoundLogger } = {},
) {
  const sessions = new WeakMap<object, DeskStreamSession>();
  return new Elysia().ws("/stream", {
    // Input frames are small; anything large is not input.
    maxPayloadLength: 64 * 1024,
    idleTimeout: 120,
    open(ws) {
      const socket: WsLike = ws as unknown as WsLike;
      const parsed = parseStreamHeaders(headersOf(socket));
      if (!parsed.ok) {
        socket.raw.close(parsed.code, CLOSE_REASONS[parsed.code]);
        return;
      }
      const session = new DeskStreamSession(
        manager,
        {
          sendBinary: (data) => void socket.raw.send(data),
          bufferedAmount: () => socket.raw.getBufferedAmount(),
          close: (code, reason) => socket.raw.close(code, reason),
        },
        parsed.value,
        deps.options,
        deps.log,
      );
      sessions.set(socket.raw, session);
      session.start();
    },
    message(ws, message) {
      const socket: WsLike = ws as unknown as WsLike;
      sessions.get(socket.raw)?.message(message);
    },
    close(ws) {
      const socket: WsLike = ws as unknown as WsLike;
      sessions.get(socket.raw)?.ended();
      sessions.delete(socket.raw);
    },
  });
}
