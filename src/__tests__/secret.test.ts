/**
 * Job-scoped `desk-secret` resolver, desktop window binding across Windows /
 * macOS / Linux, buffer zeroing, screenshot suppression, and end-to-end secret
 * scrubbing (P2-17c, BOFF-19880; desk contract v3 section 7.4; DR4).
 */
import { rmSync } from "node:fs";

import { afterEach, describe, expect, it } from "bun:test";

import {
  DESKTOP_SCRIPT_SCHEMA_HASH,
  type DesktopUiScript,
  type DesktopUiStep,
} from "@burdenoff/ui-engine/script";
import type {
  DeskAction,
  DeskBackend,
  DeskBackendResult,
  DeskJobEvent,
  DeskJobEventEnvelope,
  DeskWindow,
} from "@vibecontrols/plugin-sdk/desk";
import { createMemoryDeskBackend } from "@vibecontrols/plugin-sdk/desk/testing";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import {
  BRIDGE_STREAM_LIMITS,
  type BridgeFrame,
  DeskBridgeStreams,
} from "../bridge-stream.js";
import { ConsentStore } from "../consent.js";
import {
  DESK_CONFIG,
  type DeskAppInfo,
  type DeskAppScopedContext,
  DeskManager,
  type DeskRecordInput,
  type DeskSafetyHooks,
} from "../manager.js";
import { RecordingMask } from "../record-mask.js";
import { DeskRecorder, type RecordEnvelope } from "../recorder.js";
import { DeskRemote } from "../remote.js";
import { DeskRunner } from "../run.js";
import type {
  DeskSecretRedeemRequest,
  DeskSecretRedeemResponse,
  JobBridge,
} from "../run-events.js";
import { JobOutbox } from "../run-events.js";
import { DeskSafety } from "../safety.js";
import {
  desktopOsOf,
  type DesktopWindowBinding,
  encodeSecretBytes,
  formatDesktopWindowBindingUri,
  JobSecretResolver,
  MAX_SECRET_BYTES,
  mergeDesktopWindowBindings,
  parseDesktopWindowBinding,
  SECRET_REDACTED,
  SecretScrubber,
  verifyDesktopWindowBinding,
  withSecretBytes,
  zeroBuffer,
} from "../secret.js";
import { DeskStreamSession, type StreamSocket } from "../stream.js";
import { fakeHost, solidPng, tempDir } from "./helpers.js";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const fn of cleanups.splice(0)) fn();
});

const BOUNDS = { x: 0, y: 0, w: 800, h: 600 };

const win = (over: Partial<DeskWindow> = {}): DeskWindow => ({
  app: "notepad.exe",
  title: "Untitled - Notepad",
  processName: "notepad.exe",
  bounds: BOUNDS,
  state: "normal",
  focused: true,
  ...over,
});

const uiaTarget = (app = "notepad.exe") => ({
  methods: [
    {
      kind: "uia" as const,
      app,
      path: [
        { role: "Window", name: "Untitled - Notepad" },
        { role: "Edit", name: "Text editor" },
      ],
    },
  ],
});

const desktopScript = (
  steps: DesktopUiStep[],
  extra: Partial<DesktopUiScript> = {},
): DesktopUiScript => ({
  scriptVersion: 1,
  surface: "desktop",
  steps,
  ...extra,
});

describe("buffer zeroing helpers", () => {
  it("encodes strings and copies Uint8Array into mutable buffers and zeroes them", async () => {
    const fromText = encodeSecretBytes("s3cr3t-value");
    expect(fromText.byteLength).toBe(12);
    zeroBuffer(fromText);
    expect([...fromText]).toEqual(new Array(12).fill(0));

    const source = new Uint8Array([65, 66, 67, 68]);
    const copy = encodeSecretBytes(source);
    expect(copy).not.toBe(source);
    expect([...copy]).toEqual([65, 66, 67, 68]);

    const seen = await withSecretBytes(copy, (buf) => {
      expect([...buf]).toEqual([65, 66, 67, 68]);
      return buf.byteLength;
    });
    expect(seen).toBe(4);
    expect([...copy]).toEqual([0, 0, 0, 0]);

    const thrown = encodeSecretBytes("fail-zero");
    await expect(
      withSecretBytes(thrown, () => {
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    expect([...thrown].every((b) => b === 0)).toBe(true);
    expect(() => zeroBuffer(null)).not.toThrow();
  });
});

describe("parseDesktopWindowBinding and desktopOsOf", () => {
  it("parses object, JSON string, and desktop:// URI bindings and round-trips", () => {
    const obj: DesktopWindowBinding = {
      app: "Notepad",
      processName: "notepad.exe",
      windowTitle: "Sign In - Notepad",
    };
    expect(parseDesktopWindowBinding(obj)).toEqual({ ok: true, value: obj });
    expect(parseDesktopWindowBinding(JSON.stringify(obj))).toEqual({
      ok: true,
      value: obj,
    });
    const uri = formatDesktopWindowBindingUri(obj);
    expect(uri.startsWith("desktop://window?")).toBe(true);
    expect(parseDesktopWindowBinding(uri)).toEqual({ ok: true, value: obj });

    const hostForm = parseDesktopWindowBinding(
      "desktop://notepad.exe?processName=notepad.exe",
    );
    expect(hostForm).toEqual({
      ok: true,
      value: { app: "notepad.exe", processName: "notepad.exe" },
    });
  });

  it("fails closed on invalid, non-desktop, or malformed window bindings", () => {
    const bad: unknown[] = [
      null,
      undefined,
      42,
      [],
      "",
      "   ",
      "https://example.com",
      "{not-json",
      "[]",
      { app: "", processName: "notepad.exe" },
      { app: "Notepad", processName: "" },
      { app: "Notepad" },
      { processName: "notepad.exe" },
      { app: "Notepad", processName: "C:\\Windows\\notepad.exe" },
      { app: "Notepad", processName: "/usr/bin/firefox" },
      { app: "Notepad\nEvil", processName: "notepad.exe" },
      { app: "Notepad", processName: "notepad.exe", windowTitle: "" },
      { app: "Notepad", processName: "notepad.exe", windowTitle: "   " },
      { app: "Notepad", processName: "notepad.exe", extra: "bad" },
      "desktop://window?app=Notepad",
      "desktop://%ZZ?processName=notepad.exe",
    ];
    for (const input of bad) {
      expect(parseDesktopWindowBinding(input).ok).toBe(false);
    }
  });

  it("maps provider kinds to desktop OS families", () => {
    expect(desktopOsOf("windows")).toBe("windows");
    expect(desktopOsOf("win32")).toBe("windows");
    expect(desktopOsOf("macos")).toBe("macos");
    expect(desktopOsOf("darwin")).toBe("macos");
    expect(desktopOsOf("x11")).toBe("linux");
    expect(desktopOsOf("linux")).toBe("linux");
    expect(["windows", "macos", "linux"]).toContain(desktopOsOf(undefined));
  });
});

describe("verifyDesktopWindowBinding across Windows, macOS, and Linux", () => {
  it("verifies Windows app, .exe processName (with full live path), and windowTitle", () => {
    const binding: DesktopWindowBinding = {
      app: "Notepad",
      processName: "notepad.exe",
      windowTitle: "Sign In - Notepad",
    };
    const ok = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Notepad",
            title: "Sign In - Notepad",
            processName: "C:\\Windows\\System32\\NOTEPAD.EXE",
            focused: true,
          }),
        ],
        activeApp: { name: "Notepad", bundleId: "notepad.exe" },
      },
      { os: "windows" },
    );
    expect(ok.ok).toBe(true);

    // Mismatched processName refuses.
    const badProc = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Notepad",
            title: "Sign In - Notepad",
            processName: "C:\\Temp\\evil.exe",
            focused: true,
          }),
        ],
        activeApp: { name: "Notepad", bundleId: "notepad.exe" },
      },
      { os: "windows" },
    );
    expect(badProc).toMatchObject({
      ok: false,
      code: "ORIGIN_MISMATCH",
      reason: "process_mismatch",
    });

    // Mismatched windowTitle refuses.
    const badTitle = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Notepad",
            title: "Different Window",
            processName: "notepad.exe",
            focused: true,
          }),
        ],
        activeApp: { name: "Notepad", bundleId: "notepad.exe" },
      },
      { os: "windows" },
    );
    expect(badTitle).toMatchObject({
      ok: false,
      code: "ORIGIN_MISMATCH",
      reason: "window_title_mismatch",
    });
  });

  it("verifies macOS bundleId, .app processName, and windowTitle", () => {
    const binding: DesktopWindowBinding = {
      app: "com.acme.Ledger",
      processName: "Ledger",
      windowTitle: "Vault Unlock",
    };
    const ok = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Ledger",
            title: "Vault Unlock",
            processName: "/Applications/Ledger.app",
            focused: true,
          }),
        ],
        activeApp: { name: "Ledger", bundleId: "com.acme.Ledger" },
      },
      { os: "macos" },
    );
    expect(ok.ok).toBe(true);

    // Active app disagrees with expected app -> fails closed.
    const wrongActive = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Ledger",
            title: "Vault Unlock",
            processName: "Ledger",
            focused: true,
          }),
        ],
        activeApp: { name: "Terminal", bundleId: "com.apple.Terminal" },
      },
      { os: "macos" },
    );
    expect(wrongActive).toMatchObject({
      ok: false,
      code: "ORIGIN_MISMATCH",
      reason: "active_app_mismatch",
    });
  });

  it("verifies Linux (X11) WM_CLASS, executable path, and windowTitle", () => {
    const binding: DesktopWindowBinding = {
      app: "firefox",
      processName: "firefox",
      windowTitle: "Sign in — Mozilla Firefox",
    };
    const ok = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Firefox",
            title: "Sign in — Mozilla Firefox",
            processName: "/usr/lib/firefox/firefox",
            focused: true,
          }),
        ],
        activeApp: { name: "Firefox", bundleId: "firefox" },
      },
      { os: "linux" },
    );
    expect(ok.ok).toBe(true);

    const wrongLinuxProc = verifyDesktopWindowBinding(
      binding,
      {
        windows: [
          win({
            app: "Firefox",
            title: "Sign in — Mozilla Firefox",
            processName: "/usr/bin/chromium",
            focused: true,
          }),
        ],
        activeApp: { name: "Firefox", bundleId: "firefox" },
      },
      { os: "linux" },
    );
    expect(wrongLinuxProc).toMatchObject({
      ok: false,
      code: "ORIGIN_MISMATCH",
      reason: "process_mismatch",
    });
  });

  it("fails closed on unverifiable, unfocused, ambiguous, minimized, or contradictory windows", () => {
    const binding: DesktopWindowBinding = {
      app: "Notepad",
      processName: "notepad.exe",
      windowTitle: "Login",
    };

    expect(
      verifyDesktopWindowBinding(
        binding,
        { listWindowsFailed: true },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "window_inspection_failed" });

    expect(
      verifyDesktopWindowBinding(
        binding,
        { activeAppFailed: true },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "window_inspection_failed" });

    expect(
      verifyDesktopWindowBinding(binding, {}, { os: "windows" }),
    ).toMatchObject({ ok: false, reason: "unverifiable_window" });

    expect(
      verifyDesktopWindowBinding(
        binding,
        { windows: [win({ focused: false })] },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "no_focused_window" });

    expect(
      verifyDesktopWindowBinding(
        binding,
        { windows: [win({ focused: true }), win({ focused: true })] },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "ambiguous_focused_window" });

    expect(
      verifyDesktopWindowBinding(
        binding,
        {
          windows: [win({ app: "Notepad", state: "minimized", focused: true })],
        },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "window_minimized" });

    // Missing processName and no activeApp.bundleId -> fails closed.
    expect(
      verifyDesktopWindowBinding(
        binding,
        {
          windows: [
            win({
              app: "Notepad",
              title: "Login",
              processName: undefined,
              focused: true,
            }),
          ],
          activeApp: { name: "Notepad" },
        },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "unverifiable_process" });

    // Without list_windows, windowTitle cannot be verified -> fails closed.
    expect(
      verifyDesktopWindowBinding(
        binding,
        { activeApp: { name: "Notepad", bundleId: "notepad.exe" } },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: false, reason: "unverifiable_window_title" });

    // Without list_windows and without windowTitle, activeApp.bundleId verifies processName.
    expect(
      verifyDesktopWindowBinding(
        { app: "Notepad", processName: "notepad.exe" },
        { activeApp: { name: "Notepad", bundleId: "notepad.exe" } },
        { os: "windows" },
      ),
    ).toMatchObject({ ok: true });

    // Target contradicts binding -> fails closed.
    expect(
      verifyDesktopWindowBinding(
        binding,
        {
          windows: [
            win({
              app: "Notepad",
              title: "Login",
              processName: "notepad.exe",
              focused: true,
            }),
          ],
        },
        {
          os: "windows",
          target: { by: "window", app: "evil.exe", title: "Login" },
        },
      ),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    expect(
      verifyDesktopWindowBinding(
        binding,
        {
          windows: [
            win({
              app: "Notepad",
              title: "Login",
              processName: "notepad.exe",
              focused: true,
            }),
          ],
        },
        {
          os: "windows",
          target: {
            by: "selector",
            app: "Notepad",
            window: { processName: "other.exe" },
            path: [{ role: "Edit" }],
            platform: "uia",
          },
        },
      ),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });
  });
});

describe("JobSecretResolver unit guarantees", () => {
  function makeResolver(
    over: {
      now?: () => number;
      deadlineMs?: number;
      fenced?: () => boolean;
      activeStep?: () => string;
      authorizedRef?: (stepId: string) => string | undefined;
      redeem?: (
        req: DeskSecretRedeemRequest,
      ) => Promise<DeskSecretRedeemResponse | string | Uint8Array | null>;
      up?: () => boolean;
      epoch?: () => number;
    } = {},
  ) {
    const sent: DeskJobEventEnvelope[] = [];
    const redeemed: DeskSecretRedeemRequest[] = [];
    let currentTime = 1_000;
    const now = over.now ?? (() => currentTime);
    const up = over.up ?? (() => true);
    const epoch = over.epoch ?? (() => 1);
    const bridge: JobBridge = {
      publishJobEvent: (env) => {
        if (!up()) return "closed";
        sent.push(env);
        return "sent";
      },
      connectionEpoch: () => epoch(),
      contactAgeMs: () => 0,
      redeemSecret: async (req) => {
        redeemed.push(req);
        if (over.redeem) return over.redeem(req);
        return {
          ok: true,
          value: new TextEncoder().encode("TopSecret!99"),
          expectedWindow: { app: "Notepad", processName: "notepad.exe" },
        };
      },
    };
    const scrubber = new SecretScrubber();
    const outbox = new JobOutbox("job-sec", {
      bridge: () => bridge,
      now,
      scrub: (e) => scrubber.scrubEvent(e),
    });
    const resolver = new JobSecretResolver({
      jobId: "job-sec",
      deskId: "default",
      bridge: () => bridge,
      events: outbox,
      activeStepId: over.activeStep ?? (() => "s1"),
      authorizedRef:
        over.authorizedRef ?? ((id) => (id === "s1" ? "sr_one" : undefined)),
      isFenced: over.fenced ?? (() => false),
      deadlineMs: over.deadlineMs ?? 60_000,
      scrubber,
      now,
    });
    cleanups.push(() => {
      resolver.dispose();
      outbox.close();
    });
    return {
      resolver,
      outbox,
      scrubber,
      sent,
      redeemed,
      advance: (ms: number) => {
        currentTime += ms;
        outbox.flush();
      },
    };
  }

  it("refuses redemption before step_started is emitted or flushed", async () => {
    let bridgeUp = false;
    const ctx = makeResolver({ up: () => bridgeUp });

    // Before step_started is even emitted -> fails closed immediately.
    const beforeEmit = await ctx.resolver.redeem({
      ref: "sr_one",
      stepId: "s1",
    });
    expect(beforeEmit).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "step_started_not_emitted",
    });
    expect(ctx.redeemed).toHaveLength(0);

    // Emit step_started while bridge is down -> waits, does NOT call redeemSecret until flushed!
    ctx.outbox.push({
      kind: "step_started",
      stepId: "s1",
      stepPath: "0",
      action: "typeSecret",
      at: "t",
    });
    const pending = ctx.resolver.redeem({ ref: "sr_one", stepId: "s1" });
    await Bun.sleep(20);
    expect(ctx.redeemed).toHaveLength(0);

    // Bring bridge up and flush -> step_started leaves first, then redeemSecret fires.
    bridgeUp = true;
    ctx.advance(500);
    const res = await pending;
    expect(res.ok).toBe(true);
    expect(ctx.sent.some((e) => e.event.kind === "step_started")).toBe(true);
    expect(ctx.redeemed).toEqual([
      { jobId: "job-sec", ref: "sr_one", stepId: "s1" },
    ]);
    if (res.ok) {
      expect(new TextDecoder().decode(res.bytes)).toBe("TopSecret!99");
      res.zero();
      expect([...res.bytes].every((b) => b === 0)).toBe(true);
    }
  });

  it("enforces single-use, step binding, concurrency safety, expiry, fencing, and disposal", async () => {
    let currentEpoch = 1;
    let fenced = false;
    let activeStep = "s1";
    const ctx = makeResolver({
      epoch: () => currentEpoch,
      fenced: () => fenced,
      activeStep: () => activeStep,
    });
    ctx.outbox.push({
      kind: "step_started",
      stepId: "s1",
      stepPath: "0",
      action: "typeSecret",
      at: "t",
    });

    // Wrong step fails closed without calling bridge.
    expect(
      await ctx.resolver.redeem({ ref: "sr_one", stepId: "s2" }),
    ).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "step_mismatch",
    });

    // Wrong ref fails closed without calling bridge.
    expect(
      await ctx.resolver.redeem({ ref: "sr_wrong", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "ref_mismatch",
    });

    // Fenced lease fails closed.
    fenced = true;
    expect(
      await ctx.resolver.redeem({ ref: "sr_one", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "fenced",
    });
    fenced = false;

    // Concurrent double redeem: only one hits bridge, second fails closed as already_redeemed.
    const [first, second] = await Promise.all([
      ctx.resolver.redeem({ ref: "sr_one", stepId: "s1" }),
      ctx.resolver.redeem({ ref: "sr_one", stepId: "s1" }),
    ]);
    expect(first.ok).toBe(true);
    expect(second).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "already_redeemed",
    });
    expect(ctx.redeemed).toHaveLength(1);

    // Disposal zeroes any still-live secret buffer immediately!
    expect(first.ok && first.bytes.some((b) => b !== 0)).toBe(true);
    ctx.resolver.dispose();
    if (first.ok) {
      expect([...first.bytes].every((b) => b === 0)).toBe(true);
    }

    // Redeem after disposal fails closed.
    activeStep = "s1";
    currentEpoch = 1;
    expect(
      await ctx.resolver.redeem({ ref: "sr_one", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "resolver_closed",
    });
  });

  it("rejects expired, oversized, empty, malformed, and server-refused secrets without leaking ref/value", async () => {
    const cases: Array<{
      name: string;
      redeem: () => Promise<
        DeskSecretRedeemResponse | string | Uint8Array | null
      >;
      reason: string;
    }> = [
      {
        name: "null response",
        redeem: async () => null,
        reason: "redeem_refused",
      },
      {
        name: "server error",
        redeem: async () => ({
          ok: false,
          error: { code: "SECRET_UNAVAILABLE", message: "ref sr_one spent" },
        }),
        reason: "redeem_refused",
      },
      {
        name: "empty value",
        redeem: async () => ({ ok: true, value: "" }),
        reason: "empty_secret",
      },
      {
        name: "oversized value",
        redeem: async () => ({
          ok: true,
          value: "x".repeat(MAX_SECRET_BYTES + 1),
        }),
        reason: "secret_too_large",
      },
      {
        name: "expired server timestamp",
        redeem: async () => ({
          ok: true,
          value: "ShouldNotDeliver!99",
          expiresAtMs: 500,
        }),
        reason: "expired",
      },
      {
        name: "malformed expectedWindow",
        redeem: async () => ({
          ok: true,
          value: "ShouldNotDeliver!99",
          expectedWindow: { app: "", processName: "notepad.exe" },
        }),
        reason: "invalid_window_binding",
      },
    ];

    for (const c of cases) {
      const ctx = makeResolver({ redeem: c.redeem });
      ctx.outbox.push({
        kind: "step_started",
        stepId: "s1",
        stepPath: "0",
        action: "typeSecret",
        at: "t",
      });
      const res = await ctx.resolver.redeem({ ref: "sr_one", stepId: "s1" });
      expect(res, c.name).toMatchObject({
        ok: false,
        code: "SECRET_UNAVAILABLE",
        reason: c.reason,
      });
      if (!res.ok) {
        expect(res.message).not.toContain("sr_one");
        expect(res.message).not.toContain("ShouldNotDeliver!99");
      }
    }
  });
});

describe("DeskRunner end-to-end desktop secret_fill, window binding, and scrubbing", () => {
  async function setupDeskRun(
    options: {
      kind?: string;
      windows?: DeskWindow[];
      activeApp?: DeskAppInfo | null;
      failListWindows?: boolean;
      failTypeWith?: (text: string) => DeskBackendResult;
      redeem?: (
        req: DeskSecretRedeemRequest,
      ) => Promise<DeskSecretRedeemResponse | string | Uint8Array | null>;
      withRedeemBridge?: boolean;
    } = {},
  ) {
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    const typed: string[] = [];
    const screenshotsTaken: number[] = [];
    let currentWindows: DeskWindow[] = options.windows ?? [
      win({
        app: "notepad.exe",
        title: "Untitled - Notepad",
        processName: "notepad.exe",
        focused: true,
      }),
    ];
    let currentActiveApp: DeskAppInfo | null =
      options.activeApp !== undefined
        ? options.activeApp
        : { name: "Notepad", bundleId: "notepad.exe" };

    const kind = options.kind ?? "windows";
    const hooks: DeskSafetyHooks = {
      enforcesAppScope: true,
      activeApp: async () => currentActiveApp,
    };
    const backend: DeskBackend & DeskSafetyHooks = {
      kind,
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      ...hooks,
      act: async (action: DeskAction, ctx) => {
        if (action.type === "list_windows") {
          if (options.failListWindows) {
            return {
              ok: false,
              error: { code: "DESK_OFFLINE", message: "list_windows failed" },
            };
          }
          return { ok: true, windows: currentWindows };
        }
        if (action.type === "type") {
          typed.push(action.text);
          if (options.failTypeWith) {
            return options.failTypeWith(action.text);
          }
          return { ok: true };
        }
        if (action.type === "screenshot") {
          screenshotsTaken.push(Date.now());
          return { ok: true, screenshotPng: solidPng(8, 8) };
        }
        return memory.act(action, ctx);
      },
    };
    h.providers.set("desk-test", backend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    const events: DeskJobEventEnvelope[] = [];
    const logs: string[] = [];
    const logger = new BoundLogger(
      {
        debug: (m: string) => void logs.push(`debug:${m}`),
        info: (m: string) => void logs.push(`info:${m}`),
        warn: (m: string) => void logs.push(`warn:${m}`),
        error: (m: string) => void logs.push(`error:${m}`),
      },
      "desk",
    );
    const timeline: string[] = [];
    const redeemCalls: DeskSecretRedeemRequest[] = [];
    const bridge: JobBridge = {
      publishJobEvent: (env) => {
        events.push(env);
        timeline.push(
          `event:${env.event.kind}:${"stepId" in env.event ? (env.event.stepId ?? "") : ""}`,
        );
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      ...(options.withRedeemBridge !== false
        ? {
            redeemSecret: async (req) => {
              redeemCalls.push(req);
              timeline.push(`redeem:${req.stepId}`);
              if (options.redeem) return options.redeem(req);
              return {
                ok: true,
                value: new TextEncoder().encode("SecretValue#42"),
                expectedWindow: {
                  app: "notepad.exe",
                  processName: "notepad.exe",
                  windowTitle: "Untitled - Notepad",
                },
              };
            },
          }
        : {}),
    };
    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => bridge,
      log: logger,
      limits: { quiesceMs: 100 },
    });
    const remote = new DeskRemote(manager, safety, undefined, runner);
    cleanups.push(() => {
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    let jobN = 0;
    const runRequest = (
      body: DesktopUiScript,
      over: Record<string, unknown> = {},
    ) => {
      jobN += 1;
      return {
        deskContractVersion: 3,
        jobId: `job-${jobN}`,
        deskId: "default",
        fencingToken: String(jobN * 10),
        idempotencyKey: `idem-${jobN}`,
        subject: {
          subjectKind: "workflow",
          subjectRef: "creds-wf",
          subjectVersion: "1",
          displayName: "Creds",
          apps: [],
        },
        script: body,
        schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
        allowShell: false,
        timeoutMs: 15_000,
        ...over,
      };
    };

    const waitFinished = async (jobId = "job-1") => {
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        const fin = events.find(
          (e) => e.jobId === jobId && e.event.kind === "finished",
        );
        if (fin)
          return fin.event as Extract<DeskJobEvent, { kind: "finished" }>;
        await Bun.sleep(10);
      }
      throw new Error(`job ${jobId} did not finish: ${JSON.stringify(events)}`);
    };

    return {
      manager,
      safety,
      runner,
      remote,
      events,
      logs,
      audit: h.audit,
      typed,
      screenshotsTaken,
      timeline,
      redeemCalls,
      runRequest,
      waitFinished,
      setWindows: (w: DeskWindow[]) => {
        currentWindows = w;
      },
      setActiveApp: (a: DeskAppInfo | null) => {
        currentActiveApp = a;
      },
    };
  }

  it("advertises secret_fill only when the bridge supports redeemSecret", async () => {
    const withBridge = await setupDeskRun({ withRedeemBridge: true });
    expect(withBridge.runner.capabilities("desk-test").actions).toContain(
      "secret_fill",
    );

    const withoutBridge = await setupDeskRun({ withRedeemBridge: false });
    expect(
      withoutBridge.runner.capabilities("desk-test").actions,
    ).not.toContain("secret_fill");
  });

  it("redeems after step_started flushes, verifies window binding, types secret, zeroes source buffer, and suppresses screenshots", async () => {
    const rawSecretBuf = new TextEncoder().encode("WinPass#2026!");
    const t = await setupDeskRun({
      kind: "x11",
      windows: [
        win({
          app: "notepad.exe",
          title: "Untitled - Notepad",
          processName: "/usr/bin/notepad.exe",
          focused: true,
        }),
      ],
      activeApp: { name: "Notepad", bundleId: "notepad.exe" },
      redeem: async () => ({
        ok: true,
        value: rawSecretBuf,
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
    });

    const body = desktopScript([
      {
        id: "fill-pw",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "connection:password",
      },
      {
        id: "post-shot",
        action: "screenshot",
      },
    ]);

    const ack = await t.remote.run(
      t.runRequest(body, {
        screenshots: "every_step",
        secretRefs: [{ stepId: "fill-pw", ref: "sr_once_abc123456" }],
      }),
    );
    expect(ack.accepted).toBe(true);
    const fin = await t.waitFinished();
    expect(fin.status).toBe("succeeded");
    expect(t.typed).toEqual(["WinPass#2026!"]);
    // Source Uint8Array buffer was zeroed immediately after extraction!
    expect([...rawSecretBuf].every((b) => b === 0)).toBe(true);
    // Ordering: step_started flushed on bridge BEFORE desk.secret.redeem!
    const startIdx = t.timeline.indexOf("event:step_started:fill-pw");
    const redeemIdx = t.timeline.indexOf("redeem:fill-pw");
    expect(startIdx).toBeGreaterThanOrEqual(0);
    expect(redeemIdx).toBeGreaterThan(startIdx);
    // Screenshots suppressed during and right after secret step!
    expect(t.screenshotsTaken).toHaveLength(0);
    expect(t.events.some((e) => e.event.kind === "screenshot")).toBe(false);
  }, 15_000);

  it("refuses typing with SECRET_UNAVAILABLE on desktop window binding mismatch or unverifiable window", async () => {
    // 1. Wrong focused window title/process.
    const t1 = await setupDeskRun({
      kind: "windows",
      windows: [
        win({
          app: "evil.exe",
          title: "Phishing Login",
          processName: "evil.exe",
          focused: true,
        }),
      ],
      activeApp: { name: "Evil", bundleId: "evil.exe" },
    });
    const body = desktopScript([
      {
        id: "fill-pw",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "connection:password",
      },
    ]);
    await t1.remote.run(
      t1.runRequest(body, {
        secretRefs: [{ stepId: "fill-pw", ref: "sr_mismatch_12345" }],
      }),
    );
    const fin1 = await t1.waitFinished();
    expect(fin1.status).toBe("failed");
    expect(fin1.error?.code).toBe("SECRET_UNAVAILABLE");
    expect(t1.typed).toEqual([]);

    // 2. Unverifiable window (`list_windows` failed).
    const t2 = await setupDeskRun({
      kind: "macos",
      failListWindows: true,
    });
    await t2.remote.run(
      t2.runRequest(body, {
        secretRefs: [{ stepId: "fill-pw", ref: "sr_unverifiable_123" }],
      }),
    );
    const fin2 = await t2.waitFinished();
    expect(fin2.status).toBe("failed");
    expect(fin2.error?.code).toBe("SECRET_UNAVAILABLE");
    expect(t2.typed).toEqual([]);

    // 3. No window binding on either step or redeem response -> fails closed!
    const t3 = await setupDeskRun({
      kind: "windows",
      redeem: async () => ({
        ok: true,
        value: "NoBindingSecret!1",
      }),
    });
    await t3.remote.run(
      t3.runRequest(body, {
        secretRefs: [{ stepId: "fill-pw", ref: "sr_nobinding_12345" }],
      }),
    );
    const fin3 = await t3.waitFinished();
    expect(fin3.status).toBe("failed");
    expect(fin3.error?.code).toBe("SECRET_UNAVAILABLE");
    expect(t3.typed).toEqual([]);
  }, 15_000);

  it("scrubs secret values and secretRefs from EVERY event, error, log line, audit event, and screenshot mask metadata (success + failure paths)", async () => {
    const CANARY_SECRET = "Tr0ub4dor&3-CanarySecret-9981!";
    const CANARY_B64 = Buffer.from(CANARY_SECRET, "utf8").toString("base64");
    const CANARY_URI = encodeURIComponent(CANARY_SECRET);
    const CANARY_REF_OK = "sr_canary_ok_0123456789abcdef";
    const CANARY_REF_FAIL = "sr_canary_fail_fedcba9876543210";

    // Path 1: Success path with log, variable/checkpoint, output, and mask metadata containing the secret.
    const tOk = await setupDeskRun({
      kind: "windows",
      redeem: async () => ({
        ok: true,
        value: new TextEncoder().encode(CANARY_SECRET),
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
    });
    const okScript = desktopScript(
      [
        {
          id: "secret-step",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "connection:password",
        },
        {
          id: "leaking-set",
          action: "set",
          name: "leaked",
          value: `raw=${CANARY_SECRET} b64=${CANARY_B64} uri=${CANARY_URI} ref=${CANARY_REF_OK}`,
        },
        {
          id: "leaking-log",
          action: "log",
          message: `logged ${CANARY_SECRET} and ${CANARY_REF_OK}`,
        },
      ],
      {
        outputs: [
          {
            name: "echoed",
            value: `out=${CANARY_SECRET} ref=${CANARY_REF_OK}`,
          },
        ],
      },
    );
    await tOk.remote.run(
      tOk.runRequest(okScript, {
        secretRefs: [{ stepId: "secret-step", ref: CANARY_REF_OK }],
      }),
    );
    const okFin = await tOk.waitFinished();
    expect(okFin.status).toBe("succeeded");
    expect(tOk.typed).toEqual([CANARY_SECRET]);

    // Screenshot mask metadata scrubbed via SecretScrubber + RecordingMask.
    const scrubber = new SecretScrubber();
    scrubber.registerSecret(CANARY_SECRET);
    scrubber.registerRef(CANARY_REF_OK);
    const mask = new RecordingMask(scrubber);
    const maskMetadata = scrubber.scrubMaskMetadata({
      windowTitle: `Account ${CANARY_SECRET} - Vault`,
      maskLabel: mask.scrub(`Field ${CANARY_SECRET} (${CANARY_REF_OK})`),
      encoded: CANARY_B64,
      nested: { note: `uri=${CANARY_URI}` },
    });

    const okSurface = JSON.stringify({
      events: tOk.events,
      logs: tOk.logs,
      audit: tOk.audit,
      maskMetadata,
    });
    for (const needle of [
      CANARY_SECRET,
      CANARY_B64,
      CANARY_URI,
      CANARY_REF_OK,
    ]) {
      expect(okSurface).not.toContain(needle);
    }
    expect(okSurface).toContain(SECRET_REDACTED);

    // Path 2: Failure path where the provider echoes the secret and ref in an error message + detail.
    const tFail = await setupDeskRun({
      kind: "windows",
      redeem: async () => ({
        ok: true,
        value: new TextEncoder().encode(CANARY_SECRET),
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
      failTypeWith: (text) => ({
        ok: false,
        error: {
          code: "TARGET_NOT_FOUND",
          message: `failed typing '${text}' for ${CANARY_REF_FAIL}`,
          detail: { matches: 0, reason: `echo:${text}:${CANARY_REF_FAIL}` },
        },
      }),
    });
    const failScript = desktopScript([
      {
        id: "secret-fail",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "connection:password",
      },
    ]);
    await tFail.remote.run(
      tFail.runRequest(failScript, {
        screenshots: "failure",
        secretRefs: [{ stepId: "secret-fail", ref: CANARY_REF_FAIL }],
      }),
    );
    const failFin = await tFail.waitFinished();
    expect(failFin.status).toBe("failed");

    const failSurface = JSON.stringify({
      events: tFail.events,
      logs: tFail.logs,
      audit: tFail.audit,
    });
    for (const needle of [
      CANARY_SECRET,
      CANARY_B64,
      CANARY_URI,
      CANARY_REF_FAIL,
    ]) {
      expect(failSurface).not.toContain(needle);
    }
    expect(tFail.events.some((e) => e.event.kind === "screenshot")).toBe(false);
  }, 15_000);

  it("handles takeover during secret_fill and requires a fresh secretRef on desk.resume (contract section 10.1)", async () => {
    let redeemCount = 0;
    const t = await setupDeskRun({
      kind: "windows",
      redeem: async (req) => {
        redeemCount += 1;
        return {
          ok: true,
          value: new TextEncoder().encode(
            req.ref === "sr_fresh_after_takeover"
              ? "FreshSecret#2"
              : "InitialSecret#1",
          ),
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        };
      },
    });

    // Raise fence right before the first `type` runs so the job pauses mid-secret_fill
    // AFTER the initial one-time ref was already redeemed and zeroed.
    const origRunInJob = t.safety.runInJob.bind(t.safety);
    let raised = false;
    t.safety.runInJob = async (
      requester,
      provider,
      jobCtx,
      action,
      step,
      signal,
      track,
    ) => {
      if (action.type === "type" && !raised) {
        raised = true;
        await t.manager.raiseFence("default", "50", "desk-test");
      }
      return origRunInJob(
        requester,
        provider,
        jobCtx,
        action,
        step,
        signal,
        track,
      );
    };

    const body = desktopScript([
      {
        id: "fill-pw",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "connection:password",
      },
    ]);
    await t.remote.run(
      t.runRequest(body, {
        secretRefs: [{ stepId: "fill-pw", ref: "sr_initial_ref_111" }],
      }),
    );
    // Wait for job to enter paused state.
    const deadline = Date.now() + 8_000;
    while (!t.runner.current()?.paused && Date.now() < deadline) {
      await Bun.sleep(10);
    }
    expect(t.runner.current()?.paused).toBe(true);
    expect(redeemCount).toBe(1);
    expect(t.typed).toEqual([]);

    // Hand back WITH a fresh secretRef -> succeeds on retry!
    const resumed = await t.remote.resume({
      jobId: "job-1",
      fencingToken: "60",
      secretRefs: [{ stepId: "fill-pw", ref: "sr_fresh_after_takeover" }],
    });
    expect(resumed).toMatchObject({ ok: true, jobId: "job-1" });
    const fin = await t.waitFinished();
    expect(fin.status).toBe("succeeded");
    expect(redeemCount).toBe(2);
    expect(t.typed).toEqual(["FreshSecret#2"]);
  }, 15_000);

  it("fails closed when handed back after a redeemed secret_fill WITHOUT a fresh secretRef", async () => {
    const t = await setupDeskRun({ kind: "windows" });
    const origRunInJob = t.safety.runInJob.bind(t.safety);
    let raised = false;
    t.safety.runInJob = async (
      requester,
      provider,
      jobCtx,
      action,
      step,
      signal,
      track,
    ) => {
      if (action.type === "type" && !raised) {
        raised = true;
        await t.manager.raiseFence("default", "50", "desk-test");
      }
      return origRunInJob(
        requester,
        provider,
        jobCtx,
        action,
        step,
        signal,
        track,
      );
    };

    const body = desktopScript([
      {
        id: "fill-pw",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "connection:password",
      },
    ]);
    await t.remote.run(
      t.runRequest(body, {
        secretRefs: [{ stepId: "fill-pw", ref: "sr_spent_ref_222" }],
      }),
    );
    const deadline = Date.now() + 8_000;
    while (!t.runner.current()?.paused && Date.now() < deadline) {
      await Bun.sleep(10);
    }
    expect(t.runner.current()?.paused).toBe(true);

    // Resume WITHOUT a fresh secretRef -> spent ref fails closed with SECRET_UNAVAILABLE!
    const resumed = await t.remote.resume({
      jobId: "job-1",
      fencingToken: "60",
    });
    expect(resumed).toMatchObject({ ok: true, jobId: "job-1" });
    const fin = await t.waitFinished();
    expect(fin.status).toBe("failed");
    expect(fin.error?.code).toBe("SECRET_UNAVAILABLE");
    expect(t.redeemCalls).toHaveLength(1);
  }, 15_000);

  it("handles browser desk via registered desk-secret resolver provider", async () => {
    const resolvedValues: Array<string | null> = [];
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    let resolverProvider: ReturnType<
      DeskRunner["secretResolverProvider"]
    > | null = null;
    const browserBackend: DeskBackend = {
      kind: "browser",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      act: async (action, ctx) => {
        if (action.type === "secret_fill") {
          const val = await resolverProvider?.resolve(action.secretRef, {
            origin: action.expectedOrigin,
            deskId: ctx.deskId,
          });
          resolvedValues.push(val ?? null);
          if (!val) {
            return {
              ok: false,
              error: { code: "DESK_OFFLINE", message: "no secret" },
            };
          }
          return { ok: true };
        }
        return memory.act(action, ctx);
      },
    };
    h.providers.set("desk-browser", browserBackend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    const events: DeskJobEventEnvelope[] = [];
    const bridge: JobBridge = {
      publishJobEvent: (env) => {
        events.push(env);
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async () => ({
        ok: true,
        value: "BrowserSecret!77",
      }),
    };
    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => bridge,
    });
    resolverProvider = runner.secretResolverProvider();
    const remote = new DeskRemote(manager, safety, undefined, runner);
    cleanups.push(() => {
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    // Outside a running job, resolve always fails closed with null.
    expect(
      await resolverProvider.resolve("sr_browser_1", {
        origin: "https://example.com",
        deskId: "default",
      }),
    ).toBeNull();

    const body = desktopScript([
      {
        id: "browser-pw",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "connection:password",
        expectedOrigin: "https://example.com",
      },
    ]);
    await remote.run({
      deskContractVersion: 3,
      jobId: "job-browser-1",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-browser-1",
      subject: {
        subjectKind: "workflow",
        subjectRef: "web-creds",
        subjectVersion: "1",
        displayName: "Web Creds",
        apps: [],
      },
      script: body,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "browser-pw", ref: "sr_browser_1" }],
    });
    const deadline = Date.now() + 8_000;
    while (
      !events.some((e) => e.event.kind === "finished") &&
      Date.now() < deadline
    ) {
      await Bun.sleep(10);
    }
    const fin = events.find((e) => e.event.kind === "finished")?.event;
    expect(fin).toMatchObject({ kind: "finished", status: "succeeded" });
    expect(resolvedValues).toEqual(["BrowserSecret!77"]);
    expect(JSON.stringify(events)).not.toContain("BrowserSecret!77");
  }, 15_000);
});

describe("hardening regressions (M4, H1, H2, M6, M3/M7, L8)", () => {
  it("M4: resumed secret_fill emits a fresh step_started with a new seq and cannot redeem against the pre-takeover step_started", async () => {
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    const typed: string[] = [];
    const currentWin = win({
      app: "notepad.exe",
      title: "Untitled - Notepad",
      processName: "notepad.exe",
      focused: true,
    });
    const backend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async (action, ctx) => {
        if (action.type === "list_windows") {
          return { ok: true, windows: [currentWin] };
        }
        if (action.type === "type") {
          typed.push(action.text);
          return { ok: true };
        }
        return memory.act(action, ctx);
      },
    };
    h.providers.set("desk-test", backend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    const events: DeskJobEventEnvelope[] = [];
    const redeemTimeline: Array<{ ref: string; sentStepStarts: number }> = [];
    let bridgeOpen = true;
    const bridge: JobBridge = {
      publishJobEvent: (env) => {
        if (!bridgeOpen) return "closed";
        events.push(env);
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async (req) => {
        const startsSent = events.filter(
          (e) =>
            e.event.kind === "step_started" && e.event.stepId === "fill-pw",
        ).length;
        redeemTimeline.push({ ref: req.ref, sentStepStarts: startsSent });
        return {
          ok: true,
          value: new TextEncoder().encode(
            req.ref === "sr_post_handback" ? "FreshPost!2" : "InitialPre!1",
          ),
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        };
      },
    };
    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => bridge,
      limits: { quiesceMs: 100 },
    });
    const remote = new DeskRemote(manager, safety, undefined, runner);
    cleanups.push(() => {
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    // Interrupt first attempt right before typing so the step pauses after 1st redeem.
    const origRunInJob = safety.runInJob.bind(safety);
    let raised = false;
    safety.runInJob = async (
      requester,
      provider,
      jobCtx,
      action,
      step,
      signal,
      track,
      extra,
    ) => {
      if (action.type === "type" && !raised) {
        raised = true;
        await manager.raiseFence("default", "50", "desk-test");
      }
      return origRunInJob(
        requester,
        provider,
        jobCtx,
        action,
        step,
        signal,
        track,
        extra,
      );
    };

    await remote.run({
      deskContractVersion: 3,
      jobId: "job-m4-seq",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-m4-seq",
      subject: {
        subjectKind: "workflow",
        subjectRef: "creds-wf",
        subjectVersion: "1",
        displayName: "Creds",
        apps: [],
      },
      script: desktopScript([
        {
          id: "fill-pw",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "connection:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "fill-pw", ref: "sr_pre_handback" }],
    });

    const pauseDeadline = Date.now() + 8_000;
    while (!runner.current()?.paused && Date.now() < pauseDeadline) {
      await Bun.sleep(10);
    }
    expect(runner.current()?.paused).toBe(true);
    expect(redeemTimeline).toEqual([
      { ref: "sr_pre_handback", sentStepStarts: 1 },
    ]);

    // Hold bridge closed across resume() so the fresh post-handback step_started
    // cannot flush yet; verify redeemSecret does NOT fire against the old step_started!
    bridgeOpen = false;
    const resumed = await remote.resume({
      jobId: "job-m4-seq",
      fencingToken: "60",
      secretRefs: [{ stepId: "fill-pw", ref: "sr_post_handback" }],
    });
    expect(resumed).toMatchObject({ ok: true, jobId: "job-m4-seq" });
    await Bun.sleep(120);
    // Still blocked waiting for the NEW step_started to flush!
    expect(redeemTimeline).toHaveLength(1);

    // Reopen bridge so resumed + fresh step_started flush -> now redeem runs.
    bridgeOpen = true;
    const finDeadline = Date.now() + 10_000;
    while (
      !events.some((e) => e.event.kind === "finished") &&
      Date.now() < finDeadline
    ) {
      await Bun.sleep(15);
    }
    const fin = events.find((e) => e.event.kind === "finished")?.event;
    expect(fin).toMatchObject({ kind: "finished", status: "succeeded" });
    const stepStarts = events.filter(
      (e) => e.event.kind === "step_started" && e.event.stepId === "fill-pw",
    );
    const resumedEnv = events.find((e) => e.event.kind === "resumed");
    expect(stepStarts).toHaveLength(2);
    expect(resumedEnv).toBeDefined();
    expect(stepStarts[1]!.seq).toBeGreaterThan(stepStarts[0]!.seq);
    expect(stepStarts[1]!.seq).toBeGreaterThan(resumedEnv!.seq);
    expect(redeemTimeline).toEqual([
      { ref: "sr_pre_handback", sentStepStarts: 1 },
      { ref: "sr_post_handback", sentStepStarts: 2 },
    ]);
    expect(typed).toEqual(["FreshPost!2"]);
  }, 15_000);

  it("M4: pause interrupting find during typeSecret records interruptedSecretStepId so resume accepts replacement secretRefs", async () => {
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    const typed: string[] = [];
    const currentWin = win({
      app: "notepad.exe",
      title: "Untitled - Notepad",
      processName: "notepad.exe",
      focused: true,
    });
    const findBlocked = Promise.withResolvers<void>();
    let firstFind = true;
    const backend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async (action, ctx) => {
        if (action.type === "find" && firstFind) {
          firstFind = false;
          findBlocked.resolve();
          // Hang until aborted by pause/takeover.
          await new Promise<void>((resolve) => {
            if (ctx.signal.aborted) resolve();
            else
              ctx.signal.addEventListener("abort", () => resolve(), {
                once: true,
              });
          });
          return {
            ok: false,
            error: { code: "TIMEOUT", message: "aborted during find" },
          };
        }
        if (action.type === "list_windows") {
          return { ok: true, windows: [currentWin] };
        }
        if (action.type === "type") {
          typed.push(action.text);
          return { ok: true };
        }
        return memory.act(action, ctx);
      },
    };
    h.providers.set("desk-test", backend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    const events: DeskJobEventEnvelope[] = [];
    const bridge: JobBridge = {
      publishJobEvent: (env) => {
        events.push(env);
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async (req) => ({
        ok: true,
        value: new TextEncoder().encode(
          req.ref === "sr_after_find_pause" ? "ReplacedSecret!3" : "Original!1",
        ),
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
    };
    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => bridge,
      limits: { quiesceMs: 100 },
    });
    const remote = new DeskRemote(manager, safety, undefined, runner);
    cleanups.push(() => {
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    await remote.run({
      deskContractVersion: 3,
      jobId: "job-find-pause",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-find-pause",
      subject: {
        subjectKind: "workflow",
        subjectRef: "creds-wf",
        subjectVersion: "1",
        displayName: "Creds",
        apps: [],
      },
      script: desktopScript([
        {
          id: "fill-pw",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "connection:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "fill-pw", ref: "sr_before_find_pause" }],
    });

    await findBlocked.promise;
    await manager.raiseFence("default", "50", "desk-test");
    const pauseDeadline = Date.now() + 8_000;
    while (!runner.current()?.paused && Date.now() < pauseDeadline) {
      await Bun.sleep(10);
    }
    expect(runner.current()?.paused).toBe(true);

    // Wrong stepId replacement is still refused.
    const badResume = await remote.resume({
      jobId: "job-find-pause",
      fencingToken: "60",
      secretRefs: [{ stepId: "other-step", ref: "sr_wrong_step" }],
    });
    expect(badResume).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });

    // Valid replacement for the find-interrupted typeSecret step is accepted!
    const okResume = await remote.resume({
      jobId: "job-find-pause",
      fencingToken: "60",
      secretRefs: [{ stepId: "fill-pw", ref: "sr_after_find_pause" }],
    });
    expect(okResume).toMatchObject({ ok: true, jobId: "job-find-pause" });

    const finDeadline = Date.now() + 10_000;
    while (
      !events.some((e) => e.event.kind === "finished") &&
      Date.now() < finDeadline
    ) {
      await Bun.sleep(15);
    }
    const fin = events.find((e) => e.event.kind === "finished")?.event;
    expect(fin).toMatchObject({ kind: "finished", status: "succeeded" });
    expect(typed).toEqual(["ReplacedSecret!3"]);
  }, 15_000);

  it("H1: refuses secret_fill capability without enforcesAppScope, merges bindings[1], and fails closed on ref provenance & bounds", async () => {
    // 1. Desktop provider without enforcesAppScope MUST NOT advertise secret_fill.
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    const noScopeBackend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      enforcesAppScope: false,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: (action, ctx) => memory.act(action, ctx),
    };
    h.providers.set("desk-noscope", noScopeBackend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);
    const bridge: JobBridge = {
      publishJobEvent: () => "sent",
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async () => ({ ok: true, value: "s" }),
    };
    const runner = new DeskRunner({ manager, safety, bridge: () => bridge });
    cleanups.push(() => {
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });
    expect(runner.capabilities("desk-noscope").actions).not.toContain(
      "secret_fill",
    );

    // 2. mergeDesktopWindowBindings preserves bindings[1].windowTitle and rejects conflicts.
    expect(mergeDesktopWindowBindings([], "windows")).toMatchObject({
      ok: false,
      reason: "invalid_window_binding",
    });
    expect(
      mergeDesktopWindowBindings(
        [
          { app: "notepad.exe", processName: "notepad.exe" },
          {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Vault Login",
          },
        ],
        "windows",
      ),
    ).toEqual({
      ok: true,
      value: {
        app: "notepad.exe",
        processName: "notepad.exe",
        windowTitle: "Vault Login",
      },
    });
    expect(
      mergeDesktopWindowBindings(
        [
          {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Title A",
          },
          {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Title B",
          },
        ],
        "windows",
      ),
    ).toMatchObject({ ok: false, reason: "window_title_mismatch" });
    expect(
      mergeDesktopWindowBindings(
        [
          { app: "notepad.exe", processName: "notepad.exe" },
          { app: "notepad.exe", processName: "evil.exe" },
        ],
        "windows",
      ),
    ).toMatchObject({ ok: false, reason: "process_mismatch" });

    // 3. End-to-end DeskRunner forwards merged expectedWindow (including bindings[1].windowTitle) to provider.
    const dataDir2 = tempDir();
    const h2 = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const seenExpectedWindows: Array<DesktopWindowBinding | undefined> = [];
    const wMerge = win({
      app: "notepad.exe",
      title: "Untitled - Notepad",
      processName: "notepad.exe",
      focused: true,
    });
    const mergeBackend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async (action, ctx) => {
        if (action.type === "list_windows") {
          return { ok: true, windows: [wMerge] };
        }
        if (action.type === "type") {
          seenExpectedWindows.push(
            (ctx as DeskAppScopedContext).expectedWindow,
          );
          return { ok: true };
        }
        return memory.act(action, ctx);
      },
    };
    h2.providers.set("desk-merge", mergeBackend);
    const manager2 = new DeskManager({ dataDir: dataDir2 });
    await manager2.init(h2.host);
    const store2 = new ConsentStore(dataDir2);
    store2.enrolRobot("pool", null, false);
    const safety2 = new DeskSafety({
      store: store2,
      manager: manager2,
      pollMs: 20,
    });
    safety2.start(h2.host);
    const events2: DeskJobEventEnvelope[] = [];
    const bridge2: JobBridge = {
      publishJobEvent: (env) => {
        events2.push(env);
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async () => ({
        ok: true,
        value: new TextEncoder().encode("MergedPass!1"),
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
    };
    const runner2 = new DeskRunner({
      manager: manager2,
      safety: safety2,
      bridge: () => bridge2,
    });
    const remote2 = new DeskRemote(manager2, safety2, undefined, runner2);
    cleanups.push(() => {
      runner2.stop();
      safety2.stop();
      rmSync(dataDir2, { recursive: true, force: true });
    });

    const mergeAck = await remote2.run({
      deskContractVersion: 3,
      jobId: "job-merge-win",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-merge-win",
      subject: {
        subjectKind: "workflow",
        subjectRef: "creds-wf",
        subjectVersion: "1",
        displayName: "Creds",
        apps: [],
      },
      script: desktopScript([
        {
          id: "fill-merge",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "connection:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "fill-merge", ref: "sr_merge_12345" }],
    });
    expect(mergeAck.accepted).toBe(true);
    const mergeDeadline = Date.now() + 8_000;
    while (
      !events2.some((e) => e.event.kind === "finished") &&
      Date.now() < mergeDeadline
    ) {
      await Bun.sleep(10);
    }
    expect(
      events2.find((e) => e.event.kind === "finished")?.event,
    ).toMatchObject({ status: "succeeded" });
    expect(seenExpectedWindows).toEqual([
      {
        app: "notepad.exe",
        processName: "notepad.exe",
        windowTitle: "Untitled - Notepad",
      },
    ]);

    // 4. checkRefProvenance & checkTargetConsistency fail-closed cases.
    const binding: DesktopWindowBinding = {
      app: "notepad.exe",
      processName: "notepad.exe",
      windowTitle: "Sign In",
    };
    const liveOk = {
      windows: [
        win({
          app: "notepad.exe",
          title: "Sign In",
          processName: "notepad.exe",
          bounds: { x: 0, y: 0, w: 800, h: 600 },
          focused: true,
        }),
      ],
      activeApp: { name: "Notepad", bundleId: "notepad.exe" },
    };
    const matchInBounds = {
      ref: "e1",
      role: "Edit",
      enabled: true,
      visible: true,
      bounds: { x: 10, y: 20, w: 100, h: 30 },
    };

    // Missing refProvenance for by: "ref" -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
      }),
    ).toMatchObject({ ok: false, reason: "unverifiable_target" });

    // Missing sourceWindow -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: { match: matchInBounds },
      }),
    ).toMatchObject({ ok: false, reason: "unverifiable_target" });

    // Missing sourceWindow.processName -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: matchInBounds,
          sourceWindow: win({
            app: "notepad.exe",
            title: "Sign In",
            processName: undefined,
          }),
        },
      }),
    ).toMatchObject({ ok: false, reason: "unverifiable_process" });

    // Mismatched sourceWindow.processName -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: matchInBounds,
          sourceWindow: win({
            app: "notepad.exe",
            title: "Sign In",
            processName: "evil.exe",
          }),
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    // Empty sourceWindow.title when windowTitle specified -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: matchInBounds,
          sourceWindow: win({
            app: "notepad.exe",
            title: "",
            processName: "notepad.exe",
          }),
        },
      }),
    ).toMatchObject({ ok: false, reason: "unverifiable_window_title" });

    // Mismatched sourceWindow.title -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: matchInBounds,
          sourceWindow: win({
            app: "notepad.exe",
            title: "Other Title",
            processName: "notepad.exe",
          }),
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    // Mismatched sourceWindow.app -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: matchInBounds,
          sourceWindow: win({
            app: "evil.exe",
            title: "Sign In",
            processName: "notepad.exe",
          }),
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    // titleMatch === "wildcard" -> fails closed on direct target and ref selector.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: {
          by: "selector",
          app: "notepad.exe",
          window: { title: "*", titleMatch: "wildcard" },
          path: [{ role: "Edit" }],
          platform: "uia",
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: {
            ...matchInBounds,
            selector: {
              by: "selector",
              app: "notepad.exe",
              window: { title: "Sign*", titleMatch: "wildcard" },
              path: [{ role: "Edit" }],
              platform: "uia",
            },
          },
          sourceWindow: liveOk.windows[0],
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    // Point target, window title mismatch, selector app/title mismatch -> fail closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "point", x: 10, y: 10 },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "window", app: "notepad.exe", title: "Other" },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: {
          by: "selector",
          app: "evil.exe",
          path: [{ role: "Edit" }],
          platform: "uia",
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: {
          by: "selector",
          app: "notepad.exe",
          window: { title: "Wrong Title" },
          path: [{ role: "Edit" }],
          platform: "uia",
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    // Missing focusedBounds on activeApp-only fallback -> fails closed (never skips bounds!).
    expect(
      verifyDesktopWindowBinding(
        { app: "notepad.exe", processName: "notepad.exe" },
        { activeApp: { name: "Notepad", bundleId: "notepad.exe" } },
        {
          os: "windows",
          target: { by: "ref", ref: "e1" },
          refProvenance: {
            match: matchInBounds,
            sourceWindow: liveOk.windows[0],
          },
        },
      ),
    ).toMatchObject({ ok: false, reason: "unverifiable_target" });

    // Element bounds outside focusedBounds -> fails closed.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: {
            ...matchInBounds,
            bounds: { x: 900, y: 10, w: 50, h: 20 },
          },
          sourceWindow: liveOk.windows[0],
        },
      }),
    ).toMatchObject({ ok: false, reason: "target_mismatch" });

    // Valid refProvenance with matching sourceWindow and contained bounds -> ok.
    expect(
      verifyDesktopWindowBinding(binding, liveOk, {
        os: "windows",
        target: { by: "ref", ref: "e1" },
        refProvenance: {
          match: matchInBounds,
          sourceWindow: liveOk.windows[0],
        },
      }),
    ).toMatchObject({ ok: true });
  }, 15_000);

  it("H2: suppresses capture provider-wide on desktop, keeps WS stream alive without 4503, rechecks post-encode/post-gap, and only releases on completing navigation/click", async () => {
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const png1 = solidPng(8, 8);
    const png2 = solidPng(16, 16);
    let shotN = 0;
    const desktopBackend: DeskBackend & DeskSafetyHooks = {
      kind: "x11",
      actions: ["screenshot", "click", "type", "key", "list_windows", "find"],
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async (action) => {
        if (action.type === "screenshot") {
          shotN += 1;
          return { ok: true, screenshotPng: shotN % 2 === 1 ? png1 : png2 };
        }
        return { ok: true };
      },
    };
    const browserBackend: DeskBackend = {
      kind: "browser",
      actions: ["screenshot", "secret_fill"],
      act: async (action) =>
        action.type === "screenshot"
          ? { ok: true, screenshotPng: png1 }
          : { ok: true },
    };
    h.providers.set("desk-x11", desktopBackend);
    h.providers.set("desk-browser", browserBackend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    cleanups.push(() => {
      manager.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    // 1. Desktop provider-wide suppression covers ALL deskIds/sessionKeys.
    manager.suppressCapture("desk-x11", "desk-a");
    expect(manager.isCaptureSuppressed("desk-x11", "desk-a")).toBe(true);
    expect(manager.isCaptureSuppressed("desk-x11", "desk-b")).toBe(true);
    const supCap = await manager.capture("desk-b", null, {
      provider: "desk-x11",
      timeoutMs: 1_000,
    });
    expect(supCap.ok).toBe(false);
    expect(supCap.error?.detail?.["reason"]).toBe("secret_capture_suppressed");
    // Recorder/picker screenshot inspect path is also suppressed provider-wide.
    const supInspect = await manager.inspect(
      "desk-x11",
      "desk-b",
      { type: "screenshot" },
      { timeoutMs: 1_000 },
    );
    expect(supInspect.ok).toBe(false);
    expect(supInspect.error?.detail?.["reason"]).toBe(
      "secret_capture_suppressed",
    );
    // Standalone DeskManager.act(screenshot) on another deskId is also suppressed.
    const supAct = await manager.act(
      {
        deskContractVersion: 3,
        deskId: "desk-b",
        fencingToken: "1",
        idempotencyKey: "sup-act-shot",
        timeoutMs: 1_000,
        action: { type: "screenshot" },
      },
      "desk-x11",
    );
    expect(supAct.ok).toBe(false);
    expect(supAct.error?.code).toBe("DESK_UNAVAILABLE");
    expect(supAct.error?.detail?.["reason"]).toBe("secret_capture_suppressed");
    manager.releaseCaptureSuppression("desk-x11", "desk-a");
    expect(manager.isCaptureSuppressed("desk-x11", "desk-b")).toBe(false);

    // Browser provider stays isolated per deskId.
    manager.suppressCapture("desk-browser", "tab-1");
    expect(manager.isCaptureSuppressed("desk-browser", "tab-1")).toBe(true);
    expect(manager.isCaptureSuppressed("desk-browser", "tab-2")).toBe(false);
    manager.releaseCaptureSuppression("desk-browser", "tab-1");

    // 2. WS DeskStreamSession: suppression for > maxCaptureFailures ticks MUST NOT close with 4503,
    // and post-encode suppression drops the frame before sendBinary.
    const wsSent: Uint8Array[] = [];
    const wsCloses: Array<{ code: number; reason: string }> = [];
    const socket: StreamSocket = {
      sendBinary: (data) => void wsSent.push(data),
      bufferedAmount: () => 0,
      close: (code, reason) => void wsCloses.push({ code, reason }),
    };
    let encodeCount = 0;
    const encodeHold = Promise.withResolvers<void>();
    const encodeStarted = Promise.withResolvers<void>();
    const wsSession = new DeskStreamSession(
      manager,
      socket,
      {
        deskId: "desk-ws",
        fencingToken: "1",
        mode: "view",
        holder: "RUN",
        provider: "desk-x11",
      },
      { frameIntervalMs: 100, maxCaptureFailures: 2, frameFormat: "jpeg" },
      undefined,
      async (png) => {
        encodeCount += 1;
        if (encodeCount === 1) {
          encodeStarted.resolve();
          await encodeHold.promise;
        }
        return png;
      },
    );
    wsSession.start();
    await encodeStarted.promise;
    // Engage suppression while encode() is in flight -> frame 1 must be dropped!
    manager.suppressCapture("desk-x11", "other-desk");
    encodeHold.resolve();
    // Let > maxCaptureFailures ticks run while suppressed (500ms > 2 * 100ms).
    await Bun.sleep(450);
    expect(wsSent).toHaveLength(0);
    expect(wsCloses).toEqual([]);
    expect(wsSession.isClosed).toBe(false);

    // Release suppression -> stream recovers and sends frames!
    manager.releaseCaptureSuppression("desk-x11", "other-desk");
    const wsDeadline = Date.now() + 2_000;
    while (wsSent.length === 0 && Date.now() < wsDeadline) {
      await Bun.sleep(20);
    }
    expect(wsSent.length).toBeGreaterThanOrEqual(1);
    expect(wsCloses).toEqual([]);
    wsSession.close(4410);

    // 3. DeskBridgeStreams: post-publishGapMs recheck drops frame when suppression engages during gap.
    const published: BridgeFrame[] = [];
    const consent = { holderKind: "steward" as const };
    const streams = new DeskBridgeStreams(manager, {
      sink: () => ({
        isConnected: () => true,
        connectionEpoch: () => 1,
        publishFrame: (frame) => {
          published.push(frame);
          return "sent";
        },
      }),
      encoder: async (png) => png,
      limits: {
        ...BRIDGE_STREAM_LIMITS,
        publishGapMs: 180,
        keyframeMs: 50,
      },
      liveView: () => ({ key: "session-1", apps: null, consent }),
      consentHolds: () => true,
      watchPersonInput: () => () => undefined,
    });
    cleanups.push(() => streams.stopAll("stopped"));
    await streams.start({
      streamId: "st-gap",
      sessionKey: "session-other",
      provider: "desk-x11",
      viewer: { holderKind: "person", holderRef: "u1" },
      maxFps: 5,
    });
    // Wait for frame 1 to publish, then let frame 2 enter publishGapMs and suppress mid-gap.
    const f1Deadline = Date.now() + 2_000;
    while (published.length < 1 && Date.now() < f1Deadline) {
      await Bun.sleep(10);
    }
    expect(published.length).toBe(1);
    // Suppress right after frame 1 publishes (so frame 2 is caught in publishGapMs or capture).
    manager.suppressCapture("desk-x11", "secret-job-desk");
    await Bun.sleep(350);
    expect(published.length).toBe(1);
    manager.releaseCaptureSuppression("desk-x11", "secret-job-desk");
    streams.stop({ streamId: "st-gap" });

    // 4. DeskRunner suppression lifecycle: stays active through `type` into another field and
    // through `click`'s STEP_STARTED/find, releasing only AFTER `click` completes (STEP_PASSED).
    const dataDirRun = tempDir();
    const hRun = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memRun = createMemoryDeskBackend();
    const suppressedDuring: Array<{ phase: string; suppressed: boolean }> = [];
    const wRun = win({
      app: "notepad.exe",
      title: "Untitled - Notepad",
      processName: "notepad.exe",
      focused: true,
    });
    const mgrRun = new DeskManager({ dataDir: dataDirRun });
    const runBackend: DeskBackend & DeskSafetyHooks = {
      kind: "x11",
      actions: memRun.actions,
      capabilities: () => memRun.capabilities!(),
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async (action, ctx) => {
        if (action.type === "list_windows")
          return { ok: true, windows: [wRun] };
        if (action.type === "type") {
          suppressedDuring.push({
            phase: `type:${action.text === "SecLifecycle!1" ? "secret" : "plain"}`,
            suppressed: mgrRun.isCaptureSuppressed("desk-life", "default"),
          });
          return { ok: true };
        }
        if (action.type === "find") {
          suppressedDuring.push({
            phase: "find",
            suppressed: mgrRun.isCaptureSuppressed("desk-life", "default"),
          });
          return memRun.act(action, ctx);
        }
        if (action.type === "click") {
          suppressedDuring.push({
            phase: "click",
            suppressed: mgrRun.isCaptureSuppressed("desk-life", "default"),
          });
          return { ok: true };
        }
        if (action.type === "focus_window") {
          suppressedDuring.push({
            phase: "focus_window",
            suppressed: mgrRun.isCaptureSuppressed("desk-life", "default"),
          });
          return { ok: true };
        }
        if (action.type === "screenshot") {
          suppressedDuring.push({
            phase: "screenshot",
            suppressed: mgrRun.isCaptureSuppressed("desk-life", "default"),
          });
          return { ok: true, screenshotPng: solidPng(8, 8) };
        }
        return memRun.act(action, ctx);
      },
    };
    hRun.providers.set("desk-life", runBackend);
    await mgrRun.init(hRun.host);
    const storeRun = new ConsentStore(dataDirRun);
    storeRun.enrolRobot("pool", null, false);
    const safetyRun = new DeskSafety({
      store: storeRun,
      manager: mgrRun,
      pollMs: 20,
    });
    safetyRun.start(hRun.host);
    const runEvents: DeskJobEventEnvelope[] = [];
    const runBridge: JobBridge = {
      publishJobEvent: (env) => {
        runEvents.push(env);
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async () => ({
        ok: true,
        value: new TextEncoder().encode("SecLifecycle!1"),
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
    };
    const runnerLife = new DeskRunner({
      manager: mgrRun,
      safety: safetyRun,
      bridge: () => runBridge,
    });
    const remoteLife = new DeskRemote(mgrRun, safetyRun, undefined, runnerLife);
    cleanups.push(() => {
      runnerLife.stop();
      safetyRun.stop();
      rmSync(dataDirRun, { recursive: true, force: true });
    });

    await remoteLife.run({
      deskContractVersion: 3,
      jobId: "job-life",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-life",
      subject: {
        subjectKind: "workflow",
        subjectRef: "creds-wf",
        subjectVersion: "1",
        displayName: "Creds",
        apps: [],
      },
      script: desktopScript([
        {
          id: "s-secret",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "connection:password",
        },
        {
          id: "s-plain-type",
          action: "type",
          target: uiaTarget(),
          text: "username",
          inputMethod: "hardware",
        },
        {
          id: "s-submit-click",
          action: "click",
          inputMethod: "hardware",
          target: {
            methods: [
              {
                kind: "uia",
                app: "notepad.exe",
                path: [
                  { role: "Window", name: "Untitled - Notepad" },
                  { role: "Button", name: "Save" },
                ],
              },
            ],
          },
        },
        {
          id: "s-after-click-shot",
          action: "screenshot",
        },
        {
          id: "s-focus-win",
          action: "focusWindow",
          app: "notepad.exe",
        },
        {
          id: "s-after-focus-shot",
          action: "screenshot",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "s-secret", ref: "sr_life_12345" }],
    });
    const lifeDeadline = Date.now() + 10_000;
    while (
      !runEvents.some((e) => e.event.kind === "finished") &&
      Date.now() < lifeDeadline
    ) {
      await Bun.sleep(15);
    }
    expect(
      runEvents.find((e) => e.event.kind === "finished")?.event,
    ).toMatchObject({ status: "succeeded" });
    // Secret type, follow-up plain type, click, AND focusWindow execution MUST ALL be suppressed!
    expect(
      suppressedDuring.find((x) => x.phase === "type:secret")?.suppressed,
    ).toBe(true);
    expect(
      suppressedDuring.find((x) => x.phase === "type:plain")?.suppressed,
    ).toBe(true);
    expect(suppressedDuring.find((x) => x.phase === "click")?.suppressed).toBe(
      true,
    );
    expect(
      suppressedDuring.find((x) => x.phase === "focus_window")?.suppressed,
    ).toBe(true);
    // Every `find` (for secret, plain type, and click) ran while suppressed!
    const findEntries = suppressedDuring.filter((x) => x.phase === "find");
    expect(findEntries.length).toBeGreaterThanOrEqual(3);
    expect(findEntries.every((x) => x.suppressed)).toBe(true);
    // Screenshot after `click` was suppressed (never hit backend); only the screenshot
    // AFTER `focusWindow` completed ran with suppression released!
    const shotEntries = suppressedDuring.filter(
      (x) => x.phase === "screenshot",
    );
    expect(shotEntries).toEqual([{ phase: "screenshot", suppressed: false }]);
  }, 15_000);

  it("M6: RecordingMask.label() scrubs match.name and selector.path[*].name and retains post-job scrubber while recorder flushes", async () => {
    const scrubber = new SecretScrubber();
    scrubber.registerSecret("SecretLabel!88");
    scrubber.registerSecret("E");
    const mask = new RecordingMask(scrubber);
    const cleaned = mask.match({
      ref: "e1",
      role: "Edit",
      name: "Account SecretLabel!88",
      enabled: true,
      visible: true,
      bounds: { x: 0, y: 0, w: 50, h: 20 },
      selector: {
        by: "selector",
        platform: "uia",
        app: "notepad.exe",
        path: [
          { role: "Window", name: "Title SecretLabel!88" },
          { role: "Edit", name: "HELLO" },
        ],
      },
    });
    expect(cleaned.name).not.toContain("SecretLabel!88");
    expect(cleaned.name).toContain(SECRET_REDACTED);
    expect(cleaned.selector?.path[0]?.name).not.toContain("SecretLabel!88");
    expect(cleaned.selector?.path[0]?.name).toContain(SECRET_REDACTED);
    // 1-char secret "E" does not corrupt [REDACTED] marker.
    expect(cleaned.selector?.path[1]?.name).toBe(`H${SECRET_REDACTED}LLO`);

    // End-to-end post-job scrubber retention while DeskRecorder has pending events to flush.
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    const recordListeners = new Set<(input: DeskRecordInput) => void>();
    const currentWin = win({
      app: "notepad.exe",
      title: "Untitled - Notepad",
      processName: "notepad.exe",
      focused: true,
    });
    const backend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      showRecording: () => undefined,
      onRecordInput: (listener) => {
        recordListeners.add(listener);
        return () => void recordListeners.delete(listener);
      },
      act: async (action, ctx) => {
        if (action.type === "list_windows") {
          return { ok: true, windows: [currentWin] };
        }
        if (action.type === "type") return { ok: true };
        return memory.act(action, ctx);
      },
    };
    h.providers.set("desk-rec", backend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    const recorded: RecordEnvelope[] = [];
    const jobEvents: DeskJobEventEnvelope[] = [];
    let activeScrubber: () =>
      { scrubText(text: string): string } | undefined = () => undefined;
    let onIdle: () => void = () => undefined;
    const recorder = new DeskRecorder({
      manager,
      safety,
      bridge: () => ({
        publishRecordEvent: (env) => {
          recorded.push(env);
          return "sent";
        },
      }),
      limits: { textIdleMs: 60_000 },
      scrubber: () => activeScrubber(),
      onIdle: () => onIdle(),
    });
    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => ({
        publishJobEvent: (env) => {
          jobEvents.push(env);
          return "sent";
        },
        connectionEpoch: () => 1,
        contactAgeMs: () => 0,
        redeemSecret: async () => ({
          ok: true,
          value: new TextEncoder().encode("PostJobCanary#77"),
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        }),
      }),
      isRecorderActive: () => recorder.isActive(),
    });
    activeScrubber = () => runner.activeScrubber();
    onIdle = () => runner.clearRetainedScrubbers();
    const remote = new DeskRemote(manager, safety, undefined, runner, recorder);
    cleanups.push(() => {
      recorder.stopAll();
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    const subject = {
      subjectKind: "workflow" as const,
      subjectRef: "creds-wf",
      subjectVersion: "1",
      displayName: "Creds",
      apps: [],
    };
    const recStart = await recorder.start({
      deskContractVersion: 3,
      recordingId: "rec-post-job",
      deskId: "default",
      provider: "desk-rec",
      subject,
    });
    expect(recStart).toMatchObject({ ok: true });

    // Run a secret job to completion while the recording is active.
    await remote.run({
      deskContractVersion: 3,
      jobId: "job-rec-scrub",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-rec-scrub",
      subject,
      script: desktopScript([
        {
          id: "fill-rec",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "connection:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "fill-rec", ref: "sr_rec_scrub_1" }],
    });
    const finDeadline = Date.now() + 8_000;
    while (
      !jobEvents.some((e) => e.event.kind === "finished") &&
      Date.now() < finDeadline
    ) {
      await Bun.sleep(10);
    }
    expect(runner.current()).toBeNull();
    // Retained scrubber is STILL active while the recording is running!
    expect(runner.activeScrubber()).toBeDefined();

    // Emit buffered plain text containing the just-finished job's secret, then stop recorder to flush.
    for (const listener of recordListeners) {
      listener({ kind: "text", text: "echo PostJobCanary#77", secret: false });
    }
    await Bun.sleep(50);
    await recorder.stop({
      deskContractVersion: 3,
      recordingId: "rec-post-job",
      subject,
    });
    expect(JSON.stringify(recorded)).not.toContain("PostJobCanary#77");
    expect(JSON.stringify(recorded)).toContain(SECRET_REDACTED);
    // Once recorder stopped (idle), retained scrubbers are cleared.
    expect(runner.activeScrubber()).toBeUndefined();
  }, 15_000);

  it("M3/M7/L8: scrubs DeskSafety refusal logs, handles 1-2 char & overflow scrubbing, rejects narrowed app scope on runInput, and zeroes buffers on validation failure", async () => {
    // 1. 1-2 char secret scrubbing, overflow (>4096 patterns), circular/deep/Error/event scrubbing.
    const shortScrubber = new SecretScrubber();
    shortScrubber.registerSecret("ab");
    shortScrubber.registerSecret("x");
    shortScrubber.registerRef("sr_short_ref");
    expect(shortScrubber.scrubText("value ab and x and sr_short_ref")).toBe(
      `value ${SECRET_REDACTED} and ${SECRET_REDACTED} and ${SECRET_REDACTED}`,
    );
    const circular: Record<string, unknown> = { err: new Error("ab boom") };
    circular["self"] = circular;
    const scrubbedCirc = shortScrubber.scrubUnknown(circular);
    expect(scrubbedCirc["err"]).toBe(`${SECRET_REDACTED} boom`);
    expect(scrubbedCirc["self"]).toBe(SECRET_REDACTED);
    // Deep nesting (>32 levels) fails closed to SECRET_REDACTED.
    let deep: Record<string, unknown> = { leaf: "ok" };
    for (let i = 0; i < 36; i += 1) deep = { child: deep };
    const scrubbedDeep = shortScrubber.scrubUnknown(deep);
    expect(JSON.stringify(scrubbedDeep)).toContain(SECRET_REDACTED);
    // scrubEvent covers step_warning and screenshot events.
    expect(
      shortScrubber.scrubEvent({
        kind: "step_warning",
        stepId: "s1",
        code: "WARN",
        message: "warn ab",
      }),
    ).toMatchObject({ message: `warn ${SECRET_REDACTED}` });
    expect(
      shortScrubber.scrubEvent({
        kind: "screenshot",
        stepId: "s-ab",
        reason: "step",
        mime: "image/jpeg",
        dataBase64: "AA==",
      }),
    ).toMatchObject({ stepId: `s-${SECRET_REDACTED}` });
    shortScrubber.clear();
    expect(shortScrubber.scrubText("ab")).toBe("ab");

    // Overflow (>4096 patterns) fails closed by redacting ALL non-empty text.
    const overflowScrubber = new SecretScrubber();
    for (let i = 0; i < 4_200; i += 1) {
      overflowScrubber.registerRef(`ref_item_${String(i).padStart(5, "0")}`);
    }
    expect(overflowScrubber.scrubText("any arbitrary string")).toBe(
      SECRET_REDACTED,
    );
    expect(
      overflowScrubber.scrubUnknown<Record<string, unknown>>({ a: "plain" }),
    ).toEqual({
      [SECRET_REDACTED]: SECRET_REDACTED,
    });

    // 2. DeskSafety provider refusal log & audit scrubbing + narrowApps fail-closed.
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const logs: string[] = [];
    const logger = new BoundLogger(
      {
        debug: (...args: unknown[]) =>
          void logs.push(args.map(String).join(" ")),
        info: (...args: unknown[]) =>
          void logs.push(args.map(String).join(" ")),
        warn: (...args: unknown[]) =>
          void logs.push(args.map(String).join(" ")),
        error: (...args: unknown[]) =>
          void logs.push(args.map(String).join(" ")),
      },
      "desk",
    );
    let enforcesScope = true;
    const refusalBackend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: ["type", "screenshot"],
      get enforcesAppScope() {
        return enforcesScope;
      },
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async () => ({
        ok: false,
        error: {
          code: "LOCAL_CONSENT_OFF",
          message: "app 'EvilLeakSecret!99' is not on the allow list",
        },
      }),
    };
    h.providers.set("desk-refuse", refusalBackend);
    const manager = new DeskManager({ dataDir, logger });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", ["notepad.exe"], false);
    const safety = new DeskSafety({ store, manager, logger, pollMs: 20 });
    safety.start(h.host);
    cleanups.push(() => {
      safety.stop();
      manager.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    const jobCtx = {
      request: { jobId: "j-refuse", deskId: "default" },
      fencingToken: () => "10",
      fenced: () => false,
      secretRef: () => undefined,
      act: async (action: DeskAction) => {
        const res = await manager.act(
          {
            deskId: "default",
            fencingToken: "10",
            idempotencyKey: `k-${Math.random()}`,
            timeoutMs: 2_000,
            action,
          },
          "desk-refuse",
          { appScope: { apps: ["notepad.exe"] } },
        );
        return res;
      },
    } as unknown as Parameters<DeskSafety["runInJob"]>[2];
    const req = {
      kind: "workflow" as const,
      ref: "wf-refuse",
      version: "1",
      name: "WF",
      apps: ["notepad.exe"],
    };
    const safetyScrubber = new SecretScrubber();
    safetyScrubber.registerSecret("EvilLeakSecret!99");
    await safety.runInJob(
      req,
      "desk-refuse",
      jobCtx,
      { type: "type", text: "hi" },
      { stepId: "s1", timeoutMs: 2_000 },
      new AbortController().signal,
      () => undefined,
      {
        narrowApps: ["notepad.exe"],
        scrubText: (text) => safetyScrubber.scrubText(text),
      },
    );
    expect(JSON.stringify(logs)).not.toContain("EvilLeakSecret!99");
    expect(JSON.stringify(h.audit)).not.toContain("EvilLeakSecret!99");
    expect(JSON.stringify(logs)).toContain(SECRET_REDACTED);

    // narrowApps with empty intersection fails closed with LOCAL_CONSENT_OFF.
    const emptyNarrow = await safety.runInJob(
      req,
      "desk-refuse",
      jobCtx,
      { type: "type", text: "hi" },
      { stepId: "s1", timeoutMs: 2_000 },
      new AbortController().signal,
      () => undefined,
      { narrowApps: ["other-app.exe"] },
    );
    expect(emptyNarrow).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });

    // narrowApps on provider without enforcesAppScope fails closed with DESK_OFFLINE.
    enforcesScope = false;
    const noScopeNarrow = await safety.runInJob(
      req,
      "desk-refuse",
      jobCtx,
      { type: "type", text: "hi" },
      { stepId: "s1", timeoutMs: 2_000 },
      new AbortController().signal,
      () => undefined,
      { narrowApps: ["notepad.exe"] },
    );
    expect(noScopeNarrow).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
    enforcesScope = true;

    // 3. Narrowed app scope & switched session key reject immediately on runInput() without waiting for frameOnce.
    const dataDirStr = tempDir();
    const hStr = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const seenInputScopes: Array<readonly string[] | undefined> = [];
    const streamBackend: DeskBackend & DeskSafetyHooks = {
      kind: "x11",
      actions: ["screenshot", "click", "type", "key"],
      enforcesAppScope: true,
      act: async (action, ctx) => {
        if (action.type === "screenshot") {
          return { ok: true, screenshotPng: solidPng(16, 16) };
        }
        seenInputScopes.push((ctx as DeskAppScopedContext).appScope?.apps);
        return { ok: true };
      },
    };
    hStr.providers.set("desk-x11", streamBackend);
    const mgrStr = new DeskManager({ dataDir: dataDirStr });
    await mgrStr.init(hStr.host);
    let currentKey = "session-1";
    let currentApps: readonly string[] | null = ["Notes", "Mail"];
    const streamConsent = { holderKind: "steward" as const };
    const streams = new DeskBridgeStreams(mgrStr, {
      sink: () => ({
        isConnected: () => true,
        connectionEpoch: () => 1,
        publishFrame: () => "sent",
      }),
      encoder: async (png) => png,
      limits: {
        ...BRIDGE_STREAM_LIMITS,
        publishGapMs: 1,
        keyframeMs: 60_000,
      },
      liveView: () => ({
        key: currentKey,
        apps: currentApps,
        consent: streamConsent,
      }),
      consentHolds: () => true,
      watchPersonInput: () => () => undefined,
    });
    cleanups.push(() => {
      streams.stopAll("stopped");
      mgrStr.stop();
      rmSync(dataDirStr, { recursive: true, force: true });
    });

    await mgrStr.raiseFence("sess-1", "10", "desk-x11");
    await streams.start({
      streamId: "st-narrow-1",
      sessionKey: "sess-1",
      provider: "desk-x11",
      viewer: { holderKind: "person", holderRef: "u1" },
      maxFps: 1,
    });
    await Bun.sleep(50);
    // Input under matching scope forwards stream.appScope to provider.
    await expect(
      streams.input(
        {
          streamId: "st-narrow-1",
          sessionKey: "sess-1",
          fencingToken: "10",
          events: [{ kind: "text", text: "z" }],
        },
        { signal: new AbortController().signal },
      ),
    ).resolves.toMatchObject({ ok: true, applied: 1 });
    expect(seenInputScopes).toEqual([["Notes", "Mail"]]);
    // Narrow app scope -> runInput rejects immediately with LOCAL_CONSENT_OFF!
    currentApps = ["Notes"];
    await expect(
      streams.input(
        {
          streamId: "st-narrow-1",
          sessionKey: "sess-1",
          fencingToken: "10",
          events: [{ kind: "text", text: "a" }],
        },
        { signal: new AbortController().signal },
      ),
    ).rejects.toMatchObject({ code: "LOCAL_CONSENT_OFF" });
    expect(streams.size).toBe(0);

    // Switch session key -> runInput rejects immediately with STREAM_CLOSED!
    currentApps = ["Notes"];
    await streams.start({
      streamId: "st-narrow-2",
      sessionKey: "sess-1",
      provider: "desk-x11",
      viewer: { holderKind: "person", holderRef: "u1" },
      maxFps: 1,
    });
    await Bun.sleep(50);
    currentKey = "session-2";
    await expect(
      streams.input(
        {
          streamId: "st-narrow-2",
          sessionKey: "sess-1",
          fencingToken: "10",
          events: [{ kind: "text", text: "a" }],
        },
        { signal: new AbortController().signal },
      ),
    ).rejects.toMatchObject({ code: "STREAM_CLOSED" });
    expect(streams.size).toBe(0);

    // Controller change during DeskManager.input() async preflight (refreshSafety)
    // is caught by `admit` BEFORE backend dispatch!
    currentKey = "session-3";
    currentApps = ["Notes"];
    await streams.start({
      streamId: "st-preflight-race",
      sessionKey: "sess-1",
      provider: "desk-x11",
      viewer: { holderKind: "person", holderRef: "u1" },
      maxFps: 1,
    });
    await Bun.sleep(50);
    const beforePreflightInputs = seenInputScopes.length;
    const origGetConfig = hStr.host.getConfig!;
    let flipOnNextConfig = true;
    hStr.host.getConfig = async (key: string) => {
      if (flipOnNextConfig && key === DESK_CONFIG.remoteControl) {
        flipOnNextConfig = false;
        currentKey = "session-4";
      }
      return origGetConfig(key);
    };
    await expect(
      streams.input(
        {
          streamId: "st-preflight-race",
          sessionKey: "sess-1",
          fencingToken: "10",
          events: [{ kind: "text", text: "b" }],
        },
        { signal: new AbortController().signal },
      ),
    ).rejects.toMatchObject({ code: "STREAM_CLOSED" });
    hStr.host.getConfig = origGetConfig;
    expect(seenInputScopes.length).toBe(beforePreflightInputs);
    expect(streams.size).toBe(0);

    // 4. L8: buffer zeroing on validation failure + JobSecretResolver edge cases.
    const makeL8 = (
      redeem: () => Promise<
        DeskSecretRedeemResponse | string | Uint8Array | null
      >,
      opts: {
        epoch?: () => number;
        fenced?: () => boolean;
        activeStep?: () => string;
        noBridge?: boolean;
      } = {},
    ) => {
      const scrubber = new SecretScrubber();
      const bridge: JobBridge = {
        publishJobEvent: () => "sent",
        connectionEpoch: opts.epoch ?? (() => 1),
        contactAgeMs: () => 0,
        redeemSecret: redeem,
      };
      const outbox = new JobOutbox("job-l8", {
        bridge: () => bridge,
      });
      outbox.push({
        kind: "step_started",
        stepId: "s1",
        stepPath: "0",
        action: "typeSecret",
        at: "t",
      });
      const resolver = new JobSecretResolver({
        jobId: "job-l8",
        deskId: "default",
        bridge: () => (opts.noBridge ? null : bridge),
        events: outbox,
        activeStepId: opts.activeStep ?? (() => "s1"),
        authorizedRef: (id) => (id === "s1" ? "sr_l8" : undefined),
        isFenced: opts.fenced ?? (() => false),
        deadlineMs: Date.now() + 60_000,
        scrubber,
      });
      cleanups.push(() => {
        resolver.dispose();
        outbox.close();
      });
      return { resolver, outbox };
    };

    // Oversized Uint8Array source buffer MUST be zeroed on failure.
    const bigBuf = new Uint8Array(MAX_SECRET_BYTES + 10).fill(0x41);
    const c1 = makeL8(async () => ({ ok: true, value: bigBuf }));
    expect(
      await c1.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "secret_too_large",
    });
    expect([...bigBuf].every((b) => b === 0)).toBe(true);

    // Invalid expiresAtMs zeroes source Uint8Array.
    const badExpBuf = new TextEncoder().encode("MustZeroBadExpiry!");
    const c2 = makeL8(async () => ({
      ok: true,
      value: badExpBuf,
      expiresAtMs: -1,
    }));
    expect(
      await c2.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "expired",
    });
    expect([...badExpBuf].every((b) => b === 0)).toBe(true);

    // Invalid expectedWindow zeroes source Uint8Array.
    const badWinBuf = new TextEncoder().encode("MustZeroBadWindow!");
    const c3 = makeL8(async () => ({
      ok: true,
      value: badWinBuf,
      expectedWindow: { app: "", processName: "notepad.exe" },
    }));
    expect(
      await c3.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "invalid_window_binding",
    });
    expect([...badWinBuf].every((b) => b === 0)).toBe(true);

    // Raw Uint8Array response failing size check is zeroed.
    const rawBigBuf = new Uint8Array(MAX_SECRET_BYTES + 2).fill(0x42);
    const c4 = makeL8(async () => rawBigBuf);
    expect(
      await c4.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "secret_too_large",
    });
    expect([...rawBigBuf].every((b) => b === 0)).toBe(true);

    // Raw valid string response succeeds; bridge throw fails closed; no_bridge fails closed;
    // fenced/aborted after redeem zeroes bytes.
    const c5 = makeL8(async () => "PlainStringSecret!");
    const r5 = await c5.resolver.redeem({ ref: "sr_l8", stepId: "s1" });
    expect(r5.ok).toBe(true);
    if (r5.ok) r5.zero();

    const c6 = makeL8(async () => {
      throw new Error("bridge down");
    });
    expect(
      await c6.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "redeem_failed",
    });

    const c7 = makeL8(async () => "x", { noBridge: true });
    expect(
      await c7.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "no_bridge",
    });

    const fencedDuringBuf = new TextEncoder().encode("ZeroWhenFenced!");
    let fencedFlag = false;
    const c8 = makeL8(
      async () => {
        fencedFlag = true;
        return { ok: true, value: fencedDuringBuf };
      },
      { fenced: () => fencedFlag },
    );
    expect(
      await c8.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "fenced",
    });
    expect([...fencedDuringBuf].every((b) => b === 0)).toBe(true);

    // Connection epoch changed after waitStepStartedFlushed -> connection_changed.
    const c9Scrubber = new SecretScrubber();
    const c9Bridge: JobBridge = {
      publishJobEvent: () => "sent",
      connectionEpoch: () => 2,
      contactAgeMs: () => 0,
      redeemSecret: async () => "x",
    };
    const c9Resolver = new JobSecretResolver({
      jobId: "job-l8-epoch",
      deskId: "default",
      bridge: () => c9Bridge,
      events: {
        waitStepStartedFlushed: async () => ({ flushed: true, epoch: 1 }),
      },
      activeStepId: () => "s1",
      authorizedRef: (id) => (id === "s1" ? "sr_l8" : undefined),
      isFenced: () => false,
      deadlineMs: Date.now() + 60_000,
      scrubber: c9Scrubber,
    });
    cleanups.push(() => c9Resolver.dispose());
    expect(
      await c9Resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "connection_changed",
    });

    // Invalid ok status & missing value on response object.
    const c10 = makeL8(
      async () =>
        ({ ok: "weird", value: "abc" }) as unknown as DeskSecretRedeemResponse,
    );
    expect(
      await c10.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "redeem_refused",
    });
    const c11 = makeL8(async () => ({ ok: true }));
    expect(
      await c11.resolver.redeem({ ref: "sr_l8", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      reason: "empty_secret",
    });
  }, 15_000);

  it("H1: refuses unscoped find refs for desktop typeSecret when sourceTarget and match.selector lack explicit app/window binding", async () => {
    const dataDir = tempDir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const memory = createMemoryDeskBackend();
    const typed: string[] = [];
    const currentWin = win({
      app: "notepad.exe",
      title: "Untitled - Notepad",
      processName: "notepad.exe",
      focused: true,
    });
    const backend: DeskBackend & DeskSafetyHooks = {
      kind: "windows",
      actions: memory.actions,
      capabilities: () => memory.capabilities!(),
      enforcesAppScope: true,
      activeApp: async () => ({ name: "Notepad", bundleId: "notepad.exe" }),
      act: async (action, ctx) => {
        if (action.type === "list_windows") {
          return { ok: true, windows: [currentWin] };
        }
        if (action.type === "find") {
          // Return an unscoped match (no selector app/window).
          return {
            ok: true,
            matches: [
              {
                ref: "n-unscoped",
                role: "Edit",
                name: "Text editor",
                enabled: true,
                visible: true,
                bounds: { x: 10, y: 50, w: 200, h: 30 },
              },
            ],
          };
        }
        if (action.type === "type") {
          typed.push(action.text);
          return { ok: true };
        }
        return memory.act(action, ctx);
      },
    };
    h.providers.set("desk-unscoped", backend);
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(h.host);

    const events: DeskJobEventEnvelope[] = [];
    const bridge: JobBridge = {
      publishJobEvent: (env) => {
        events.push(env);
        return "sent";
      },
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async () => ({
        ok: true,
        value: new TextEncoder().encode("UnscopedMustNotType!1"),
        expectedWindow: {
          app: "notepad.exe",
          processName: "notepad.exe",
          windowTitle: "Untitled - Notepad",
        },
      }),
    };
    const runner = new DeskRunner({ manager, safety, bridge: () => bridge });
    const remote = new DeskRemote(manager, safety, undefined, runner);
    cleanups.push(() => {
      runner.stop();
      safety.stop();
      rmSync(dataDir, { recursive: true, force: true });
    });

    await remote.run({
      deskContractVersion: 3,
      jobId: "job-unscoped-find",
      deskId: "default",
      fencingToken: "10",
      idempotencyKey: "idem-unscoped-find",
      subject: {
        subjectKind: "workflow",
        subjectRef: "creds-wf",
        subjectVersion: "1",
        displayName: "Creds",
        apps: [],
      },
      script: desktopScript([
        {
          id: "fill-unscoped",
          action: "typeSecret",
          target: {
            methods: [
              {
                kind: "uia",
                // Intentionally omits `app` and `window`!
                path: [{ role: "Edit", name: "Text editor" }],
              },
            ],
          },
          secretRef: "connection:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 15_000,
      secretRefs: [{ stepId: "fill-unscoped", ref: "sr_unscoped_123" }],
    });

    const deadline = Date.now() + 8_000;
    while (
      !events.some((e) => e.event.kind === "finished") &&
      Date.now() < deadline
    ) {
      await Bun.sleep(10);
    }
    const fin = events.find((e) => e.event.kind === "finished")?.event;
    expect(fin).toMatchObject({
      kind: "finished",
      status: "failed",
      error: { code: "SECRET_UNAVAILABLE" },
    });
    expect(typed).toEqual([]);
  }, 15_000);
});
