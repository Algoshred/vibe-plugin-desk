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

import { ConsentStore } from "../consent.js";
import {
  DESK_CONFIG,
  type DeskAppInfo,
  DeskManager,
  type DeskSafetyHooks,
} from "../manager.js";
import { RecordingMask } from "../record-mask.js";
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
  parseDesktopWindowBinding,
  SECRET_REDACTED,
  SecretScrubber,
  verifyDesktopWindowBinding,
  withSecretBytes,
  zeroBuffer,
} from "../secret.js";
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
