import { afterAll, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";

import type {
  DeskBackend,
  DeskProviderCapabilities,
  DeskSession,
} from "@vibecontrols/plugin-sdk/desk";

import { ConsentStore } from "../consent.js";
import { createPlugin } from "../index.js";
import {
  DESK_CONFIG,
  DESK_TERMINAL_PLUGIN_NAME,
  DESK_TERMINAL_PROVIDER_TYPE,
  DeskManager,
  sanitizeMissingPermissions,
  sanitizeScreenSize,
} from "../manager.js";
import { DeskRemote } from "../remote.js";
import { createDeskRoutes } from "../routes.js";
import { DeskSafety } from "../safety.js";
import {
  DESK_VISION_PLUGIN_NAME,
  DESK_VISION_PROVIDER_TYPE,
  type DeskVisionProvider,
} from "../vision.js";
import { fakeBackend, fakeHost, tempDir } from "./helpers.js";

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function createVisionMock(
  ocrVersion: string | null = "5.3.4",
  onWrap?: () => void,
): DeskVisionProvider {
  return {
    kind: "vision",
    deskContractVersion: 3,
    ocrVersion,
    wrap(backend, opts) {
      onWrap?.();
      const hasCaptureCheck = typeof opts?.captureCheck === "function";
      return {
        kind: backend.kind,
        actions: [...backend.actions],
        capabilities(): DeskProviderCapabilities {
          const base = backend.capabilities?.() ?? {
            actions: [...backend.actions],
            targetKinds: ["ref", "point", "window"],
            selectorPlatforms: [],
          };
          return {
            ...base,
            targetKinds: hasCaptureCheck
              ? [
                  ...new Set([
                    ...base.targetKinds,
                    "image" as const,
                    ...(ocrVersion ? (["text"] as const) : []),
                  ]),
                ]
              : [...base.targetKinds],
          };
        },
        act: (action, context) => backend.act(action, context),
      };
    },
  };
}

function createTerminalMock() {
  return {
    capabilities: () => ({
      deskContractVersion: 3,
      actions: ["terminal.connect", "terminal.read"],
      targetKinds: ["terminal"],
      terminalProtocols: ["tn5250", "ssh", "telnet"],
    }),
    act: async () => ({ ok: true }),
  };
}

function createDesktopProvider(
  kind: "x11" | "windows" | "macos" | "browser",
  extras: {
    enforcesAppScope?: boolean;
    selectorPlatforms?: Array<"uia" | "ax" | "atspi" | "css">;
    sessions?: () => Promise<DeskSession[]>;
    permissions?: (signal?: AbortSignal) => Promise<unknown>;
    health?: (signal?: AbortSignal) => Promise<unknown>;
  } = {},
): DeskBackend {
  const { backend } = fakeBackend(kind);
  const selectorPlatforms =
    extras.selectorPlatforms ??
    (kind === "windows"
      ? ["uia"]
      : kind === "macos"
        ? ["ax"]
        : kind === "x11"
          ? ["atspi"]
          : ["css"]);
  return Object.assign(backend, {
    enforcesAppScope: extras.enforcesAppScope ?? kind !== "browser",
    capabilities: (): DeskProviderCapabilities => ({
      actions: [...backend.actions],
      targetKinds: ["ref", "point", "window", "selector"],
      selectorPlatforms,
    }),
    ...(extras.sessions ? { sessions: extras.sessions } : {}),
    ...(extras.permissions ? { permissions: extras.permissions } : {}),
    ...(extras.health ? { health: extras.health } : {}),
  });
}

async function setupPlugin(config: Record<string, string> = {}) {
  const dataDir = tempDir();
  dirs.push(dataDir);
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on", ...config });
  const plugin = createPlugin({ name: "default", dataDir });
  await plugin.onServerStart?.(undefined, h.host);
  const manager = h.services.get("desk/manager") as DeskManager;
  const remote = h.services.get("desk/remote") as DeskRemote;
  const routes = plugin.createRoutes?.() as {
    handle(request: Request): Promise<Response>;
  };
  return {
    ...h,
    dataDir,
    plugin,
    manager,
    remote,
    routes,
    stop: () => plugin.onServerStop?.({ reason: "shutdown" }),
  };
}

describe("desk.health provider names and readiness facts (BOFF-16845)", () => {
  it("keeps numeric providers on v2 / HTTP health while returning providerNames and v3 string[] providers", async () => {
    const t = await setupPlugin();
    try {
      expect(await t.manager.health()).toEqual({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        providers: 0,
        providerNames: [],
        providerCount: 0,
      });
      const v2 = await t.remote.health();
      expect(v2).toMatchObject({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        providers: 0,
        providerNames: [],
        providerCount: 0,
      });
      const v3 = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(v3).toMatchObject({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        deskContractVersion: 3,
        providers: [],
        providerNames: [],
        providerCount: 0,
        capabilities: null,
        targetKinds: [],
        sessions: [],
        missingPermissions: [],
        permissions: { missing: [] },
        screenSize: null,
      });
    } finally {
      await t.stop();
    }
  });

  it("includes active desktop provider, desk-vision when eligible, and desk-terminal without invoking vision.wrap() during manager.health()", async () => {
    const t = await setupPlugin();
    try {
      let wrapCalls = 0;
      const x11 = createDesktopProvider("x11", {
        sessions: async () => [
          {
            sessionKey: "default",
            kind: "x11",
            display: ":1",
            interactive: true,
            locked: false,
            width: 1280,
            height: 800,
            scale: 1,
            busy: null,
            missingPermissions: [],
          },
        ],
      });
      t.host.serviceRegistry?.registerProvider?.("desk", x11, "desk-x11");

      const beforeVision = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(beforeVision).toMatchObject({
        deskContractVersion: 3,
        providers: ["desk-x11"],
        providerNames: ["desk-x11"],
        providerCount: 1,
        missingPermissions: [],
        permissions: { missing: [] },
        screenSize: { width: 1280, height: 800, scale: 1 },
      });
      expect(beforeVision["targetKinds"]).not.toContain("image");
      expect(beforeVision["targetKinds"]).not.toContain("text");

      t.host.serviceRegistry?.registerProvider?.(
        DESK_VISION_PROVIDER_TYPE,
        createVisionMock("5.3.4", () => {
          wrapCalls += 1;
        }),
        DESK_VISION_PLUGIN_NAME,
      );
      t.host.serviceRegistry?.registerProvider?.(
        DESK_TERMINAL_PROVIDER_TYPE,
        createTerminalMock(),
        DESK_TERMINAL_PLUGIN_NAME,
      );

      // manager.health() and v2 desk.health() are strictly read-only and MUST
      // NOT initialize vision wrappers as a side effect.
      const mgrHealth = await t.manager.health();
      expect(mgrHealth).toEqual({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        providers: 1,
        providerNames: ["desk-x11", "desk-vision", "desk-terminal"],
        providerCount: 3,
      });
      expect(wrapCalls).toBe(0);

      // Local HTTP /health keeps numeric `providers` plus additive `providerNames` & `providerCount`.
      const res = await t.routes.handle(new Request("http://localhost/health"));
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        providers: 1,
        providerNames: ["desk-x11", "desk-vision", "desk-terminal"],
        providerCount: 3,
      });
      expect(wrapCalls).toBe(0);

      // v3 desk.health returns providers: string[] and full capabilities (incl. image/text).
      const withAll = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(withAll).toMatchObject({
        deskContractVersion: 3,
        providers: ["desk-x11", "desk-vision", "desk-terminal"],
        providerNames: ["desk-x11", "desk-vision", "desk-terminal"],
        providerCount: 3,
        missingPermissions: [],
        permissions: { missing: [] },
        screenSize: { width: 1280, height: 800, scale: 1 },
      });
      expect(withAll["targetKinds"]).toContain("image");
      expect(withAll["targetKinds"]).toContain("text");

      // Unregistering desk-vision removes it dynamically.
      t.byType.get(DESK_VISION_PROVIDER_TYPE)?.delete(DESK_VISION_PLUGIN_NAME);
      const afterRemove = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(afterRemove["providers"]).toEqual(["desk-x11", "desk-terminal"]);
      expect(afterRemove["providerNames"]).toEqual([
        "desk-x11",
        "desk-terminal",
      ]);
      expect(afterRemove["providerCount"]).toBe(2);
    } finally {
      await t.stop();
    }
  });

  it("includes desk-vision for eligible Windows and macOS providers, excludes browser, and excludes known-broken vision wrappers", async () => {
    const t = await setupPlugin();
    try {
      t.host.serviceRegistry?.registerProvider?.(
        DESK_VISION_PROVIDER_TYPE,
        createVisionMock("5.3.4"),
        DESK_VISION_PLUGIN_NAME,
      );

      // Browser is ineligible for DR10 masked vision capture.
      t.host.serviceRegistry?.registerProvider?.(
        "desk",
        createDesktopProvider("browser"),
        "desk-browser",
      );
      expect((await t.manager.health()).providerNames).toEqual([
        "desk-browser",
      ]);

      // Windows with enforcesAppScope + capabilities activates desk-vision.
      t.providers.clear();
      t.host.serviceRegistry?.registerProvider?.(
        "desk",
        createDesktopProvider("windows", { enforcesAppScope: true }),
        "desk-windows",
      );
      expect((await t.manager.health()).providerNames).toEqual([
        "desk-windows",
        "desk-vision",
      ]);

      // macOS with enforcesAppScope + capabilities activates desk-vision.
      t.providers.clear();
      t.host.serviceRegistry?.registerProvider?.(
        "desk",
        createDesktopProvider("macos", { enforcesAppScope: true }),
        "desk-macos",
      );
      expect((await t.manager.health()).providerNames).toEqual([
        "desk-macos",
        "desk-vision",
      ]);

      // Broken desk-vision wrapper recorded on first wrap attempt is excluded thereafter.
      t.host.serviceRegistry?.registerProvider?.(
        DESK_VISION_PROVIDER_TYPE,
        {
          kind: "vision",
          deskContractVersion: 3,
          ocrVersion: null,
          wrap() {
            throw new Error("vision init failed");
          },
        } satisfies DeskVisionProvider,
        DESK_VISION_PLUGIN_NAME,
      );
      t.manager.listProviders();
      expect((await t.manager.health()).providerNames).toEqual(["desk-macos"]);

      // Non-DeskBackend registry entries are skipped.
      t.providers.set("desk-broken", { notABackend: true });
      expect((await t.manager.health()).providerNames).toEqual(["desk-macos"]);
    } finally {
      await t.stop();
    }
  });

  it("supports legacy getProvider fallback for desk-terminal when getProviderByName is absent", async () => {
    const dataDir = tempDir();
    dirs.push(dataDir);
    const x11 = createDesktopProvider("x11");
    const terminal = createTerminalMock();
    const manager = new DeskManager({ dataDir });
    await manager.init({
      serviceRegistry: {
        listProvidersForType: (type: string) =>
          type === "desk" ? ["desk-x11"] : [],
        getProviderByName: undefined,
        getProvider: <T>(type: string) =>
          (type === DESK_TERMINAL_PROVIDER_TYPE
            ? terminal
            : type === "desk"
              ? x11
              : undefined) as T | undefined,
      },
      getConfig: async () => "on",
    });
    expect(manager.providerNames()).toEqual(["desk-terminal"]);
  });

  it("reports remoteControl true/false and suppresses OS probing when remoteControl is off or killSwitch is on", async () => {
    let permissionsCalls = 0;
    let healthCalls = 0;
    let sessionsCalls = 0;
    const t = await setupPlugin({ [DESK_CONFIG.remoteControl]: "off" });
    try {
      const mac = createDesktopProvider("macos", {
        sessions: async () => {
          sessionsCalls += 1;
          return [
            {
              sessionKey: "default",
              kind: "aqua",
              interactive: true,
              locked: false,
              width: 1920,
              height: 1080,
              scale: 2,
              busy: null,
              missingPermissions: ["accessibility"],
            },
          ];
        },
        permissions: async () => {
          permissionsCalls += 1;
          return { accessibility: false, screenRecording: true };
        },
        health: async () => {
          healthCalls += 1;
          return { screenSize: { width: 1920, height: 1080 } };
        },
      });
      t.host.serviceRegistry?.registerProvider?.("desk", mac, "desk-macos");

      // remoteControl=false: zero OS probes.
      const off = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(off).toMatchObject({
        ready: true,
        remoteControl: false,
        killSwitch: false,
        deskContractVersion: 3,
        providers: ["desk-macos"],
        providerNames: ["desk-macos"],
        providerCount: 1,
        sessions: [],
        missingPermissions: [],
        permissions: { missing: [] },
        screenSize: null,
      });
      expect(sessionsCalls).toBe(0);
      expect(permissionsCalls).toBe(0);
      expect(healthCalls).toBe(0);

      // remoteControl=true + killSwitch=true: still zero OS probes.
      t.config[DESK_CONFIG.remoteControl] = "on";
      t.config[DESK_CONFIG.killSwitch] = "on";
      const killed = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(killed).toMatchObject({
        ready: true,
        remoteControl: true,
        killSwitch: true,
        sessions: [],
        missingPermissions: [],
        permissions: { missing: [] },
        screenSize: null,
      });
      expect(sessionsCalls).toBe(0);
      expect(permissionsCalls).toBe(0);
      expect(healthCalls).toBe(0);

      // remoteControl=true + killSwitch=false: probes run and report accurate facts.
      t.config[DESK_CONFIG.killSwitch] = "off";
      const on = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(on).toMatchObject({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        providers: ["desk-macos"],
        missingPermissions: ["accessibility"],
        permissions: {
          missing: ["accessibility"],
          grants: { accessibility: false, screenRecording: true },
        },
        screenSize: { width: 1920, height: 1080, scale: 2 },
      });
      expect(sessionsCalls).toBe(1);
      expect(permissionsCalls).toBe(1);
      expect(healthCalls).toBe(1);
    } finally {
      await t.stop();
    }
  });

  it("discards live probe results if remoteControl turns off mid-probe", async () => {
    const t = await setupPlugin();
    try {
      const mac = createDesktopProvider("macos", {
        sessions: async () => {
          t.config[DESK_CONFIG.remoteControl] = "off";
          return [
            {
              sessionKey: "default",
              kind: "aqua",
              interactive: true,
              locked: false,
              width: 1920,
              height: 1080,
              scale: 2,
              busy: null,
              missingPermissions: ["accessibility"],
            },
          ];
        },
        permissions: async () => ({ accessibility: false }),
      });
      t.host.serviceRegistry?.registerProvider?.("desk", mac, "desk-macos");

      const health = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(health).toMatchObject({
        remoteControl: false,
        sessions: [],
        missingPermissions: [],
        permissions: { missing: [] },
        screenSize: null,
      });
    } finally {
      await t.stop();
    }
  });

  it("reports killSwitch true/false via both config and local kill switch and never breaks config kill polling on faulty provider", async () => {
    const dataDir = tempDir();
    dirs.push(dataDir);
    const config: Record<string, string> = {
      [DESK_CONFIG.remoteControl]: "on",
      [DESK_CONFIG.killSwitch]: "off",
    };
    const throwingEntry = {};
    Object.defineProperty(throwingEntry, "pluginName", {
      enumerable: true,
      get() {
        throw new Error("entry getter exploded");
      },
    });
    const throwingRegistry = {
      listProvidersForType: () => [
        throwingEntry as { pluginName: string; isDefault: boolean },
      ],
      getProviderByName: () => {
        throw new Error("lookup exploded");
      },
    };
    const manager = new DeskManager({ dataDir });
    await manager.init({
      serviceRegistry: throwingRegistry,
      getConfig: async (key) => config[key],
    });
    const store = new ConsentStore(dataDir);
    const safety = new DeskSafety({ store, manager });

    // Flip config kill switch: DeskSafety.poll() MUST still trip() and abort
    // safetySignal even though a registry entry getter throws!
    const signalBefore = manager.safetySignal;
    expect(signalBefore.aborted).toBe(false);
    config[DESK_CONFIG.killSwitch] = "on";
    await safety.poll();
    expect(manager.killSwitchEngaged).toBe(true);
    expect(signalBefore.aborted).toBe(true);

    // Local kill switch also surfaces on v3 desk.health.
    const t = await setupPlugin();
    try {
      t.host.serviceRegistry?.registerProvider?.(
        "desk",
        createDesktopProvider("x11"),
        "desk-x11",
      );
      expect(
        await t.remote.health({ payload: { deskContractVersion: 3 } }),
      ).toMatchObject({
        killSwitch: false,
        remoteControl: true,
      });
      const kill = t.services.get("desk/kill") as {
        kill(source: string): void;
      };
      kill.kill("owner");
      expect(
        await t.remote.health({ payload: { deskContractVersion: 3 } }),
      ).toMatchObject({
        killSwitch: true,
      });
    } finally {
      await t.stop();
    }
  });

  it("merges permissions fail-closed without contradictions, strips extra session fields, and ignores getters/prototype keys", async () => {
    const t = await setupPlugin();
    try {
      let getterCalled = false;
      const permObj = Object.create({ inheritedPerm: true }) as Record<
        string,
        unknown
      >;
      Object.assign(permObj, {
        accessibility: true,
        screenRecording: false,
        "bad key!": false,
        constructor: false,
        nonBoolean: "yes",
      });
      Object.defineProperty(permObj, "getterPerm", {
        enumerable: true,
        get() {
          getterCalled = true;
          return true;
        },
      });
      const mac = createDesktopProvider("macos", {
        sessions: async () => [
          Object.assign(
            {
              sessionKey: "default",
              kind: "aqua" as const,
              interactive: false,
              locked: true,
              width: 0,
              height: 0,
              scale: 1,
              busy: null,
              missingPermissions: ["  accessibility  ", "", "accessibility"],
            },
            { secretLeakField: "should-never-escape" },
          ),
        ],
        permissions: async () => permObj,
        health: async () => ({
          permissions: {
            screenRecording: true, // overridden by direct permissions() = false
            automation: false,
          },
          missingPermissions: ["ui-automation", 123, "  ", "bad perm!"],
          screenSize: { width: 2560, height: 1440, scale: 2 },
        }),
      });
      t.host.serviceRegistry?.registerProvider?.("desk", mac, "desk-macos");

      const health = await t.remote.health({
        payload: { deskContractVersion: 3 },
      });
      expect(getterCalled).toBe(false);
      // Session unknown fields are stripped by projection.
      expect(JSON.stringify(health["sessions"])).not.toContain(
        "secretLeakField",
      );
      expect(health["missingPermissions"]).toEqual([
        "accessibility",
        "ui-automation",
        "screenRecording",
        "automation",
      ]);
      // Reconciled fail-closed: accessibility reported missing by session forces grants.accessibility=false.
      expect(health["permissions"]).toEqual({
        missing: [
          "accessibility",
          "ui-automation",
          "screenRecording",
          "automation",
        ],
        grants: {
          screenRecording: false,
          automation: false,
          accessibility: false,
        },
      });
      // Non-interactive session had 0x0 so screenSize falls back to provider.health().screenSize.
      expect(health["screenSize"]).toEqual({
        width: 2560,
        height: 1440,
        scale: 2,
      });
    } finally {
      await t.stop();
    }
  });

  it("degrades cleanly when provider permissions() or health() throws or aborts and deduplicates overlapping probes", async () => {
    const t = await setupPlugin();
    try {
      let slowCalls = 0;
      let releaseSlow!: () => void;
      const slowGate = new Promise<void>((r) => {
        releaseSlow = r;
      });
      const flaky = createDesktopProvider("windows", {
        sessions: async () => [
          {
            sessionKey: "console",
            kind: "console",
            interactive: true,
            locked: false,
            width: 1366,
            height: 768,
            scale: 1,
            busy: null,
            missingPermissions: ["ui-automation"],
          },
        ],
        permissions: async () => {
          throw new Error("helper crashed");
        },
        health: async () => {
          slowCalls += 1;
          await slowGate;
          return {
            permissions: { screenRecording: true },
            screenSize: { width: 1366, height: 768 },
          };
        },
      });
      t.host.serviceRegistry?.registerProvider?.("desk", flaky, "desk-windows");

      // Two concurrent health probes deduplicate into a single provider health()
      // call, and cancelling the first caller does NOT deprive the live second caller.
      const caller1Abort = new AbortController();
      const p1 = t.remote.health({
        signal: caller1Abort.signal,
        payload: { deskContractVersion: 3 },
      });
      const p2 = t.remote.health({ payload: { deskContractVersion: 3 } });
      await new Promise((r) => setTimeout(r, 15));
      expect(slowCalls).toBe(1);
      caller1Abort.abort();
      releaseSlow();
      const [h1, h2] = await Promise.all([p1, p2]);
      expect(h1).toMatchObject({
        providers: ["desk-windows"],
        sessions: [],
        screenSize: null,
      });
      expect(h2).toMatchObject({
        providers: ["desk-windows"],
        missingPermissions: ["ui-automation"],
        permissions: {
          missing: ["ui-automation"],
          grants: { screenRecording: true },
        },
        screenSize: { width: 1366, height: 768, scale: 1 },
      });

      // Throwing permissions/health getters on a provider degrade cleanly without unhandled rejections.
      const throwingGetterProvider = createDesktopProvider("windows");
      Object.defineProperty(throwingGetterProvider, "permissions", {
        enumerable: true,
        get() {
          throw new Error("permissions getter threw");
        },
      });
      Object.defineProperty(throwingGetterProvider, "health", {
        enumerable: true,
        get() {
          throw new Error("health getter threw");
        },
      });
      t.providers.set("desk-windows", throwingGetterProvider);
      expect(
        await t.remote.health({ payload: { deskContractVersion: 3 } }),
      ).toMatchObject({
        providers: ["desk-windows"],
        missingPermissions: [],
        permissions: { missing: [] },
      });

      // Aborting caller signal returns cleanly without hanging.
      const hanging = createDesktopProvider("windows", {
        health: async () => new Promise(() => undefined),
      });
      t.providers.set("desk-windows", hanging);
      const controller = new AbortController();
      const pending = t.remote.health({
        signal: controller.signal,
        payload: { deskContractVersion: 3 },
      });
      setTimeout(() => controller.abort(), 25);
      const abortedHealth = await pending;
      expect(abortedHealth).toMatchObject({
        ready: true,
        remoteControl: true,
        killSwitch: false,
        providers: ["desk-windows"],
      });
    } finally {
      await t.stop();
    }
  });

  it("keeps v2 shape on DeskRemote without a runner and preserves /health route compatibility", async () => {
    const dataDir = tempDir();
    dirs.push(dataDir);
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    h.host.serviceRegistry?.registerProvider?.(
      "desk",
      createDesktopProvider("x11"),
      "desk-x11",
    );
    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const store = new ConsentStore(dataDir);
    const safety = new DeskSafety({ store, manager });
    const remote = new DeskRemote(manager, safety);

    // Without a runner, v3 payload keeps base shape (matching origin/main).
    const health = await remote.health({
      payload: { deskContractVersion: 3 },
    });
    expect(health).toMatchObject({
      ready: true,
      remoteControl: true,
      killSwitch: false,
      providers: 1,
      providerNames: ["desk-x11"],
      providerCount: 1,
    });
    expect(health).not.toHaveProperty("deskContractVersion");

    // createDeskRoutes /health directly.
    const app = createDeskRoutes(manager, safety);
    const res = await app.handle(new Request("http://localhost/health"));
    expect(await res.json()).toMatchObject({
      providers: 1,
      providerNames: ["desk-x11"],
      providerCount: 1,
    });
  });

  it("sanitizes missingPermissions and screenSize edge cases strictly", () => {
    expect(sanitizeMissingPermissions("not-an-array")).toEqual([]);
    expect(
      sanitizeMissingPermissions([
        "accessibility",
        "  accessibility ",
        "",
        "x".repeat(200),
        "bad space!",
        42,
        "screenRecording",
      ]),
    ).toEqual(["accessibility", "screenRecording"]);

    expect(sanitizeScreenSize(null)).toBeUndefined();
    expect(sanitizeScreenSize([])).toBeUndefined();
    expect(sanitizeScreenSize({ width: 0, height: 800 })).toBeUndefined();
    expect(sanitizeScreenSize({ width: 1280.5, height: 800 })).toBeUndefined();
    expect(sanitizeScreenSize({ width: 200_000, height: 800 })).toBeUndefined();
    expect(sanitizeScreenSize({ width: 1280, height: 800, scale: 0 })).toEqual({
      width: 1280,
      height: 800,
    });
    expect(sanitizeScreenSize({ width: 1280, height: 800, scale: 99 })).toEqual(
      { width: 1280, height: 800 },
    );
    expect(
      sanitizeScreenSize({ width: 1280, height: 800, scale: 1.5 }),
    ).toEqual({ width: 1280, height: 800, scale: 1.5 });
  });
});
