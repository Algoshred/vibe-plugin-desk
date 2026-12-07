/**
 * Pause on the person's own input (S-16567, plan decision OD-8, threat
 * review DR17): the local setting, who may change it, and the preempt flow
 * through the `desk` / `remote` service the bridge calls.
 */
import { afterAll, afterEach, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";

import type {
  DeskAction,
  DeskBackendResult,
} from "@vibecontrols/plugin-sdk/desk";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import { type CliCommand, registerDeskCommands } from "../cli.js";
import {
  ConsentStore,
  PAUSE_ON_INPUT_DEFAULTS,
  parseConsentState,
  pauseOnInputOf,
} from "../consent.js";
import {
  DESK_CONFIG,
  type DeskIndicatorState,
  DeskManager,
  type DeskUserInput,
} from "../manager.js";
import { DeskRemote } from "../remote.js";
import { createDeskRoutes, isLocalRequest } from "../routes.js";
import {
  DESK_SESSION_TOPIC,
  DeskSafety,
  type DeskSessionEvent,
  SESSION_FILE,
} from "../safety.js";
import { fakeBackend, fakeHost, tempDir } from "./helpers.js";

const dirs: string[] = [];
const running: DeskSafety[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});
afterEach(() => {
  for (const s of running.splice(0)) s.stop();
});

const STEWARD = {
  id: "stw-1",
  name: "Ada",
  grantId: "grant-1",
  grantVersion: "1",
  apps: ["Notes"],
};

/** A provider's `onUserInput` hook that the test can drive. */
function inputHook() {
  const listeners = new Set<(input: DeskUserInput) => void>();
  let subscribed = 0;
  return {
    onUserInput(listener: (input: DeskUserInput) => void) {
      listeners.add(listener);
      subscribed++;
      return () => void listeners.delete(listener);
    },
    fire(input: DeskUserInput = { kind: "pointer" }) {
      for (const l of [...listeners]) l(input);
    },
    get watching() {
      return listeners.size;
    },
    get subscribed() {
      return subscribed;
    },
  };
}

let n = 0;
async function setup(
  options: {
    act?: (
      action: DeskAction,
      signal: AbortSignal,
    ) => Promise<DeskBackendResult>;
    withHook?: boolean;
    idleMs?: number;
  } = {},
) {
  const dataDir = tempDir();
  dirs.push(dataDir);
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
  const hook = inputHook();
  const indicator: Array<DeskIndicatorState | null> = [];
  const fake = fakeBackend("x11");
  const record = fake.backend.act.bind(fake.backend);
  fake.backend.act = (action, ctx) =>
    options.act ? options.act(action, ctx.signal) : record(action, ctx);
  const backend = Object.assign(fake.backend, {
    showIndicator: (s: DeskIndicatorState | null) => void indicator.push(s),
    activeApp: async () => ({ name: "Notes" }),
    enforcesAppScope: true,
    ...(options.withHook === false
      ? {}
      : { onUserInput: hook.onUserInput.bind(hook) }),
  });
  h.host.serviceRegistry?.registerProvider?.("desk", backend, "desk-x11");
  const published: Array<{ topic: string; payload: Record<string, unknown> }> =
    [];
  h.services.set("agent/bridge", {
    publishEvent: (e: { topic: string; payload: Record<string, unknown> }) =>
      void published.push(e),
  });
  h.host.serviceRegistry!.getService = <T>(plugin: string, name: string) =>
    h.services.get(`${plugin}/${name}`) as T | undefined;

  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  const safety = new DeskSafety({
    store,
    manager,
    sessionFile: join(dataDir, SESSION_FILE),
    pollMs: 20,
    ...(options.idleMs !== undefined ? { idleMs: options.idleMs } : {}),
  });
  safety.start(h.host);
  running.push(safety);
  const events: DeskSessionEvent[] = [];
  safety.onSessionEvent((e) => void events.push(e));
  const remote = new DeskRemote(manager, safety);
  const signal = new AbortController().signal;
  const act = (action: DeskAction, token = "5", deskId = "desk-1") =>
    remote.act(
      {
        steward: STEWARD,
        deskId,
        fencingToken: token,
        idempotencyKey: `k${++n}`,
        timeoutMs: 5000,
        action,
      },
      { signal },
    );
  // The first request records the Steward as pending; the person approves.
  await act({ type: "screenshot" });
  safety.approve(STEWARD.id);
  return {
    ...h,
    dataDir,
    hook,
    manager,
    store,
    safety,
    remote,
    act,
    events,
    published,
    indicator,
  };
}

describe("the pause-on-input setting", () => {
  it("defaults to on for FluidGrids sessions and off for Steward sessions (HG-7b)", () => {
    expect(PAUSE_ON_INPUT_DEFAULTS).toEqual({ steward: false, workflow: true });
    const dir = tempDir();
    dirs.push(dir);
    const store = new ConsentStore(dir);
    expect(store.pauseOnInput()).toEqual({ steward: false, workflow: true });
  });

  it("records the person's choice per holder kind and keeps it across the kill switch", () => {
    const dir = tempDir();
    dirs.push(dir);
    const store = new ConsentStore(dir);
    expect(store.setPauseOnInput("steward", true)).toEqual({
      steward: true,
      workflow: true,
    });
    store.setPauseOnInput("workflow", false);
    store.engageKillSwitch("cli");
    expect(new ConsentStore(dir).pauseOnInput()).toEqual({
      steward: true,
      workflow: false,
    });
    expect(store.read().pauseOnInput).toEqual({
      steward: true,
      workflow: false,
    });
  });

  it("parses only booleans for known kinds", () => {
    const state = parseConsentState(
      JSON.stringify({
        version: 1,
        stewards: {},
        pending: {},
        pauseOnInput: { steward: "yes", workflow: false, robot: true },
      }),
    );
    expect(state.pauseOnInput).toEqual({ workflow: false });
    expect(pauseOnInputOf(state)).toEqual({ steward: false, workflow: false });
    const none = parseConsentState(
      JSON.stringify({ version: 1, pauseOnInput: { steward: 1 } }),
    );
    expect(none.pauseOnInput).toBeUndefined();
    expect(
      parseConsentState(JSON.stringify({ version: 1, pauseOnInput: [] }))
        .pauseOnInput,
    ).toBeUndefined();
  });
});

describe("pause on input", () => {
  it("leaves Steward sessions alone while their setting is off (today's behaviour)", async () => {
    const t = await setup();
    expect(
      await t.act({ type: "click", target: { by: "point", x: 1, y: 1 } }),
    ).toMatchObject({ ok: true });
    expect(t.safety.current()).not.toBeNull();
    expect(t.hook.watching).toBe(0);
    t.hook.fire();
    t.safety.onUserInput("desk-x11", { kind: "pointer" });
    expect(t.safety.current()).not.toBeNull();
    expect(await t.act({ type: "screenshot" })).toMatchObject({ ok: true });
  });

  it("listens only while a session is active and the setting is on", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    expect(t.hook.watching).toBe(0); // no session yet
    expect(
      t.audit.some(
        (a) =>
          a.event === "desk.settings.changed" &&
          a.payload?.["holderKind"] === "steward" &&
          a.payload?.["on"] === true,
      ),
    ).toBe(true);
    await t.act({ type: "screenshot" });
    expect(t.hook.watching).toBe(1);
    // The person turns it off from the CLI (another process).
    new ConsentStore(t.dataDir).setPauseOnInput("steward", false);
    await t.safety.poll();
    expect(t.hook.watching).toBe(0);
    new ConsentStore(t.dataDir).setPauseOnInput("steward", true);
    await t.safety.poll();
    expect(t.hook.watching).toBe(1);
    t.safety.revoke(STEWARD.id);
    expect(t.hook.watching).toBe(0);
  });

  it("pauses the session within 500 ms, fences the lease out and tells the server", async () => {
    let backendSignal: AbortSignal | undefined;
    const t = await setup({
      act: (action, signal) => {
        if (action.type !== "type") return Promise.resolve({ ok: true });
        backendSignal = signal;
        // A long action that ignores its signal.
        return new Promise<DeskBackendResult>(() => undefined);
      },
    });
    t.safety.setPauseOnInput("steward", true);
    const inFlight = t.act({ type: "type", text: "a long text" });
    await Bun.sleep(10);
    expect(t.indicator.at(-1)).toMatchObject({ stewardId: "stw-1" });

    const moved = Date.now();
    t.hook.fire({ kind: "pointer" });
    const result = await inFlight;
    expect(Date.now() - moved).toBeLessThan(500);
    expect(result).toMatchObject({
      ok: false,
      error: { code: "LEASE_PREEMPTED" },
    });
    expect(backendSignal?.aborted).toBe(true);
    expect(t.safety.current()).toBeNull();
    expect(t.indicator.at(-1)).toBeNull();
    expect(t.hook.watching).toBe(0);
    expect(t.published.at(-1)).toEqual({
      topic: DESK_SESSION_TOPIC,
      payload: expect.objectContaining({
        event: "ended",
        reason: "preempted",
        stewardId: "stw-1",
      }),
    });
    expect(t.events.at(-1)).toMatchObject({ reason: "preempted" });
    expect(t.audit).toContainEqual({
      event: "desk.session.preempted",
      payload: {
        stewardId: "stw-1",
        holderKind: "steward",
        provider: "desk-x11",
        input: "pointer",
      },
    });
    expect(t.audit).toContainEqual({
      event: "desk.fence",
      payload: {
        provider: "desk-x11",
        deskId: "desk-1",
        token: "6",
        reason: "preempted",
      },
    });

    // The paused lease cannot act again and does not bring the indicator back.
    const shown = t.indicator.length;
    expect(await t.act({ type: "screenshot" }, "5")).toMatchObject({
      ok: false,
      error: { code: "LEASE_PREEMPTED" },
    });
    // Not on another desk either (the same lease token).
    expect(await t.act({ type: "screenshot" }, "5", "desk-2")).toMatchObject({
      ok: false,
      error: { code: "LEASE_PREEMPTED" },
    });
    // Nor with the same token written with leading zeroes (BOFF-18393).
    expect(await t.act({ type: "screenshot" }, "005", "desk-2")).toMatchObject({
      ok: false,
      error: { code: "LEASE_PREEMPTED" },
    });
    // An older token on the fenced desk is stale, as before.
    expect(await t.act({ type: "screenshot" }, "4")).toMatchObject({
      ok: false,
      error: { code: "STALE_FENCING_TOKEN" },
    });
    expect(t.indicator.length).toBe(shown);
    expect(t.safety.current()).toBeNull();
    // Consent and the kill switch are untouched: a new lease (the server's
    // hand-back) carries a higher token and starts a new session.
    expect(t.store.read().killSwitch).toBeUndefined();
    expect(await t.act({ type: "screenshot" }, "7")).toMatchObject({
      ok: true,
    });
    expect(t.safety.current()).toMatchObject({ stewardId: "stw-1" });
  });

  it("does not touch the live-view stream or other callers' actions", async () => {
    let release: (() => void) | undefined;
    const t = await setup({
      act: (action) => {
        if (action.type !== "screenshot" || !release) {
          return Promise.resolve({ ok: true });
        }
        // The stream's frame: slow, and it must survive the preempt.
        return new Promise<DeskBackendResult>((resolve) => {
          release = undefined;
          setTimeout(
            () => resolve({ ok: true, screenshotPng: new Uint8Array([1]) }),
            50,
          );
        });
      },
    });
    t.safety.setPauseOnInput("steward", true);
    await t.act({ type: "screenshot" });
    release = () => undefined;
    // A viewer holding a newer token (a takeover) than the Steward's lease.
    const frame = t.manager.capture("desk-1", "9", { timeoutMs: 2_000 });
    await Bun.sleep(5);
    t.hook.fire();
    const result = await frame;
    expect(result.error).toBeUndefined();
    expect(result.ok).toBe(true);
    expect(t.events.at(-1)).toMatchObject({ reason: "preempted" });
  });

  it("forgets the oldest preempted tokens beyond 32 per Steward", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    for (let i = 10; i < 43; i++) {
      expect(
        await t.act({ type: "screenshot" }, String(i), `desk-${i}`),
      ).toMatchObject({ ok: true });
      t.hook.fire();
    }
    // Token 10 was dropped from the memory; its desk's fence still holds.
    expect(
      await t.act({ type: "screenshot" }, "10", "desk-other"),
    ).toMatchObject({
      ok: true,
    });
    expect(
      await t.act({ type: "screenshot" }, "42", "desk-other2"),
    ).toMatchObject({
      error: { code: "LEASE_PREEMPTED" },
    });
  });

  it("audits a change the CLI made from another process on the next tick", async () => {
    const t = await setup();
    await t.safety.poll(); // the first look records the settings
    new ConsentStore(t.dataDir).setPauseOnInput("steward", true);
    await t.safety.poll();
    expect(t.audit).toContainEqual({
      event: "desk.settings.changed",
      payload: {
        setting: "pause-on-input",
        holderKind: "steward",
        on: true,
        source: "cli",
      },
    });
    t.safety.setPauseOnInput("workflow", false);
    expect(t.audit).toContainEqual({
      event: "desk.settings.changed",
      payload: {
        setting: "pause-on-input",
        holderKind: "workflow",
        on: false,
        source: "api",
      },
    });
  });

  it("ignores input when no session is active", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    t.safety.onUserInput("desk-x11", { kind: "keyboard" });
    expect(t.events).toEqual([]);
    expect(await t.act({ type: "screenshot" })).toMatchObject({ ok: true });
  });

  it("keyboard input pauses too, and a later answer is not a kill switch", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    await t.act({ type: "screenshot" });
    t.hook.fire({ kind: "keyboard" });
    expect(t.events.at(-1)).toMatchObject({
      event: "ended",
      reason: "preempted",
    });
    expect(t.manager.killSwitchEngaged).toBe(false);
  });

  it("picks up a provider that registers during the session", async () => {
    const t = await setup({ withHook: false });
    t.safety.setPauseOnInput("steward", true);
    await t.act({ type: "screenshot" });
    const late = inputHook();
    const other = Object.assign(fakeBackend("windows").backend, {
      onUserInput: late.onUserInput.bind(late),
    });
    t.providers.set("desk-windows", other);
    expect(late.watching).toBe(0);
    await t.safety.poll();
    expect(late.watching).toBe(1);
    late.fire();
    expect(t.events.at(-1)).toMatchObject({ reason: "preempted" });
    expect(late.watching).toBe(0);
  });

  it("drops the subscription of a provider that went away or was reloaded", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    await t.act({ type: "screenshot" });
    expect(t.hook.watching).toBe(1);
    const reloaded = inputHook();
    t.providers.set(
      "desk-x11",
      Object.assign(fakeBackend("x11").backend, {
        onUserInput: reloaded.onUserInput.bind(reloaded),
      }),
    );
    await t.safety.poll();
    expect(t.hook.watching).toBe(0);
    expect(reloaded.watching).toBe(1);
  });

  it("survives a provider whose hook throws, and a listener that throws", async () => {
    const t = await setup({ withHook: false });
    const warnings: string[] = [];
    const record = (_source: string, message: string) =>
      void warnings.push(message);
    const manager = new DeskManager({
      dataDir: t.dataDir,
      logger: new BoundLogger(
        { info: record, warn: record, error: record, debug: record },
        "desk",
      ),
    });
    await manager.init(t.host);
    t.providers.set(
      "desk-broken",
      Object.assign(fakeBackend("x11").backend, {
        onUserInput: () => {
          throw new Error("no XInput2");
        },
      }),
    );
    const hook = inputHook();
    t.providers.set(
      "desk-ok",
      Object.assign(fakeBackend("x11").backend, {
        onUserInput: hook.onUserInput.bind(hook),
      }),
    );
    const seen: string[] = [];
    const stopA = manager.watchUserInput(() => {
      throw new Error("listener failed");
    });
    const stopB = manager.watchUserInput(
      (provider) => void seen.push(provider),
    );
    expect(warnings.some((w) => w.includes("no XInput2"))).toBe(true);
    hook.fire();
    expect(seen).toEqual(["desk-ok"]);
    stopA();
    stopB();
    expect(hook.watching).toBe(0);
    // Stopping the manager forgets every listener.
    manager.watchUserInput(() => undefined);
    expect(hook.watching).toBe(1);
    manager.stop();
    expect(hook.watching).toBe(0);
  });

  it("logs a fence it cannot raise and still ends the session", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    await t.act({ type: "screenshot" });
    t.manager.fenceOut = () => {
      throw new Error("desk manager is not started");
    };
    t.hook.fire();
    expect(t.events.at(-1)).toMatchObject({ reason: "preempted" });
  });

  it("answers DESK_OFFLINE when the manager is not ready for the fence check", async () => {
    const t = await setup();
    const fresh = new DeskManager({ dataDir: t.dataDir });
    const safety = new DeskSafety({ store: t.store, manager: fresh });
    running.push(safety);
    // Registered but never initialised: no workspace folder, so no guard.
    Object.assign(fresh, {
      registry: t.host.serviceRegistry,
      host: t.host,
    });
    const result = await new DeskRemote(fresh, safety).act(
      {
        steward: STEWARD,
        deskId: "desk-1",
        fencingToken: "5",
        idempotencyKey: "k-offline",
        timeoutMs: 1000,
        action: { type: "screenshot" },
      },
      { signal: new AbortController().signal },
    );
    expect(result).toMatchObject({
      ok: false,
      error: { code: "DESK_OFFLINE" },
    });
  });
});

describe("who may change the setting (DR17)", () => {
  it("the bridge's remote service only reports it", async () => {
    const t = await setup();
    const health = await t.remote.health();
    expect(health["pauseOnInput"]).toEqual({ steward: false, workflow: true });
    expect(
      Object.getOwnPropertyNames(Object.getPrototypeOf(t.remote)),
    ).not.toContain("setPauseOnInput");
    // A desk.act payload that smuggles a setting changes nothing.
    await t.remote.act(
      {
        steward: STEWARD,
        deskId: "desk-1",
        fencingToken: "5",
        idempotencyKey: "k-smuggle",
        timeoutMs: 1000,
        action: { type: "screenshot" },
        pauseOnInput: { steward: true },
      },
      { signal: new AbortController().signal },
    );
    expect(t.store.pauseOnInput().steward).toBe(false);
  });

  async function routes(peer: string | null, withSafety = true) {
    const t = await setup();
    const app = createDeskRoutes(t.manager, withSafety ? t.safety : undefined, {
      peerOf: () => peer,
    });
    const call = async (
      method: string,
      path: string,
      body?: unknown,
      headers: Record<string, string> = {},
    ) => {
      const res = await app.handle(
        new Request(`http://127.0.0.1:3005${path}`, {
          method,
          headers: {
            ...headers,
            ...(body === undefined
              ? {}
              : { "content-type": "application/json" }),
          },
          body: body === undefined ? undefined : JSON.stringify(body),
        }),
      );
      return {
        status: res.status,
        json: (await res.json()) as Record<string, unknown>,
      };
    };
    return { ...t, call };
  }

  it("changes it from this machine and reports it read-only in /health", async () => {
    const t = await routes("127.0.0.1");
    expect((await t.call("GET", "/settings")).json).toEqual({
      pauseOnInput: { steward: false, workflow: true },
    });
    const changed = await t.call("POST", "/settings", {
      pauseOnInput: { steward: true, workflow: false },
    });
    expect(changed.status).toBe(200);
    expect(changed.json).toEqual({
      pauseOnInput: { steward: true, workflow: false },
    });
    expect((await t.call("GET", "/health")).json).toMatchObject({
      remoteControl: true,
      pauseOnInput: { steward: true, workflow: false },
    });
  });

  it("refuses a tunnel-sourced request, even from a loopback peer", async () => {
    const t = await routes("127.0.0.1");
    const tunnel: Array<Record<string, string>> = [
      { "cf-connecting-ip": "203.0.113.9" },
      { "cf-ray": "a62274cd2fcee7e5-SYD" },
      { "cdn-loop": "cloudflare" },
      { "x-forwarded-for": "203.0.113.9" },
      { forwarded: "for=203.0.113.9" },
      { "x-real-ip": "203.0.113.9" },
      { origin: "https://app.vibecontrols.com" },
      { "sec-fetch-site": "cross-site" },
    ];
    for (const headers of tunnel) {
      const res = await t.call(
        "POST",
        "/settings",
        { pauseOnInput: { steward: true } },
        headers,
      );
      expect(res.status).toBe(403);
    }
    expect(t.store.pauseOnInput().steward).toBe(false);
  });

  it("refuses a request from another machine, or when the peer is unknown", async () => {
    for (const peer of ["10.46.17.238", null]) {
      const t = await routes(peer);
      const res = await t.call("POST", "/settings", {
        pauseOnInput: { steward: true },
      });
      expect(res.status).toBe(403);
      expect(t.store.pauseOnInput().steward).toBe(false);
    }
  });

  it("asks the server for the peer when no resolver is given", async () => {
    const t = await setup();
    const app = createDeskRoutes(t.manager, t.safety);
    // app.handle runs without a server, so the peer is unknown: refused.
    const res = await app.handle(
      new Request("http://127.0.0.1:3005/settings", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ pauseOnInput: { steward: true } }),
      }),
    );
    expect(res.status).toBe(403);
  });

  it("validates the body and answers 503 before safety is wired", async () => {
    const t = await routes("::ffff:127.0.0.1");
    for (const body of [
      {},
      { pauseOnInput: true },
      { pauseOnInput: { robot: true } },
      { pauseOnInput: { steward: "on" } },
    ]) {
      expect((await t.call("POST", "/settings", body)).status).toBe(400);
    }
    const bare = await routes("127.0.0.1", false);
    expect((await bare.call("GET", "/settings")).status).toBe(503);
    expect(
      (await bare.call("POST", "/settings", { pauseOnInput: {} })).status,
    ).toBe(503);
    expect((await bare.call("GET", "/health")).json).not.toHaveProperty(
      "pauseOnInput",
    );
  });

  it("isLocalRequest accepts only loopback peers without proxy headers", () => {
    const h = (init: Record<string, string> = {}) => new Headers(init);
    expect(isLocalRequest(h(), "127.0.0.1")).toBe(true);
    expect(isLocalRequest(h(), "::1")).toBe(true);
    expect(isLocalRequest(h(), "[::1]")).toBe(true);
    expect(isLocalRequest(h(), "::ffff:127.0.0.1")).toBe(true);
    expect(isLocalRequest(h(), "192.168.1.4")).toBe(false);
    expect(isLocalRequest(h(), "")).toBe(false);
    expect(isLocalRequest(h(), undefined)).toBe(false);
    expect(isLocalRequest(h({ "x-forwarded-host": "a" }), "127.0.0.1")).toBe(
      false,
    );
    expect(isLocalRequest(h({ "true-client-ip": "a" }), "127.0.0.1")).toBe(
      false,
    );
  });
});

describe("vibe desk pause-on-input", () => {
  function program() {
    const actions = new Map<
      string,
      (...args: unknown[]) => void | Promise<void>
    >();
    const make = (path: string): CliCommand => ({
      command: (nameAndArgs) =>
        make(`${path} ${nameAndArgs.split(" ")[0]}`.trim()),
      description: function () {
        return this;
      },
      option: function () {
        return this;
      },
      action: function (fn) {
        actions.set(path, fn);
        return this;
      },
    });
    return {
      program: make(""),
      run: (path: string, ...args: unknown[]) => actions.get(path)!(...args),
    };
  }

  function cli() {
    const dataDir = tempDir();
    dirs.push(dataDir);
    const store = new ConsentStore(dataDir);
    const out: string[] = [];
    const err: string[] = [];
    let failed = 0;
    const p = program();
    registerDeskCommands(p.program, store, join(dataDir, SESSION_FILE), {
      out: (l) => void out.push(l),
      err: (l) => void err.push(l),
      fail: () => void failed++,
    });
    return { store, out, err, run: p.run, failed: () => failed };
  }

  it("shows, sets per kind and sets both", async () => {
    const c = cli();
    await c.run("desk pause-on-input", undefined, {});
    expect(c.out.at(-1)).toBe(
      "Pause on your input: Steward sessions off, FluidGrids sessions on. Change with 'vibe desk pause-on-input on|off --for steward|workflow'.",
    );
    await c.run("desk pause-on-input", "on", { for: "steward" });
    expect(c.store.pauseOnInput()).toEqual({ steward: true, workflow: true });
    await c.run("desk pause-on-input", "OFF", {});
    expect(c.store.pauseOnInput()).toEqual({ steward: false, workflow: false });
    await c.run("desk pause-on-input", "on", { for: "workflow" });
    expect(c.store.pauseOnInput()).toEqual({ steward: false, workflow: true });
    await c.run("desk status");
    expect(c.out.some((l) => l.startsWith("Pause on your input:"))).toBe(true);
    expect(c.failed()).toBe(0);
  });

  it("refuses an unknown state or kind", async () => {
    const c = cli();
    await c.run("desk pause-on-input", "maybe", {});
    await c.run("desk pause-on-input", "on", { for: "robot" });
    expect(c.err).toEqual([
      "pause-on-input takes on or off",
      "--for takes steward, workflow or all",
    ]);
    expect(c.failed()).toBe(2);
    expect(c.store.pauseOnInput()).toEqual(PAUSE_ON_INPUT_DEFAULTS);
  });
});

describe("live view terms (S-16552a)", () => {
  it("names the session in control and its apps, and nothing without one", async () => {
    const t = await setup();
    expect(t.safety.liveView()).toBeNull();
    expect((await t.act({ type: "screenshot" })).ok).toBe(true);
    const first = t.safety.liveView();
    expect(first?.apps?.map((a) => a.toLowerCase())).toEqual(["notes"]);
    expect(first?.key).toMatch(/^session-\d+$/);
    // A withdrawn approval ends the session: no terms any more.
    t.safety.revoke(STEWARD.id);
    expect(t.safety.liveView()).toBeNull();
  });
});

describe("a takeover that outlives its session (BOFF-19310)", () => {
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

  it("knows the approval a view was opened under, also after the session went idle", async () => {
    const t = await setup({ idleMs: 30 });
    await t.act({ type: "screenshot" });
    const terms = t.safety.liveView();
    expect(terms?.consent.holderKind).toBe("steward");
    const consent = terms!.consent;
    expect(t.safety.liveViewConsentHolds(consent)).toBe(true);
    // An object the safety layer did not hand out never holds.
    expect(t.safety.liveViewConsentHolds({ holderKind: "steward" })).toBe(
      false,
    );
    await wait(50);
    expect(t.safety.liveView()).toBeNull();
    expect(t.events.at(-1)).toMatchObject({ event: "ended", reason: "idle" });
    // Idle is not a withdrawal: the approval still holds.
    expect(t.safety.liveViewConsentHolds(consent)).toBe(true);
    t.safety.revoke(STEWARD.id);
    expect(t.safety.liveViewConsentHolds(consent)).toBe(false);
    // A new approval is not the one the view was opened under. The Steward
    // asks again first, because the revocation dropped its approval.
    await t.act({ type: "screenshot" });
    t.safety.approve(STEWARD.id);
    expect(t.safety.liveViewConsentHolds(consent)).toBe(false);
  });

  it("sees a revocation the CLI wrote from another process", async () => {
    const t = await setup({ idleMs: 30 });
    await t.act({ type: "screenshot" });
    const consent = t.safety.liveView()!.consent;
    await wait(50);
    new ConsentStore(t.dataDir).revoke(STEWARD.id);
    expect(t.safety.liveViewConsentHolds(consent)).toBe(false);
  });

  it("ends a takeover on the person's input only without a session and with pause on input on", async () => {
    const t = await setup({ idleMs: 30 });
    await t.act({ type: "screenshot" });
    let ended = 0;
    const unwatch = t.safety.watchTakeover("steward", () => void ended++);
    // Pause on input is off for Stewards by default: nothing listens.
    expect(t.hook.watching).toBe(0);
    t.safety.setPauseOnInput("steward", true);
    // A session is in control: its own pause handling applies.
    expect(t.hook.watching).toBe(1);
    await wait(50);
    expect(t.safety.liveView()).toBeNull();
    // The session went idle; the takeover keeps the watch.
    await t.safety.poll();
    expect(t.hook.watching).toBe(1);
    t.hook.fire({ kind: "keyboard" });
    expect(ended).toBe(1);
    // No session was preempted: none was in control.
    expect(t.events.some((e) => e.reason === "preempted")).toBe(false);
    unwatch();
    expect(t.hook.watching).toBe(0);
    // Unwatching twice is harmless.
    unwatch();
    t.safety.onUserInput("desk-x11", { kind: "pointer" });
    expect(ended).toBe(1);
  });

  it("does not end a takeover whose holder kind does not pause on input", async () => {
    const t = await setup({ idleMs: 30 });
    t.safety.setPauseOnInput("steward", false);
    let ended = 0;
    t.safety.watchTakeover("steward", () => void ended++);
    let workflowEnded = 0;
    // One takeover's failure does not keep the others running.
    t.safety.watchTakeover("workflow", () => {
      workflowEnded++;
      throw new Error("listener failed");
    });
    t.safety.watchTakeover("workflow", () => void workflowEnded++);
    expect(t.hook.watching).toBe(1); // workflow pauses on input by default
    t.safety.onUserInput("desk-x11", { kind: "pointer" });
    expect(ended).toBe(0);
    expect(workflowEnded).toBe(2);
  });

  it("leaves a session in control to its own pause handling", async () => {
    const t = await setup();
    t.safety.setPauseOnInput("steward", true);
    await t.act({ type: "screenshot" });
    let ended = 0;
    t.safety.watchTakeover("steward", () => void ended++);
    t.safety.onUserInput("desk-x11", { kind: "pointer" });
    expect(ended).toBe(0);
    expect(t.events.at(-1)).toMatchObject({
      event: "ended",
      reason: "preempted",
    });
  });
});
