/**
 * Whole scripts on the desk meta (P2-04a): the runner over the real manager,
 * safety layer and SDK guard, with the SDK's in-memory desk as the provider.
 */
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "bun:test";

import {
  DESKTOP_SCRIPT_SCHEMA_HASH,
  type DesktopUiScript,
  type DesktopUiStep,
} from "@burdenoff/ui-engine/script";
import type {
  DeskBackend,
  DeskJobEvent,
  DeskJobEventEnvelope,
  DeskRunAck,
} from "@vibecontrols/plugin-sdk/desk";
import {
  createMemoryDeskBackend,
  runDeskContractSuite,
} from "@vibecontrols/plugin-sdk/desk/testing";

import { registerDeskCommands } from "../cli.js";
import { ConsentStore } from "../consent.js";
import { LOCAL_RUN_DIR, LocalRuns, runFromCli } from "../local-run.js";
import {
  DESK_CONFIG,
  DeskManager,
  type DeskSafetyHooks,
  type DeskUserInput,
} from "../manager.js";
import { DeskRemote } from "../remote.js";
import { createDeskRoutes } from "../routes.js";
import { DeskRunner, type DeskRunnerOptions } from "../run.js";
import type { JobBridge } from "../run-events.js";
import { DeskSafety } from "../safety.js";
import { fakeHost, solidPng, tempDir } from "./helpers.js";

const APP = "notepad.exe";
const uia = (role: string, name: string) => ({
  methods: [
    {
      kind: "uia" as const,
      app: APP,
      path: [
        { role: "Window", name: "Untitled - Notepad" },
        { role, name },
      ],
    },
  ],
});
const EDIT = uia("Edit", "Text editor");

const script = (
  steps: DesktopUiStep[],
  extra: Partial<DesktopUiScript> = {},
): DesktopUiScript => ({
  scriptVersion: 1,
  surface: "desktop",
  steps,
  ...extra,
});

const write = (id: string, value: string): DesktopUiStep => ({
  id,
  action: "setValue",
  target: EDIT,
  value,
});
const wait = (id: string, milliseconds: number): DesktopUiStep => ({
  id,
  action: "waitFor",
  milliseconds,
});

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

interface SetupOptions {
  kind?: string;
  config?: Record<string, string>;
  limits?: DeskRunnerOptions["limits"];
  /** Approve the workflow beforehand (default: a workspace robot). */
  robot?: { apps?: string[] | null; shell?: boolean } | false;
  wrap?: (desk: DeskBackend) => Partial<DeskBackend> & Record<string, unknown>;
  bridge?: boolean;
}

async function setup(options: SetupOptions = {}) {
  const dataDir = tempDir();
  const config: Record<string, string> = {
    [DESK_CONFIG.remoteControl]: "on",
    ...options.config,
  };
  const h = fakeHost(config);
  const memory = createMemoryDeskBackend();
  const values: string[] = [];
  let personInput: ((input: DeskUserInput) => void) | null = null;
  const hooks: DeskSafetyHooks = {
    enforcesAppScope: true,
    activeApp: async () => ({ name: "Notepad", bundleId: APP }),
    onUserInput: (listener) => {
      personInput = listener;
      return () => (personInput = null);
    },
  };
  const desk: DeskBackend = {
    kind: options.kind ?? "windows",
    actions: memory.actions,
    capabilities: () => memory.capabilities!(),
    act: (action, context) => {
      // The memory desk redacts values in its own record.
      if (action.type === "set_value") values.push(action.value);
      return memory.act(action, context);
    },
  };
  const backend = { ...desk, ...hooks, ...options.wrap?.(desk) };
  h.providers.set("desk-test", backend);
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  if (options.robot !== false) {
    const { apps = [APP, "notepad"], shell = false } = options.robot ?? {};
    store.enrolRobot("pool", apps, shell);
  }
  const safety = new DeskSafety({ store, manager, pollMs: 20 });
  safety.start(h.host);

  const events: DeskJobEventEnvelope[] = [];
  const contact = { age: 0 as number | null };
  const bridge: JobBridge = {
    publishJobEvent: (envelope) => {
      events.push(envelope);
      return "sent";
    },
    connectionEpoch: () => 1,
    contactAgeMs: () => contact.age,
  };
  const runner = new DeskRunner({
    manager,
    safety,
    bridge: () => (options.bridge === false ? null : bridge),
    limits: { quiesceMs: 100, ...options.limits },
  });
  const remote = new DeskRemote(manager, safety, undefined, runner);
  cleanups.push(() => {
    runner.stop();
    safety.stop();
    rmSync(dataDir, { recursive: true, force: true });
  });

  let jobs = 0;
  const request = (
    body: DesktopUiScript,
    over: Record<string, unknown> = {},
  ) => {
    jobs += 1;
    return {
      deskContractVersion: 3,
      jobId: `job-${jobs}`,
      deskId: "default",
      fencingToken: "5",
      idempotencyKey: `key-${jobs}`,
      subject: {
        subjectKind: "workflow",
        subjectRef: "inv",
        subjectVersion: "1",
        displayName: "Invoices",
        apps: [],
      },
      script: body,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 20_000,
      ...over,
    };
  };
  const until = async (check: () => boolean, ms = 8_000) => {
    const deadline = Date.now() + ms;
    while (!check()) {
      if (Date.now() > deadline) {
        throw new Error(`not in time: ${JSON.stringify(events).slice(-1500)}`);
      }
      await Bun.sleep(5);
    }
  };
  const find = <K extends DeskJobEvent["kind"]>(kind: K) =>
    events
      .map((e) => e.event)
      .find((e): e is Extract<DeskJobEvent, { kind: K }> => e.kind === kind);
  /** Wait until the job is over on the machine, then for its last event. */
  const end = async (jobId = "job-1") => {
    const last = () =>
      events.find((e) => e.jobId === jobId && e.event.kind === "finished");
    await until(() => runner.current() === null);
    await until(() => last() !== undefined, 15_000);
    return last()!.event as Extract<DeskJobEvent, { kind: "finished" }>;
  };
  const typed = () => [...values];
  return {
    ...h,
    dataDir,
    manager,
    store,
    safety,
    runner,
    remote,
    memory,
    events,
    contact,
    request,
    until,
    find,
    end,
    typed,
    person: (input: DeskUserInput) => personInput?.(input),
  };
}

const codeOf = (ack: DeskRunAck) => ack.error?.code;

describe("a script over the bridge", () => {
  it("runs every step, reports events and checkpoints, and returns outputs", async () => {
    const t = await setup();
    const sessionEvents: Array<{
      event: string;
      holderKind?: string;
      reason?: string;
    }> = [];
    t.safety.onSessionEvent((e) => {
      sessionEvents.push({
        event: e.event,
        ...(e.holderKind ? { holderKind: e.holderKind } : {}),
        ...(e.reason ? { reason: e.reason } : {}),
      });
    });
    const ack = await t.remote.run(
      t.request(
        script(
          [
            { id: "open", action: "openApp", app: APP },
            {
              id: "write",
              action: "setValue",
              target: EDIT,
              value: { input: "text" },
            },
            {
              id: "read",
              action: "get",
              target: EDIT,
              what: "value",
              saveAs: "typed",
            },
          ],
          {
            inputs: [{ name: "text", type: "text" }],
            outputs: [{ name: "typed", value: { var: "typed" } }],
          },
        ),
        { inputs: { text: "Invoice 42" } },
      ),
    );
    expect(ack).toEqual({ jobId: "job-1", accepted: true });
    expect(await t.end()).toMatchObject({
      status: "succeeded",
      outputs: { typed: "Invoice 42" },
      stepCount: 3,
    });
    expect(t.find("started")).toMatchObject({
      sessionKey: "default",
      provider: "desk-test",
      stepCount: 3,
    });
    expect(t.events.map((e) => e.seq)).toEqual(t.events.map((_, i) => i + 1));
    expect(sessionEvents).toEqual([
      { event: "started", holderKind: "workflow" },
      { event: "ended", holderKind: "workflow", reason: "script_ended" },
    ]);
    expect(t.safety.current()).toBeNull();
    const audited = t.audit.map((a) => a.event);
    expect(audited).toContain("desk.run.started");
    expect(audited).toContain("desk.run.finished");
    // What a step types is never audited.
    expect(JSON.stringify(t.audit)).not.toContain("Invoice 42");
  }, 20_000);

  it("resumes after a checkpoint, and at the clean-up after the last step", async () => {
    const t = await setup();
    const body = script(
      [
        write("a", "one"),
        { ...write("b", ""), value: { var: "v" } } as DesktopUiStep,
      ],
      {
        variables: [{ name: "v" }],
        cleanup: [{ id: "close", action: "closeApp", app: APP }],
      },
    );
    const checkpoint = { stepIndex: 0, vars: { v: "kept" } };
    await t.remote.run(t.request(body, { startAtStep: 1, checkpoint }));
    await t.until(() => t.runner.current() === null);
    expect(t.typed()).toEqual(["kept"]);

    t.memory.calls.length = 0;
    await t.remote.run(t.request(body, { startAtStep: 2, fencingToken: "6" }));
    await t.until(() => t.runner.current() === null);
    expect(t.memory.calls[0]?.type).toBe("close_app");

    const noCleanup = script([write("a", "one")]);
    const withOutput = {
      ...noCleanup,
      outputs: [{ name: "v", value: { var: "v" } }],
    };
    await t.remote.run(
      t.request(withOutput, { startAtStep: 1, fencingToken: "7", checkpoint }),
    );
    expect(await t.end("job-3")).toMatchObject({
      status: "succeeded",
      outputs: { v: "kept" },
    });
    expect(t.typed()).toEqual(["kept"]);
    expect(
      codeOf(
        await t.remote.run(
          t.request(noCleanup, { startAtStep: 2, fencingToken: "8" }),
        ),
      ),
    ).toBe("UNSUPPORTED_ON_DESK");
  });

  it("answers a repeated key with the first answer and acts once", async () => {
    const t = await setup();
    const request = t.request(script([write("a", "one")]));
    await t.remote.run(request);
    const running = await t.remote.run(request);
    expect(running).toEqual({ jobId: "job-1", accepted: true, replay: true });
    await t.end();
    const before = t.events.length;
    expect((await t.remote.run(request)).replay).toBe(true);
    await t.until(() => t.events.length > before);
    expect(t.events.at(-1)?.event.kind).toBe("finished");
    expect(t.typed()).toEqual(["one"]);
  }, 20_000);

  it("reports a failed step with its desk code", async () => {
    const t = await setup();
    await t.remote.run(
      t.request(
        script([
          {
            id: "gone",
            action: "invoke",
            target: uia("Button", "Gone"),
            timeoutMs: 20,
          },
        ]),
      ),
    );
    expect(await t.end()).toMatchObject({
      status: "failed",
      failedStep: "gone",
      error: { code: "ELEMENT_NOT_FOUND" },
    });
    expect(t.find("step_failed")).toMatchObject({
      stepId: "gone",
      stepPath: "0",
    });
  }, 20_000);

  it("refuses a malformed request and a desk that runs no scripts", async () => {
    const t = await setup();
    const bad = t.request(script([]), { timeoutMs: 1 });
    await expect(t.remote.run(bad)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(t.remote.resume({})).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    // A local script's approval never admits a request from the server.
    const posing = t.request(script([]));
    posing.subject = { ...posing.subject, subjectRef: "local.report" };
    await expect(t.remote.run(posing)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(t.remote.cancel({})).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    const old = new DeskRemote(t.manager, t.safety);
    await expect(old.cancel({ jobId: "x" })).rejects.toMatchObject({
      code: "DESK_OFFLINE",
    });
  });
});

describe("the checks before the first step", () => {
  const one = script([write("a", "one")]);

  it("kill switch, then remote control, then the fence, then consent", async () => {
    const t = await setup({ robot: false });
    await t.manager.raiseFence("default", "9");
    t.config[DESK_CONFIG.remoteControl] = "off";
    t.safety.kill("test");
    expect(codeOf(await t.remote.run(t.request(one)))).toBe("KILL_SWITCH");
    t.safety.resume();
    expect(codeOf(await t.remote.run(t.request(one)))).toBe(
      "LOCAL_CONSENT_OFF",
    );
    // Nothing is recorded for the person while remote control is off.
    expect(t.store.read().pendingSubjects).toBeUndefined();
    t.config[DESK_CONFIG.remoteControl] = "on";
    expect(codeOf(await t.remote.run(t.request(one)))).toBe(
      "STALE_FENCING_TOKEN",
    );
    const ack = await t.remote.run(t.request(one, { fencingToken: "9" }));
    expect(ack.error).toMatchObject({
      code: "CONSENT_REQUIRED",
      message:
        "the person at this machine has not approved FluidGrids workflow Invoices",
    });
    expect(Object.keys(t.store.read().pendingSubjects ?? {})).toEqual([
      "workflow:inv",
    ]);
    expect(t.memory.calls).toEqual([]);
  });

  it("a locked, missing or silent session", async () => {
    let sessions: () => Promise<unknown> = async () => [
      { locked: true, interactive: true },
    ];
    const t = await setup({
      wrap: () => ({ sessions: () => sessions() }),
      limits: { sessionsMs: 50 },
    });
    const reason = async () =>
      (await t.remote.run(t.request(one))).error?.detail?.["reason"];
    expect(await reason()).toBe("locked");
    sessions = async () => [];
    expect(await reason()).toBe("no_session");
    sessions = () => new Promise(() => undefined);
    expect(await reason()).toBe("session_unknown");
    sessions = async () => [{ locked: false, interactive: true }];
    expect((await t.remote.run(t.request(one))).accepted).toBe(true);
  });

  it("schema, script and what the desk can do", async () => {
    const t = await setup();
    const refusal = async (over: Record<string, unknown>, body = one) =>
      (await t.remote.run(t.request(body, over))).error;
    expect(await refusal({ schemaHash: "other" })).toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
      detail: { schemaHash: "other" },
    });
    expect(await refusal({ script: { steps: 1 } })).toMatchObject({
      detail: { reason: "invalid_script" },
    });
    // Secrets need the one-time references of P2-17c.
    const secret = script([
      {
        id: "s",
        action: "typeSecret",
        target: EDIT,
        secretRef: "r",
        expectedOrigin: "https://a.test",
      },
    ]);
    expect((await refusal({}, secret))?.code).toBe("UNSUPPORTED_ON_DESK");
    // A terminal step this desk cannot run (TM10), even next to valid steps.
    const terminal = {
      scriptVersion: 1,
      surface: "desktop",
      steps: [
        write("a", "never typed"),
        { id: "t", action: "terminal.key", key: "ENTER" },
      ],
    };
    expect(await refusal({ script: terminal })).toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
      detail: {
        reason: "terminal_step",
        step: "1",
        action: "terminal.key",
        terminalReason: "NO_TERMINAL_TARGET",
      },
    });
    expect(t.typed()).toEqual([]);
    expect(await refusal({ provider: "nope" })).toMatchObject({
      code: "DESK_OFFLINE",
    });
  });

  it("one script at a time, and not while a Steward is in control", async () => {
    const t = await setup();
    await t.remote.run(t.request(script([wait("w", 5_000)])));
    const second = await t.remote.run(t.request(one, { fencingToken: "6" }));
    expect(second.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { busyJobId: "job-1" },
    });
    t.remote.cancel({ jobId: "job-1" });
    await t.until(() => t.runner.current() === null);

    const s = await setup();
    const steward = {
      id: "ada",
      name: "Ada",
      grantId: "g",
      grantVersion: "1",
      apps: [APP],
    };
    const act = {
      steward,
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "k1",
      timeoutMs: 1_000,
      action: { type: "key", keys: ["a"] },
    };
    const signal = new AbortController().signal;
    await s.remote.act(act, { signal });
    s.store.approve("ada");
    expect(
      await s.remote.act({ ...act, idempotencyKey: "k2" }, { signal }),
    ).toMatchObject({ ok: true });
    expect((await s.remote.run(s.request(one))).error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "in_use" },
    });
  });

  it("an agent that is too old, or out of contact", async () => {
    const old = await setup({ bridge: false });
    expect((await old.remote.run(old.request(one))).error?.detail).toEqual({
      reason: "agent_outdated",
    });
    const t = await setup();
    t.contact.age = 31_000;
    expect((await t.remote.run(t.request(one))).error?.detail).toEqual({
      reason: "bridge_lost",
    });
  });
});

describe("shell steps (DR5b)", () => {
  const command = script([
    { id: "c", action: "runCommand", command: "echo hi" },
  ]);
  const file = script([
    { id: "f", action: "fileWrite", path: "a.txt", content: "x" },
  ]);
  const terminal = script([{ id: "o", action: "openApp", app: "powershell" }]);

  it("need the request, the person's permission and the machine setting", async () => {
    for (const body of [command, file, terminal]) {
      const no = await setup({ robot: { apps: null } });
      expect(
        codeOf(await no.remote.run(no.request(body, { allowShell: true }))),
      ).toBe("SHELL_NOT_ALLOWED");
      const yes = await setup({ robot: { apps: null, shell: true } });
      expect(codeOf(await yes.remote.run(yes.request(body)))).toBe(
        "SHELL_NOT_ALLOWED",
      );
      yes.config[DESK_CONFIG.allowShell] = "off";
      expect(
        codeOf(await yes.remote.run(yes.request(body, { allowShell: true }))),
      ).toBe("SHELL_NOT_ALLOWED");
      expect(await yes.runner.defaultCapabilities()).toMatchObject({
        allowShell: false,
      });
      yes.config[DESK_CONFIG.allowShell] = "";
      expect(
        (await yes.remote.run(yes.request(body, { allowShell: true })))
          .accepted,
      ).toBe(true);
      expect(await yes.runner.defaultCapabilities()).toMatchObject({
        allowShell: true,
      });
    }
  });
});

describe("the app allow list", () => {
  it("holds for a script's actions and hides other apps' windows", async () => {
    const t = await setup({ robot: { apps: [APP] } });
    t.memory.calls.length = 0;
    await t.remote.run(
      t.request(
        script(
          [
            { id: "list", action: "listWindows", saveAs: "w" },
            { id: "open", action: "openApp", app: "calc.exe" },
          ],
          { outputs: [{ name: "w", value: { var: "w" } }] },
        ),
      ),
    );
    expect(await t.end()).toMatchObject({
      status: "failed",
      failedStep: "open",
      error: {
        code: "DESK_UNAVAILABLE",
        detail: { deskCode: "LOCAL_CONSENT_OFF" },
      },
    });
    expect(t.memory.calls.map((c) => c.type)).not.toContain("open_app");
    expect(t.audit).toContainEqual({
      event: "desk.app.refused",
      payload: expect.objectContaining({ action: "open_app", app: "calc.exe" }),
    });
    const checkpoint = t.find("checkpoint");
    const windows = checkpoint?.vars["w"];
    expect(Array.isArray(windows) && windows.every((w) => w.app === APP)).toBe(
      true,
    );
  }, 20_000);
});

describe("cancel", () => {
  it("stops between actions, runs the clean-up and ends cancelled", async () => {
    const t = await setup();
    await t.remote.run(
      t.request(
        script([write("a", "one"), wait("w", 5_000), write("b", "two")], {
          cleanup: [{ id: "close", action: "closeApp", app: APP }],
        }),
      ),
    );
    await t.until(() => t.typed().length === 1);
    expect(await t.remote.cancel({ jobId: "job-1" })).toEqual({
      ok: true,
      jobId: "job-1",
      cancelled: true,
    });
    expect((await t.remote.cancel({ jobId: "job-1" })).cancelled).toBe(true);
    expect(await t.end()).toMatchObject({ status: "cancelled" });
    expect(t.typed()).toEqual(["one"]);
    expect(t.memory.calls.at(-1)?.type).toBe("close_app");
    expect((await t.remote.cancel({ jobId: "job-1" })).cancelled).toBe(false);
  }, 20_000);

  it("starts no further action of the step it lands in", async () => {
    const found = Promise.withResolvers<void>();
    const t = await setup({
      wrap: (desk) => ({
        act: async (action, context) => {
          if (action.type === "find") await found.promise;
          return desk.act(action, context);
        },
      }),
    });
    await t.remote.run(t.request(script([write("pay", "one")])));
    await t.until(() => t.safety.current() !== null);
    await Bun.sleep(30);
    await t.remote.cancel({ jobId: "job-1" });
    found.resolve();
    expect((await t.end()).status).toBe("cancelled");
    expect(t.typed()).toEqual([]);
  }, 20_000);

  it("does not wait for an action, or a clean-up, that hangs", async () => {
    const t = await setup({
      limits: { cancelActionMs: 50, cancelMs: 300 },
      wrap: (desk) => ({
        act: (action, context) =>
          action.type === "set_value" || action.type === "close_app"
            ? new Promise(() => undefined)
            : desk.act(action, context),
      }),
    });
    await t.remote.run(
      t.request(
        script([write("a", "one")], {
          cleanup: [{ id: "c", action: "closeApp", app: APP }],
        }),
      ),
    );
    await t.until(() => t.memory.calls.length > 0);
    const at = Date.now();
    await t.remote.cancel({ jobId: "job-1" });
    await t.until(() => t.runner.current() === null);
    expect(Date.now() - at).toBeLessThan(2_000);
    expect((await t.end()).status).toBe("cancelled");
  }, 20_000);
});

describe("stopping at once", () => {
  it("the kill switch ends a script within a second, without clean-up", async () => {
    const t = await setup();
    await t.remote.run(
      t.request(
        script([write("a", "one"), wait("w", 10_000)], {
          cleanup: [{ id: "c", action: "closeApp", app: APP }],
        }),
      ),
    );
    await t.until(() => t.typed().length === 1);
    const at = Date.now();
    // As `vibe desk kill` does it: from another process, through the file.
    new ConsentStore(t.dataDir).engageKillSwitch("cli");
    await t.until(() => t.runner.current() === null);
    expect(Date.now() - at).toBeLessThan(1_000);
    expect(await t.end()).toMatchObject({
      status: "failed",
      error: { code: "KILL_SWITCH" },
    });
    expect(t.memory.calls.map((c) => c.type)).not.toContain("close_app");
  }, 20_000);

  it("leaving the robot pool ends its script", async () => {
    const t = await setup();
    await t.remote.run(t.request(script([wait("w", 10_000)])));
    await t.until(() => t.safety.current() !== null);
    t.store.leaveRobot();
    expect(await t.end()).toMatchObject({
      status: "failed",
      error: { code: "CONSENT_REQUIRED" },
    });
  }, 20_000);

  it("a newer lease for another workflow ends it", async () => {
    const t = await setup();
    await t.remote.run(t.request(script([wait("w", 10_000)])));
    await t.until(() => t.safety.current() !== null);
    const { subject } = t.request(script([]));
    await t.remote.act(
      {
        deskContractVersion: 3,
        subject: { ...subject, subjectRef: "other" },
        deskId: "default",
        fencingToken: "6",
        idempotencyKey: "k",
        timeoutMs: 1_000,
        action: { type: "key", keys: ["a"] },
      },
      { signal: new AbortController().signal },
    );
    expect((await t.end()).error?.code).toBe("LEASE_PREEMPTED");
  }, 20_000);

  it("ends when the plugin stops, and then starts nothing", async () => {
    const t = await setup();
    await t.remote.run(t.request(script([wait("w", 10_000)])));
    t.runner.stop();
    await t.until(() => t.runner.current() === null);
    expect(codeOf(await t.remote.run(t.request(script([]))))).toBe(
      "DESK_OFFLINE",
    );
  });

  it("the session does not go idle while a script waits", async () => {
    const t = await setup();
    await t.remote.run(t.request(script([wait("w", 300)])));
    await t.until(() => t.safety.current() !== null);
    Reflect.set(t.safety, "now", () => Date.now() + 60 * 60_000);
    expect(t.safety.current()).not.toBeNull();
    Reflect.set(t.safety, "now", Date.now);
    expect((await t.end()).status).toBe("succeeded");
  }, 20_000);
});

describe("losing the bridge", () => {
  it("holds the next action, and goes on when contact is back", async () => {
    const t = await setup({
      limits: { contactHoldMs: 100, contactLostMs: 5_000 },
    });
    await t.remote.run(
      t.request(script([write("a", "one"), wait("w", 200), write("b", "two")])),
    );
    await t.until(() => t.typed().length === 1);
    t.contact.age = 200;
    await Bun.sleep(600);
    expect(t.typed()).toEqual(["one"]);
    t.contact.age = 0;
    await t.until(() => t.typed().length === 2);
  });

  it("ends the script without clean-up once contact is lost", async () => {
    const t = await setup({
      limits: { contactHoldMs: 100, contactLostMs: 200 },
    });
    await t.remote.run(
      t.request(
        script([wait("w", 10_000)], {
          cleanup: [{ id: "c", action: "closeApp", app: APP }],
        }),
      ),
    );
    t.contact.age = null;
    await t.until(() => t.runner.current() === null);
    t.contact.age = 0;
    expect(await t.end()).toMatchObject({
      status: "failed",
      error: { code: "DESK_UNAVAILABLE", detail: { reason: "bridge_lost" } },
    });
    expect(t.memory.calls).toEqual([]);
  }, 20_000);
});

describe("takeover and hand back", () => {
  /** A desk whose first `set_value` hangs until it is aborted. */
  const slowDesk = (aborted: string[]) => (desk: DeskBackend) => {
    let first = true;
    return {
      act: ((action, context) => {
        if (action.type !== "set_value" || !first)
          return desk.act(action, context);
        first = false;
        return new Promise((resolve) =>
          context.signal.addEventListener("abort", () => {
            aborted.push("set_value");
            // A provider takes a moment to let go of the screen.
            setTimeout(resolve, 60, {
              ok: false,
              error: { code: "TIMEOUT", message: "aborted" },
            });
          }),
        );
      }) satisfies DeskBackend["act"],
    };
  };

  it("pauses the running action, refuses input until paused, and runs the step again", async () => {
    const aborted: string[] = [];
    const t = await setup({ wrap: slowDesk(aborted) });
    await t.remote.run(
      t.request(script([write("a", "one"), write("b", "two")])),
    );
    await t.until(() => t.memory.calls.some((c) => c.type === "find"));
    await Bun.sleep(30);

    await t.remote.fence({ deskId: "default", fencingToken: "8" });
    const input = () =>
      t.manager.input(
        "default",
        "8",
        { type: "key", keys: ["a"] },
        { timeoutMs: 500 },
      );
    expect(await input()).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    await t.until(() => t.runner.current()?.paused === true);
    expect(aborted).toEqual(["set_value"]);
    expect((await input()).ok).toBe(true);
    expect(await t.remote.sessions()).toEqual({ ok: true, sessions: [] });
    await Bun.sleep(100);
    expect(t.typed()).toEqual([]);

    // A token below the person's is refused; the next one hands it back.
    expect(
      await t.remote.resume({ jobId: "job-1", fencingToken: "7" }),
    ).toMatchObject({
      ok: false,
      error: { code: "STALE_FENCING_TOKEN" },
    });
    expect(
      await t.remote.resume({ jobId: "job-1", fencingToken: "9" }),
    ).toEqual({ ok: true, jobId: "job-1" });
    expect(
      await t.remote.resume({ jobId: "job-1", fencingToken: "10" }),
    ).toMatchObject({ ok: false });
    expect((await t.end()).status).toBe("succeeded");
    expect(t.typed()).toEqual(["one", "two"]);
    expect(t.find("paused")).toMatchObject({ reason: "takeover", stepId: "a" });
    expect(t.find("resumed")).toBeDefined();
  }, 20_000);

  it("pauses for the person's own input and goes on after the hand back", async () => {
    const t = await setup();
    await t.remote.run(
      t.request(script([write("a", "one"), wait("w", 150), write("b", "two")])),
    );
    await t.until(() => t.typed().length === 1);
    t.person({ kind: "pointer" });
    await t.until(() => t.runner.current()?.paused === true);
    expect(t.safety.current()).toBeNull();
    await Bun.sleep(300);
    expect(t.typed()).toEqual(["one"]);
    t.config[DESK_CONFIG.remoteControl] = "off";
    expect(
      await t.remote.resume({ jobId: "job-1", fencingToken: "6" }),
    ).toMatchObject({
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    t.config[DESK_CONFIG.remoteControl] = "on";
    expect(
      (await t.remote.resume({ jobId: "job-1", fencingToken: "6" })).ok,
    ).toBe(true);
    expect((await t.end()).status).toBe("succeeded");
    expect(t.typed()).toEqual(["one", "two"]);
    expect(t.find("paused")?.reason).toBe("user_input");
  }, 20_000);

  it("a paused job can be cancelled, and fails LEASE_PREEMPTED at its deadline", async () => {
    const t = await setup();
    const body = script([wait("w", 10_000)], {
      cleanup: [{ id: "c", action: "closeApp", app: APP }],
    });
    await t.remote.run(t.request(body));
    await t.until(() => t.safety.current() !== null);
    await t.remote.fence({ deskId: "default", fencingToken: "8" });
    await t.until(() => t.runner.current()?.paused === true);
    await t.remote.cancel({ jobId: "job-1" });
    await t.until(() => t.runner.current() === null);
    expect(t.memory.calls).toEqual([]);

    const late = await setup();
    await late.remote.run(late.request(body, { timeoutMs: 1_000 }));
    await late.until(() => late.safety.current() !== null);
    await late.remote.fence({ deskId: "default", fencingToken: "8" });
    expect(await late.end()).toMatchObject({
      status: "failed",
      error: { code: "LEASE_PREEMPTED" },
    });
    expect(
      await late.remote.resume({ jobId: "job-1", fencingToken: "9" }),
    ).toMatchObject({ ok: false });
  }, 20_000);
});

describe("screenshots (DR10)", () => {
  const failing = script([
    {
      id: "gone",
      action: "invoke",
      target: uia("Button", "Gone"),
      timeoutMs: 20,
    },
  ]);
  const shot = (text?: string) => (desk: DeskBackend) => ({
    act: ((action, context) =>
      action.type === "screenshot"
        ? Promise.resolve({
            ok: true,
            screenshotPng: solidPng(64, 48),
            ...(text ? { text } : {}),
          })
        : desk.act(action, context)) satisfies DeskBackend["act"],
  });

  it("sends a failure screenshot of a desk that masked it", async () => {
    for (const kind of ["x11", "windows"] as const) {
      const t = await setup({ kind, wrap: shot() });
      await t.remote.run(t.request(failing));
      await t.end();
      const sent = t.find("screenshot");
      expect(sent).toMatchObject({
        stepId: "gone",
        reason: "failure",
        mime: "image/jpeg",
      });
      expect(sent!.dataBase64.length).toBeLessThanOrEqual(512 * 1024);
    }
  }, 30_000);

  it("sends none when the desk could not mask, or does not mask reliably", async () => {
    for (const [kind, text] of [
      ["x11", "secret fields were not masked"],
      [
        "windows",
        "secret fields were not masked: UI Automation is unavailable",
      ],
      ["macos", undefined],
    ] as const) {
      const t = await setup({ kind, wrap: shot(text) });
      await t.remote.run(t.request(failing));
      await t.end();
      expect(t.find("screenshot")).toBeUndefined();
      expect(t.find("log")?.message).toContain("are not sent");
    }
  }, 30_000);

  it("takes none when they are off", async () => {
    const calls: string[] = [];
    const t = await setup({
      kind: "x11",
      wrap: (desk) => ({
        act: (action, context) => {
          calls.push(action.type);
          return desk.act(action, context);
        },
      }),
    });
    await t.remote.run(t.request(failing, { screenshots: "off" }));
    await t.end();
    expect(calls).not.toContain("screenshot");
  }, 20_000);
});

describe("capabilities, sessions and health", () => {
  it("add to health only for a version 3 caller", async () => {
    const session = { sessionKey: "default", locked: false, interactive: true };
    const t = await setup({
      wrap: () => ({ sessions: async () => [session] }),
    });
    expect(Object.keys(await t.remote.health())).toEqual([
      "ready",
      "remoteControl",
      "killSwitch",
      "providers",
      "providerNames",
      "providerCount",
      "pauseOnInput",
      "inControl",
    ]);
    const health = await t.remote.health({
      payload: { deskContractVersion: 3 },
    });
    expect(health).toMatchObject({
      deskContractVersion: 3,
      providers: ["desk-test"],
      providerNames: ["desk-test"],
      providerCount: 1,
      capabilities: {
        deskContractVersion: 3,
        scriptSchemaHashes: [DESKTOP_SCRIPT_SCHEMA_HASH],
        sessions: true,
      },
      sessions: [{ sessionKey: "default", busy: null }],
      missingPermissions: [],
      permissions: { missing: [] },
      screenSize: null,
    });
    expect(JSON.stringify(health)).not.toContain("secret_fill");
    await t.remote.run(t.request(script([wait("w", 5_000)])));
    await t.until(() => t.safety.current() !== null);
    expect((await t.remote.sessions()).sessions[0]?.busy).toEqual({
      jobId: "job-1",
      holderKind: "workflow",
    });
    t.config[DESK_CONFIG.remoteControl] = "off";
    expect((await t.remote.sessions()).sessions).toEqual([]);
    expect(t.manager.listProviders()[0]?.capabilities?.targetKinds).toContain(
      "selector",
    );
  });

  it("releases the workflow safety session immediately on finish, failure, cancel, and kill so sequential workflows are never blocked (BOFF-16845)", async () => {
    const session = { sessionKey: "default", locked: false, interactive: true };
    const indicators: Array<unknown> = [];
    const t = await setup({
      kind: "windows",
      wrap: () => ({
        sessions: async () => [session],
        showIndicator: (state) => {
          indicators.push(state);
        },
      }),
    });

    // 1. Succeeded remote workflow releases immediately; sequential job runs right away.
    const ack1 = await t.remote.run(t.request(script([write("a", "first")])));
    expect(ack1).toEqual({ jobId: "job-1", accepted: true });
    expect((await t.end("job-1")).status).toBe("succeeded");
    expect(t.safety.current()).toBeNull();
    expect((await t.remote.sessions()).sessions).toMatchObject([
      { ...session, busy: null },
    ]);
    expect(indicators.at(-1)).toBeNull();

    const ack2 = await t.remote.run(
      t.request(script([write("b", "second")]), { fencingToken: "6" }),
    );
    expect(ack2).toEqual({ jobId: "job-2", accepted: true });
    expect((await t.end("job-2")).status).toBe("succeeded");
    expect(t.safety.current()).toBeNull();
    expect((await t.remote.sessions()).sessions[0]?.busy).toBeNull();
    expect(t.typed()).toEqual(["first", "second"]);

    // 2. Failed remote workflow releases immediately.
    const failing = script([
      {
        id: "missing",
        action: "invoke",
        target: uia("Button", "Missing"),
        timeoutMs: 20,
      },
    ]);
    const ack3 = await t.remote.run(t.request(failing, { fencingToken: "7" }));
    expect(ack3).toEqual({ jobId: "job-3", accepted: true });
    expect((await t.end("job-3")).status).toBe("failed");
    expect(t.safety.current()).toBeNull();
    expect((await t.remote.sessions()).sessions[0]?.busy).toBeNull();

    // 3. Cancelled remote workflow releases immediately (while running).
    const ack4 = await t.remote.run(
      t.request(script([wait("w", 10_000)]), { fencingToken: "8" }),
    );
    expect(ack4).toEqual({ jobId: "job-4", accepted: true });
    await t.until(() => t.safety.current() !== null);
    expect((await t.remote.sessions()).sessions[0]?.busy).toEqual({
      jobId: "job-4",
      holderKind: "workflow",
    });
    await t.remote.cancel({ jobId: "job-4" });
    expect((await t.end("job-4")).status).toBe("cancelled");
    expect(t.safety.current()).toBeNull();
    expect((await t.remote.sessions()).sessions[0]?.busy).toBeNull();
    expect(indicators.at(-1)).toBeNull();

    // 4. Cancelled paused workflow (after desk.fence takeover) releases immediately.
    const ack5 = await t.remote.run(
      t.request(script([wait("w", 10_000)]), { fencingToken: "9" }),
    );
    expect(ack5).toEqual({ jobId: "job-5", accepted: true });
    await t.until(() => t.safety.current() !== null);
    await t.remote.fence({ deskId: "default", fencingToken: "10" });
    await t.until(() => t.runner.current()?.paused === true);
    await t.remote.cancel({ jobId: "job-5" });
    expect((await t.end("job-5")).status).toBe("cancelled");
    expect(t.safety.current()).toBeNull();
    expect((await t.remote.sessions()).sessions[0]?.busy).toBeNull();

    // 5. Killed remote workflow ends cleanly and leaves no stale busy session after resume.
    const ack6 = await t.remote.run(
      t.request(script([wait("w", 10_000)]), { fencingToken: "11" }),
    );
    expect(ack6).toEqual({ jobId: "job-6", accepted: true });
    await t.until(() => t.safety.current() !== null);
    t.safety.kill("test");
    await t.end("job-6");
    expect(t.safety.current()).toBeNull();
    t.safety.resume();
    expect((await t.remote.sessions()).sessions[0]?.busy).toBeNull();
  }, 30_000);

  it("keeps interactive Steward sessions active across actions and Steward script runs", async () => {
    const session = { sessionKey: "default", locked: false, interactive: true };
    const t = await setup({
      wrap: () => ({ sessions: async () => [session] }),
    });
    const steward = {
      id: "ada",
      name: "Ada",
      grantId: "g1",
      grantVersion: "1",
      apps: [APP],
    };
    const signal = new AbortController().signal;
    await t.remote.act(
      {
        steward,
        deskId: "default",
        fencingToken: "1",
        idempotencyKey: "s-pending",
        timeoutMs: 1_000,
        action: { type: "key", keys: ["a"] },
      },
      { signal },
    );
    t.store.approve("ada");

    // Interactive Steward desk.act starts and holds a steward session.
    expect(
      await t.remote.act(
        {
          steward,
          deskId: "default",
          fencingToken: "1",
          idempotencyKey: "s-act",
          timeoutMs: 1_000,
          action: { type: "key", keys: ["a"] },
        },
        { signal },
      ),
    ).toMatchObject({ ok: true });
    expect(t.safety.current()?.stewardId).toBe("ada");
    expect((await t.remote.sessions()).sessions[0]?.busy).toEqual({
      holderKind: "steward",
    });

    // A remote script run by that Steward does not tear down its interactive session.
    const ack = await t.remote.run({
      deskContractVersion: 3,
      jobId: "steward-job-1",
      deskId: "default",
      fencingToken: "2",
      idempotencyKey: "s-run",
      subject: {
        subjectKind: "steward",
        subjectRef: steward.id,
        displayName: steward.name,
        grantId: steward.grantId,
        grantVersion: steward.grantVersion,
        apps: steward.apps,
      },
      script: script([write("a", "by-steward")]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: false,
      timeoutMs: 20_000,
    });
    expect(ack).toEqual({ jobId: "steward-job-1", accepted: true });
    expect((await t.end("steward-job-1")).status).toBe("succeeded");
    expect(t.safety.current()?.stewardId).toBe("ada");
    expect((await t.remote.sessions()).sessions[0]?.busy).toEqual({
      holderKind: "steward",
    });
  }, 20_000);

  it("does not let an action aborted during authorize resurrect a finished workflow session", async () => {
    const t = await setup({ robot: false });
    const subject = {
      kind: "workflow" as const,
      ref: "inv",
      version: "1",
      name: "Invoices",
      apps: [APP],
    };
    t.store.recordPendingSubject(subject);
    const pendingSubject = t.store.read().pendingSubjects?.["workflow:inv"];
    if (!pendingSubject) throw new Error("expected pending workflow subject");
    const { subjectDigest } = await import("../subjects.js");
    t.store.approveSubject("workflow", "inv", {
      request: subjectDigest("workflow:inv", pendingSubject),
      apps: [APP],
    });

    const controller = new AbortController();
    controller.abort();
    const res = await t.safety.run(
      subject,
      "desk-test",
      {
        deskId: "default",
        fencingToken: "1",
        idempotencyKey: "aborted-during-auth",
        timeoutMs: 1_000,
        action: { type: "focus_window", app: APP },
      },
      controller.signal,
    );
    expect(res).toMatchObject({
      ok: false,
      error: { code: "TIMEOUT" },
    });
    expect(t.safety.current()).toBeNull();
  });

  it("does not let a released script tear down a replacement session of the same workflow", async () => {
    const t = await setup({ robot: false });
    const broad = {
      kind: "workflow" as const,
      ref: "inv",
      version: "1",
      name: "Invoices",
      apps: [APP, "calc"],
    };
    t.store.recordPendingSubject(broad);
    const pendingSubject = t.store.read().pendingSubjects?.["workflow:inv"];
    if (!pendingSubject) throw new Error("expected pending workflow subject");
    const { subjectDigest } = await import("../subjects.js");
    t.store.approveSubject("workflow", "inv", {
      request: subjectDigest("workflow:inv", pendingSubject),
      apps: [APP, "calc"],
    });

    const releaseFirst = t.safety.beginScript(broad, {
      deskId: "default",
      provider: "desk-test",
      fencingToken: 1n,
    });
    if (typeof releaseFirst !== "function") {
      throw new Error("expected first beginScript to return a release handle");
    }
    const firstKey = t.safety.liveView()?.key;

    // A narrowed request for the same workflow/version replaces the ActiveSession.
    const narrowed = { ...broad, apps: [APP] };
    const releaseSecond = t.safety.beginScript(narrowed, {
      deskId: "default",
      provider: "desk-test",
      fencingToken: 2n,
    });
    if (typeof releaseSecond !== "function") {
      throw new Error("expected second beginScript to return a release handle");
    }
    const secondKey = t.safety.liveView()?.key;
    expect(secondKey).not.toBe(firstKey);

    // Releasing the superseded first script must not end the replacement session.
    releaseFirst(true);
    expect(t.safety.liveView()?.key).toBe(secondKey);
    expect(t.safety.current()).not.toBeNull();

    releaseSecond(true);
    expect(t.safety.current()).toBeNull();

    // Reverse release order: releasing the replacement session before the
    // superseded first script still ends the replacement session immediately.
    const releaseThird = t.safety.beginScript(broad, {
      deskId: "default",
      provider: "desk-test",
      fencingToken: 3n,
    });
    if (typeof releaseThird !== "function") {
      throw new Error("expected third beginScript to return a release handle");
    }
    const releaseFourth = t.safety.beginScript(narrowed, {
      deskId: "default",
      provider: "desk-test",
      fencingToken: 4n,
    });
    if (typeof releaseFourth !== "function") {
      throw new Error("expected fourth beginScript to return a release handle");
    }
    releaseFourth(true);
    expect(t.safety.current()).toBeNull();
    releaseThird(true);
    expect(t.safety.current()).toBeNull();
  });
});

describe("a script started on this machine", () => {
  const body = { name: "my script", script: script([write("a", "local")]) };

  async function local(options: SetupOptions = {}) {
    const t = await setup(options);
    const dir = join(t.dataDir, LOCAL_RUN_DIR);
    const localRuns = new LocalRuns(t.runner, t.manager, dir);
    t.safety.onTick(() => localRuns.poll());
    // The first tick only clears what an earlier daemon left.
    await t.safety.poll();
    const peer = { address: "127.0.0.1" };
    const app = createDeskRoutes(t.manager, t.safety, {
      runner: t.runner,
      localRuns,
      peerOf: () => peer.address,
    });
    const call = async (
      method: string,
      path: string,
      payload?: unknown,
      headers = {},
    ) => {
      const response = await app.handle(
        new Request(`http://localhost${path}`, {
          method,
          headers: { "content-type": "application/json", ...headers },
          ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
        }),
      );
      return {
        status: response.status,
        body: (await response.json()) as Record<string, unknown>,
      };
    };
    return { ...t, dir, call, peer };
  }

  it("runs through the route from this machine only (DR17)", async () => {
    const t = await local();
    const ended: string[] = [];
    t.safety.onSessionEvent((event) => {
      if (event.event === "ended" && event.reason) ended.push(event.reason);
    });
    expect((await t.call("POST", "/run", body, { "cf-ray": "x" })).status).toBe(
      403,
    );
    t.peer.address = "10.0.0.9";
    expect((await t.call("POST", "/run", body)).status).toBe(403);
    expect((await t.call("GET", "/run/x")).status).toBe(403);
    t.peer.address = "127.0.0.1";
    expect((await t.call("POST", "/run", { script: 1 })).status).toBe(400);
    expect((await t.call("POST", "/run", { ...body, apps: "x" })).status).toBe(
      400,
    );
    const ack = await t.call("POST", "/run", body);
    expect(ack.body).toMatchObject({ accepted: true });
    await t.until(() => t.runner.current() === null);
    const jobId = String(ack.body["jobId"]);
    const { events } = (await t.call("GET", `/run/${jobId}`)).body as {
      events: DeskJobEventEnvelope[];
    };
    expect(events.at(-1)?.event).toMatchObject({
      kind: "finished",
      status: "succeeded",
    });
    // Nothing follows a local script, so its session ends with it.
    expect(ended).toEqual(["script_ended"]);
    expect((await t.call("GET", "/run/other")).status).toBe(404);
    expect((await t.call("POST", `/run/${jobId}/cancel`)).body).toMatchObject({
      cancelled: false,
    });
    expect((await t.call("GET", "/capabilities")).body).toMatchObject({
      capabilities: { sessions: true },
    });
    expect((await t.call("GET", "/sessions")).body).toEqual({ sessions: [] });
    // The person's own input ends a local script: no server hands it back.
    const waiting = { script: script([wait("w", 10_000)]) };
    const second = (await t.call("POST", "/run", waiting)).body;
    await t.until(() => t.runner.current() !== null);
    await Bun.sleep(30);
    t.person({ kind: "keyboard" });
    await t.until(() => t.runner.current() === null);
    expect(
      t.runner.localEvents(String(second["jobId"]))?.at(-1)?.event,
    ).toMatchObject({ error: { code: "LEASE_PREEMPTED" } });
    // Nothing of a local script goes to the server.
    expect(t.events).toEqual([]);
  });

  function cli(t: { dataDir: string; store: ConsentStore }) {
    const out: string[] = [];
    let failed = false;
    const commands = new Map<
      string,
      (...args: unknown[]) => void | Promise<void>
    >();
    const at = (path: string) => ({
      command: (name: string) => at(`${path} ${name.split(" ")[0]}`.trim()),
      description: () => at(path),
      option: () => at(path),
      action: (fn: (...args: unknown[]) => void | Promise<void>) => {
        commands.set(path, fn);
        return at(path);
      },
    });
    registerDeskCommands(
      at(""),
      t.store,
      join(t.dataDir, "desk-session.json"),
      {
        out: (l) => out.push(l),
        err: (l) => out.push(l),
        fail: () => (failed = true),
      },
    );
    return {
      out,
      run: (name: string, ...args: unknown[]) => commands.get(name)!(...args),
      failed: () => failed,
    };
  }

  it("runs from the CLI once the person approved that script", async () => {
    const t = await local({ robot: false });
    const file = join(t.dataDir, "my script.json");
    writeFileSync(
      file,
      JSON.stringify({
        ...body.script,
        inputs: [{ name: "n" }],
        outputs: [{ name: "n", value: { input: "n" } }],
      }),
    );
    const options = { apps: `${APP},Notepad`, input: ["n=1=2"] };
    const first = cli(t);
    await first.run("desk run", file, options);
    expect(first.failed()).toBe(true);
    expect(first.out.join("\n")).toContain("CONSENT_REQUIRED");
    const [key, pending] = Object.entries(
      t.store.read().pendingSubjects ?? {},
    )[0]!;
    expect(key).toBe("workflow:local.my-script");
    expect(pending.apps).toEqual(["notepad", APP]);
    const { subjectDigest } = await import("../subjects.js");
    t.store.approveSubject("workflow", "local.my-script", {
      request: subjectDigest(key, pending),
    });

    const second = cli(t);
    await second.run("desk run", file, options);
    expect(second.failed()).toBe(false);
    expect(second.out.at(-1)).toBe('Outputs: {"n":"1=2"}');
    expect(t.typed()).toEqual(["local"]);

    const third = cli(t);
    await third.run("desk run", join(t.dataDir, "missing.json"), {});
    await third.run("desk run", file, { input: ["bad"] });
    expect(third.failed()).toBe(true);
    expect(third.out.at(-1)).toBe("--input takes name=value");
  }, 20_000);

  it("stops the script when the CLI is interrupted, and cleans up old files", async () => {
    const t = await local();
    const stale = join(
      t.dataDir,
      LOCAL_RUN_DIR,
      "00000000-0000-4000-8000-000000000000.json",
    );
    mkdirSync(t.dir, { recursive: true });
    writeFileSync(stale, "{}");
    new LocalRuns(t.runner, t.manager, t.dir).poll();
    expect(existsSync(stale)).toBe(false);
    expect(t.runner.current()).toBeNull();
    const stop = new AbortController();
    const lines: string[] = [];
    const running = runFromCli(
      t.dir,
      { script: script([wait("w", 10_000)]) },
      (line) => {
        lines.push(JSON.stringify(line));
        if ("ack" in line) stop.abort();
      },
      { signal: stop.signal, pollMs: 10 },
    );
    await running;
    expect(lines.at(-1)).toContain('"cancelled"');
  }, 20_000);

  it("stops a script whose CLI gave up while it was being checked", async () => {
    const t = await local({
      wrap: () => ({
        sessions: async () => {
          await Bun.sleep(200);
          return [{ locked: false, interactive: true }];
        },
      }),
    });
    const stop = new AbortController();
    const lines: string[] = [];
    setTimeout(() => stop.abort(), 60);
    await runFromCli(
      t.dir,
      { script: script([wait("w", 10_000)]) },
      (line) => lines.push(JSON.stringify(line)),
      { signal: stop.signal, pollMs: 10 },
    );
    expect(lines.at(-1)).toContain('"cancelled"');
  }, 20_000);

  it("says when no agent takes the script", async () => {
    const dir = join(tempDir(), LOCAL_RUN_DIR);
    cleanups.push(() =>
      rmSync(join(dir, ".."), { recursive: true, force: true }),
    );
    const lines: unknown[] = [];
    await runFromCli(dir, {}, (line) => lines.push(line), {
      startMs: 20,
      pollMs: 5,
    });
    expect(lines).toEqual([
      { error: "the agent did not take the script; is it running?" },
    ]);
  });

  it("names everything the kill switch withdrew (BOFF-19281)", async () => {
    const t = await setup({ robot: false });
    const plain = cli(t);
    await plain.run("desk kill");
    expect(plain.out[0]).toContain(
      "every Steward, FluidGrids workflow and FluidGrids automation must be approved again.",
    );
    expect(plain.out[0]).not.toContain("robot");
    t.store.releaseKillSwitch();
    t.store.enrolRobot("pool", null, false);
    const robot = cli(t);
    await robot.run("desk kill");
    expect(robot.out[0]).toContain("stays a workspace robot");
  });
});

describe("single actions next to a script", () => {
  it("wait for it, and a version 3 caller gets version 3 codes", async () => {
    const t = await setup();
    const { subject } = t.request(script([]));
    const act = (key: string, over = {}) =>
      t.remote.act(
        {
          deskContractVersion: 3,
          subject,
          deskId: "default",
          fencingToken: "5",
          idempotencyKey: key,
          timeoutMs: 1_000,
          action: { type: "key", keys: ["a"] },
          ...over,
        },
        { signal: new AbortController().signal },
      );
    await t.remote.run(t.request(script([wait("w", 300)])));
    await t.until(() => t.safety.current() !== null);
    expect(await act("k1")).toMatchObject({
      ok: false,
      error: { code: "DESK_UNAVAILABLE" },
    });
    // The script holds its own desk only.
    expect(await act("k0", { deskId: "other" })).not.toMatchObject({
      error: { message: "a script is running on this desk" },
    });
    await t.until(() => t.runner.current() === null);
    expect(await act("k2")).toMatchObject({ ok: true });
    const gone = { type: "click", target: { by: "ref", ref: "missing" } };
    expect(await act("k3", { action: gone })).toMatchObject({
      error: { code: "TARGET_NOT_FOUND", detail: { matches: 0 } },
    });
  });
});

describe("the shared desk contract suite, through the manager", () => {
  runDeskContractSuite(async () => {
    const t = await setup({ kind: "memory" });
    return {
      act: (action, { idempotencyKey }) =>
        t.manager.act({
          deskId: "contract",
          fencingToken: "1",
          idempotencyKey,
          timeoutMs: 5_000,
          action,
          deskContractVersion: 3,
        }),
      takeOver: () => t.manager.raiseFence("contract", "2"),
      actionCount: () => t.memory.calls.length,
      supports: (type) => t.memory.actions.includes(type),
      targets: {
        one: { by: "ref", ref: "n3" },
        none: { by: "ref", ref: "missing" },
      },
      treeSnapshots: true,
    };
  }, it);
});
