/**
 * Consent subjects beyond Stewards (P2-04c, BOFF-19239; desk contract v3
 * section 8; threat review DR5c and DR17) and the holder kind of a session
 * (BOFF-18662), through the `desk` / `remote` service the bridge calls.
 */
import { afterAll, afterEach, describe, expect, it } from "bun:test";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type {
  DeskAction,
  DeskBackendResult,
} from "@vibecontrols/plugin-sdk/desk";

import {
  type CliCommand,
  deskStatusLines,
  registerDeskCommands,
} from "../cli.js";
import { CONSENT_FILE, ConsentStore, parseConsentState } from "../consent.js";
import {
  DESK_CONFIG,
  type DeskAppInfo,
  type DeskAppScope,
  type DeskAppScopedContext,
  type DeskIndicatorState,
  DeskManager,
  type DeskUserInput,
} from "../manager.js";
import { DeskRemote, DeskRemoteError, parseRequester } from "../remote.js";
import { createDeskRoutes } from "../routes.js";
import { DeskSafety, readSessionState, SESSION_FILE } from "../safety.js";
import {
  checkSubjectConsent,
  intersectApps,
  parseSubjectKey,
  subjectDigest,
} from "../subjects.js";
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
const WORKFLOW = {
  subjectKind: "workflow",
  subjectRef: "invoices",
  subjectVersion: "3",
  displayName: "Invoices",
  apps: ["Notes"],
};
const AUTOMATION = {
  subjectKind: "fluidgrids_automation",
  subjectRef: "85d104e5-0000-4000-8000-000000000001",
  displayName: "FluidGrids automation",
  grantId: "ag-1",
  grantVersion: "2",
  apps: ["Notes"],
};
const KEY = "workflow:invoices";
const SHOT: DeskAction = { type: "screenshot" };
const SHELL: DeskAction = { type: "shell", command: "id", timeoutMs: 1000 };

let n = 0;
async function setup(
  options: {
    act?: (signal: AbortSignal) => Promise<DeskBackendResult>;
  } = {},
) {
  const dataDir = tempDir();
  dirs.push(dataDir);
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
  const indicator: Array<DeskIndicatorState | null> = [];
  const scopes: Array<DeskAppScope | undefined> = [];
  const listeners = new Set<(input: DeskUserInput) => void>();
  const front: { app: DeskAppInfo } = { app: { name: "Notes" } };
  const fake = fakeBackend("x11");
  const record = fake.backend.act.bind(fake.backend);
  const backend = Object.assign(fake.backend, {
    act: (
      action: DeskAction,
      ctx: Parameters<typeof record>[1] & DeskAppScopedContext,
    ) => {
      scopes.push(ctx.appScope);
      return options.act ? options.act(ctx.signal) : record(action, ctx);
    },
    showIndicator: (s: DeskIndicatorState | null) => void indicator.push(s),
    activeApp: async () => front.app,
    enforcesAppScope: true,
    onUserInput: (listener: (input: DeskUserInput) => void) => {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
  });
  h.host.serviceRegistry?.registerProvider?.("desk", backend, "desk-x11");
  const published: Array<Record<string, unknown>> = [];
  h.services.set("agent/bridge", {
    publishEvent: (e: { payload: Record<string, unknown> }) =>
      void published.push(e.payload),
  });
  h.host.serviceRegistry!.getService = <T>(plugin: string, name: string) =>
    h.services.get(`${plugin}/${name}`) as T | undefined;
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  const sessionFile = join(dataDir, SESSION_FILE);
  const safety = new DeskSafety({ store, manager, sessionFile, pollMs: 20 });
  safety.start(h.host);
  running.push(safety);
  const remote = new DeskRemote(manager, safety);
  const send = (
    who: Record<string, unknown>,
    action: DeskAction = SHOT,
    token = "1",
  ) =>
    remote.act(
      {
        ...who,
        deskId: "desk-1",
        fencingToken: token,
        idempotencyKey: `s${++n}`,
        timeoutMs: 5000,
        action,
      },
      { signal: new AbortController().signal },
    );
  const asSubject = (
    subject: Record<string, unknown>,
    action?: DeskAction,
    token?: string,
  ) => send({ deskContractVersion: 3, subject }, action, token);
  const digest = (key = KEY) =>
    subjectDigest(key, store.read().pendingSubjects![key]!);
  return {
    ...h,
    dataDir,
    manager,
    store,
    safety,
    sessionFile,
    remote,
    indicator,
    scopes,
    front,
    published,
    send,
    asSubject,
    digest,
    input: () => {
      for (const l of [...listeners]) l({ kind: "pointer" });
    },
  };
}

const code = (result: Record<string, unknown>) =>
  (result["error"] as { code?: string } | undefined)?.code;

describe("the consent file", () => {
  // As a desk plugin before P2-04c wrote it.
  const OLD = `{
  "version": 1,
  "stewards": {
    "stw-1": {
      "name": "Ada",
      "grantId": "grant-1",
      "grantVersion": "1",
      "apps": [
        "notes"
      ],
      "approvedAt": "2026-12-01T10:00:00.000Z",
      "revision": "r-1",
      "shell": true
    }
  },
  "pending": {},
  "resumedAt": "2026-12-01T09:00:00.000Z",
  "pauseOnInput": {
    "steward": true
  }
}
`;

  it("reads and writes a Steward-only file byte for byte as before", () => {
    const dir = tempDir();
    dirs.push(dir);
    const file = join(dir, CONSENT_FILE);
    writeFileSync(file, OLD);
    const store = new ConsentStore(
      dir,
      () => new Date("2026-12-02T10:00:00.000Z"),
    );
    expect(store.check(STEWARD)).toMatchObject({ ok: true });
    store.setPauseOnInput("steward", true);
    expect(readFileSync(file, "utf8")).toBe(OLD);

    store.recordPending({ ...STEWARD, id: "stw-2" });
    expect(readFileSync(file, "utf8")).toBe(
      OLD.replace(
        `"pending": {}`,
        `"pending": {
    "stw-2": {
      "name": "Ada",
      "grantId": "grant-1",
      "grantVersion": "1",
      "apps": [
        "notes"
      ],
      "requestedAt": "2026-12-02T10:00:00.000Z"
    }
  }`,
      ),
    );
    store.revoke("stw-2");
    expect(readFileSync(file, "utf8")).toBe(OLD);

    // Subjects come and go beside the Steward maps, and leave no trace.
    const subject = {
      kind: "workflow" as const,
      ref: "invoices",
      version: "3",
      name: "Invoices",
      apps: [],
    };
    store.recordPendingSubject(subject);
    store.revokeSubject("workflow", "invoices");
    store.enrolRobot("pool", null);
    store.leaveRobot();
    expect(readFileSync(file, "utf8")).toBe(OLD);
  });

  it("drops damaged subject entries instead of widening them", () => {
    const entry = {
      name: "Invoices",
      subjectVersion: "3",
      apps: [],
      approvedAt: "t",
      revision: "r",
    };
    const automation = {
      name: "FG",
      grantId: "g",
      grantVersion: "1",
      apps: [],
      approvedAt: "t",
      revision: "r",
    };
    const state = parseConsentState(
      JSON.stringify({
        version: 1,
        subjects: {
          "workflow:ok": entry,
          "workflow:no-version": { ...entry, subjectVersion: undefined },
          "workflow:half-grant": { ...entry, grantId: "g" },
          "workflow:bad-grant": { ...entry, grantId: 1, grantVersion: 2 },
          "workflow:null-grant": { ...entry, grantId: null },
          "workflow:no-revision": { ...entry, revision: "" },
          "workflow:no-apps": { ...entry, apps: "all" },
          "workflow:not-an-object": 1,
          "steward:x": entry,
          __proto__x: entry,
          "fluidgrids_automation:ws": automation,
          "fluidgrids_automation:no-grant": {
            ...automation,
            grantId: undefined,
            grantVersion: undefined,
          },
          "fluidgrids_automation:version": {
            ...automation,
            subjectVersion: "1",
          },
        },
        pendingSubjects: { "workflow:x": entry },
        robot: { pool: "p", enrolledAt: "t", revision: "r", apps: "all" },
      }),
    );
    expect(Object.keys(state.subjects ?? {})).toEqual([
      "workflow:ok",
      "fluidgrids_automation:ws",
    ]);
    expect(state.pendingSubjects).toBeUndefined();
    expect(state.robot).toBeUndefined();
    const other = parseConsentState(
      JSON.stringify({ version: 1, subjects: [], robot: "on" }),
    );
    expect(other).toEqual({ version: 1, stewards: {}, pending: {} });
  });

  it("limits waiting subjects without touching waiting Stewards", () => {
    const dir = tempDir();
    dirs.push(dir);
    let t = 0;
    const store = new ConsentStore(dir, () => new Date(1e12 + t++));
    store.recordPending(STEWARD);
    for (let i = 0; i < 40; i++) {
      store.recordPendingSubject({
        kind: "workflow",
        ref: `w${i}`,
        version: "1",
        name: "W",
        apps: [],
      });
    }
    const state = store.read();
    expect(Object.keys(state.pending)).toEqual(["stw-1"]);
    const waiting = Object.keys(state.pendingSubjects ?? {});
    expect(waiting).toHaveLength(32);
    expect(waiting).toContain("workflow:w39");
    expect(waiting).not.toContain("workflow:w0");
  });
});

describe("a workflow on a person's machine", () => {
  it("needs an approval per workflow version (DR5c)", async () => {
    const t = await setup();
    expect(code(await t.asSubject(WORKFLOW))).toBe("CONSENT_REQUIRED");
    expect(t.store.read().pendingSubjects?.[KEY]).toMatchObject({
      name: "Invoices",
      subjectVersion: "3",
      apps: ["notes"],
    });
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    expect(t.store.read().pendingSubjects).toBeUndefined();
    expect(await t.asSubject(WORKFLOW)).toMatchObject({ ok: true });
    expect(t.scopes).toEqual([{ apps: ["notes"] }]);

    const next = { ...WORKFLOW, subjectVersion: "4" };
    const refused = await t.asSubject(next);
    expect(refused).toMatchObject({
      ok: false,
      error: {
        code: "CONSENT_REQUIRED",
        message:
          "FluidGrids workflow Invoices has a new version; the person at this machine must approve it",
      },
    });
    expect(t.store.read().pendingSubjects?.[KEY]?.subjectVersion).toBe("4");
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    expect(await t.asSubject(next)).toMatchObject({ ok: true });
    expect(code(await t.asSubject(WORKFLOW))).toBe("CONSENT_REQUIRED");
    expect(
      t.audit.find((a) => a.event === "desk.consent.granted")?.payload,
    ).toMatchObject({ subjectKind: "workflow", subjectVersion: "3" });
  });

  it("asks again when the automation grant appears or changes", async () => {
    const t = await setup();
    await t.asSubject(WORKFLOW);
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    const granted = { ...WORKFLOW, grantId: "ag-1", grantVersion: "1" };
    expect(await t.asSubject(granted)).toMatchObject({
      error: { code: "CONSENT_REQUIRED" },
    });
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    expect(await t.asSubject(granted)).toMatchObject({ ok: true });
    const changed = await t.asSubject({ ...granted, grantVersion: "2" });
    expect(String((changed["error"] as { message: string }).message)).toContain(
      "the grant for FluidGrids workflow Invoices changed",
    );
  });

  it("binds an approval to the request the person saw", async () => {
    const t = await setup();
    await t.asSubject(WORKFLOW);
    const seen = t.digest();
    await t.asSubject({ ...WORKFLOW, subjectVersion: "4" });
    expect(() =>
      t.store.approveSubject("workflow", "invoices", { request: seen }),
    ).toThrow("changed after you looked");
    expect(() =>
      t.store.approveSubject("workflow", "other", { request: seen }),
    ).toThrow("must ask first");
  });

  it("holds the app list, and needs a yes for shell and file writes (DR5b)", async () => {
    const t = await setup();
    await t.asSubject(WORKFLOW);
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    t.front.app = { name: "Terminal" };
    expect(await t.asSubject(WORKFLOW)).toMatchObject({
      error: {
        code: "LOCAL_CONSENT_OFF",
        message:
          "the app in front is not on this workflow's allow list; focus an approved app first",
      },
    });
    const write: DeskAction = {
      type: "write_file",
      path: "a.txt",
      content: "x",
    };
    expect(code(await t.asSubject(WORKFLOW, write))).toBe("SHELL_NOT_ALLOWED");
    expect(code(await t.asSubject(WORKFLOW, SHELL))).toBe("SHELL_NOT_ALLOWED");
    expect(
      await t.asSubject(WORKFLOW, {
        type: "read_file",
        path: "a.txt",
        maxBytes: 100,
      }),
    ).toMatchObject({ ok: true });
    t.safety.revokeSubject("workflow", "invoices");
    await t.asSubject(WORKFLOW);
    t.safety.approveSubject("workflow", "invoices", {
      request: t.digest(),
      allowShell: true,
    });
    expect(await t.asSubject(WORKFLOW, write)).toMatchObject({ ok: true });
  });

  it("covers FluidGrids automation in general under one grant version", async () => {
    const t = await setup();
    const key = `fluidgrids_automation:${AUTOMATION.subjectRef}`;
    expect(code(await t.asSubject(AUTOMATION))).toBe("CONSENT_REQUIRED");
    t.safety.approveSubject("fluidgrids_automation", AUTOMATION.subjectRef, {
      request: t.digest(key),
      apps: ["Notes"],
    });
    expect(await t.asSubject(AUTOMATION)).toMatchObject({ ok: true });
    expect(t.safety.current()).toMatchObject({
      stewardId: key,
      stewardName: "FluidGrids automation",
      holderKind: "workflow",
    });
    expect(code(await t.asSubject({ ...AUTOMATION, grantVersion: "3" }))).toBe(
      "CONSENT_REQUIRED",
    );
  });

  it("records nothing while remote control is off or the kill switch is on", async () => {
    const t = await setup();
    t.config[DESK_CONFIG.remoteControl] = "off";
    expect(code(await t.asSubject(WORKFLOW))).toBe("LOCAL_CONSENT_OFF");
    t.config[DESK_CONFIG.remoteControl] = "on";
    t.safety.kill("test");
    expect(code(await t.asSubject(WORKFLOW))).toBe("KILL_SWITCH");
    expect(t.store.read().pendingSubjects).toBeUndefined();
  });

  it("loses its approval to the kill switch, and its session at once", async () => {
    const t = await setup();
    await t.asSubject(WORKFLOW);
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    await t.asSubject(WORKFLOW);
    t.safety.kill("test");
    expect(t.safety.current()).toBeNull();
    t.safety.resume();
    expect(t.store.read().subjects).toBeUndefined();
    expect(code(await t.asSubject(WORKFLOW))).toBe("CONSENT_REQUIRED");
  });

  it("stops the action in flight when the approval is withdrawn", async () => {
    const started = Promise.withResolvers<void>();
    const t = await setup({
      act: (signal) =>
        new Promise((resolve) => {
          started.resolve();
          signal.addEventListener("abort", () => resolve({ ok: false }));
        }),
    });
    await t.asSubject(WORKFLOW);
    t.safety.approveSubject("workflow", "invoices", { request: t.digest() });
    const acting = t.asSubject(WORKFLOW);
    await started.promise;
    expect(t.safety.revokeSubject("workflow", "invoices")).toBe(true);
    expect(await acting).toMatchObject({
      error: {
        code: "CONSENT_REQUIRED",
        message: "the person at this machine ended this workflow's session",
      },
    });
    expect(t.safety.revokeSubject("workflow", "invoices")).toBe(false);
  });
});

describe("a workspace robot", () => {
  it("runs any workflow version without an approval, in every app when so enrolled", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", null);
    t.front.app = { name: "SAP" };
    const asked = { ...WORKFLOW, apps: [] };
    expect(await t.asSubject(asked)).toMatchObject({ ok: true });
    expect(
      await t.asSubject({ ...asked, subjectVersion: "9" }, SHOT, "2"),
    ).toMatchObject({ ok: true });
    asked.subjectVersion = "9";
    expect(t.scopes).toEqual([undefined, undefined]);
    expect(code(await t.asSubject(asked, SHELL))).toBe("SHELL_NOT_ALLOWED");
    expect(
      code(await t.asSubject(asked, { type: "key", keys: ["Super+r"] })),
    ).toBe("LOCAL_CONSENT_OFF");
    expect(t.store.read().pendingSubjects).toBeUndefined();
  });

  it("keeps workflows to the enrolled apps and to the apps they ask for", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", ["Notes", "SAP"], true);
    await t.asSubject({ ...WORKFLOW, apps: [] });
    await t.asSubject({ ...WORKFLOW, apps: ["Notes", "Terminal"] });
    expect(t.scopes).toEqual([{ apps: ["notes", "sap"] }, { apps: ["notes"] }]);
    expect(await t.asSubject(WORKFLOW, SHELL)).toMatchObject({ ok: true });
    t.store.enrolRobot("finance", null);
    await t.safety.poll();
    await t.asSubject(WORKFLOW);
    expect(t.scopes.at(-1)).toEqual({ apps: ["notes"] });
  });

  it("still asks for a grant-bound subject and for Stewards, and needs remote control", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", null);
    expect(
      code(await t.asSubject({ ...WORKFLOW, grantId: "g", grantVersion: "1" })),
    ).toBe("CONSENT_REQUIRED");
    expect(code(await t.asSubject(AUTOMATION))).toBe("CONSENT_REQUIRED");
    expect(code(await t.send({ steward: STEWARD }))).toBe("LOCAL_CONSENT_OFF");
    t.config[DESK_CONFIG.remoteControl] = "off";
    expect(code(await t.asSubject(WORKFLOW))).toBe("LOCAL_CONSENT_OFF");
  });

  it("hands over to a workflow or version with a newer lease", async () => {
    const started = Promise.withResolvers<void>();
    let hang = true;
    const t = await setup({
      act: (signal) =>
        hang
          ? new Promise((resolve) => {
              started.resolve();
              signal.addEventListener("abort", () => resolve({ ok: false }));
            })
          : Promise.resolve({ ok: true }),
    });
    t.store.enrolRobot("finance", null);
    const first = t.asSubject(WORKFLOW, SHOT, "5");
    await started.promise;
    hang = false;
    const payroll = { ...WORKFLOW, subjectRef: "payroll" };
    // The same lease, or an older one, is someone else's.
    expect(code(await t.asSubject(payroll, SHOT, "5"))).toBe(
      "DESK_UNAVAILABLE",
    );
    expect(t.safety.current()?.stewardId).toBe(KEY);
    expect(await t.asSubject(payroll, SHOT, "6")).toMatchObject({ ok: true });
    expect(code(await first)).toBe("LEASE_PREEMPTED");
    const next = { ...payroll, subjectVersion: "4" };
    expect(await t.asSubject(next, SHOT, "7")).toMatchObject({ ok: true });
    expect(
      t.published.map((p) => [
        p["event"],
        p["subjectRef"],
        p["subjectVersion"],
        p["reason"],
      ]),
    ).toEqual([
      ["started", "invoices", "3", undefined],
      ["ended", "invoices", "3", "superseded"],
      ["started", "payroll", "3", undefined],
      ["ended", "payroll", "3", "superseded"],
      ["started", "payroll", "4", undefined],
    ]);
    // A newer lease never moves a Steward in or out this way.
    t.store.recordPending(STEWARD);
    t.safety.approve("stw-1");
    expect(code(await t.send({ steward: STEWARD }, SHOT, "9"))).toBe(
      "LOCAL_CONSENT_OFF",
    );
  });

  it("stops the session of a kill and resume the daemon never saw", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", null);
    await t.asSubject(WORKFLOW);
    t.store.engageKillSwitch("cli");
    t.store.releaseKillSwitch();
    await t.safety.poll();
    expect(t.published.at(-1)).toMatchObject({ event: "ended" });
    expect(t.store.read().robot?.pool).toBe("finance");
  });

  it("audits enrolling and leaving", async () => {
    const t = await setup();
    const changes = () =>
      t.audit
        .filter((a) => a.event === "desk.robot.changed")
        .map((a) => a.payload);
    await t.safety.poll();
    await Bun.sleep(30);
    t.store.enrolRobot("finance", ["SAP"], true);
    await Bun.sleep(80);
    t.store.engageKillSwitch("cli");
    t.store.releaseKillSwitch();
    await Bun.sleep(80);
    t.store.leaveRobot();
    await Bun.sleep(80);
    expect(changes()).toEqual([
      { on: true, pool: "finance", apps: ["sap"], shell: true, source: "cli" },
      { on: false, source: "cli" },
    ]);
  });

  it("answers CONSENT_REQUIRED when consent goes just before the action", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", null);
    const act = t.manager.act.bind(t.manager);
    t.manager.act = (request, provider, options) => {
      t.store.leaveRobot();
      return act(request, provider, options);
    };
    expect(code(await t.asSubject(WORKFLOW))).toBe("CONSENT_REQUIRED");
    expect(t.scopes).toEqual([]);
  });

  it("ends the session when the enrolment ends, and survives kill and resume", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", null);
    await t.asSubject(WORKFLOW);
    // A leftover request or approval is not what the session runs under.
    t.store.recordPendingSubject({
      kind: "workflow",
      ref: "invoices",
      version: "1",
      name: "Invoices",
      apps: [],
    });
    t.safety.revokeSubject("workflow", "invoices");
    expect(t.safety.current()).not.toBeNull();
    t.safety.kill("test");
    expect(code(await t.asSubject(WORKFLOW))).toBe("KILL_SWITCH");
    t.safety.resume();
    expect(await t.asSubject(WORKFLOW)).toMatchObject({ ok: true });
    t.store.leaveRobot();
    await t.safety.poll();
    expect(t.safety.current()).toBeNull();
    expect(code(await t.asSubject(WORKFLOW))).toBe("CONSENT_REQUIRED");
    expect(t.store.leaveRobot()).toBe(false);
  });
});

describe("the session's holder kind (BOFF-18662)", () => {
  it("names FluidGrids to the indicator, the server and desk.health", async () => {
    const t = await setup();
    t.store.enrolRobot("finance", null);
    await t.asSubject(WORKFLOW);
    expect(t.indicator.at(-1)).toMatchObject({
      stewardId: KEY,
      stewardName: "FluidGrids workflow Invoices",
      holderKind: "workflow",
    });
    expect(t.published).toEqual([
      {
        event: "started",
        stewardId: KEY,
        stewardName: "FluidGrids workflow Invoices",
        at: expect.any(String),
        holderKind: "workflow",
        subjectKind: "workflow",
        subjectRef: "invoices",
        subjectVersion: "3",
      },
    ]);
    expect((await t.remote.health())["inControl"]).toMatchObject({
      stewardId: KEY,
      holderKind: "workflow",
    });
    expect(readSessionState(t.sessionFile)?.holderKind).toBe("workflow");
    expect(deskStatusLines(t.store, t.sessionFile)[0]).toStartWith(
      `In control: FluidGrids workflow Invoices (${KEY}) since `,
    );
  });

  it("keeps a Steward session's events and state exactly as before", async () => {
    const t = await setup();
    await t.send({ steward: STEWARD });
    t.safety.approve("stw-1");
    await t.send({ steward: STEWARD });
    expect(t.indicator.at(-1)).toEqual({
      stewardId: "stw-1",
      stewardName: "Ada",
      since: expect.any(String),
    });
    t.safety.stop();
    expect(t.published.map((p) => Object.keys(p))).toEqual([
      ["event", "stewardId", "stewardName", "at"],
      ["event", "stewardId", "stewardName", "at", "reason"],
    ]);
  });

  it("pauses a workflow session on the person's input by default, not a Steward's", async () => {
    const t = await setup();
    await t.send({ steward: STEWARD });
    t.safety.approve("stw-1");
    await t.send({ steward: STEWARD });
    t.input();
    expect(t.safety.current()?.stewardId).toBe("stw-1");
    t.safety.revoke("stw-1");

    t.store.enrolRobot("finance", null);
    await t.asSubject(WORKFLOW, SHOT, "5");
    t.input();
    expect(t.safety.current()).toBeNull();
    expect(t.published.at(-1)).toMatchObject({
      event: "ended",
      reason: "preempted",
      stewardId: KEY,
    });
    expect(code(await t.asSubject(WORKFLOW, SHOT, "5"))).toBe(
      "LEASE_PREEMPTED",
    );
    expect(await t.asSubject(WORKFLOW, SHOT, "7")).toMatchObject({ ok: true });
  });

  it("answers the action in flight LEASE_PREEMPTED", async () => {
    const started = Promise.withResolvers<void>();
    const t = await setup({
      act: (signal) =>
        new Promise((resolve) => {
          started.resolve();
          signal.addEventListener("abort", () => resolve({ ok: false }));
        }),
    });
    t.store.enrolRobot("finance", null);
    const acting = t.asSubject(WORKFLOW);
    await started.promise;
    t.input();
    expect(code(await acting)).toBe("LEASE_PREEMPTED");
  });

  it("lets one holder act at a time, Steward or FluidGrids", async () => {
    const t = await setup();
    await t.send({ steward: STEWARD });
    t.safety.approve("stw-1");
    await t.send({ steward: STEWARD });
    t.store.enrolRobot("finance", null);
    expect(await t.asSubject(WORKFLOW)).toMatchObject({
      error: {
        code: "DESK_UNAVAILABLE",
        message: "Steward Ada is in control of this machine",
      },
    });
    t.safety.revoke("stw-1");
    await t.asSubject(WORKFLOW);
    // A Steward whose id looks like the subject key is still someone else.
    const twin = { ...STEWARD, id: KEY };
    t.store.recordPending(twin);
    t.safety.approve(KEY);
    expect(await t.send({ steward: twin })).toMatchObject({
      error: {
        code: "LOCAL_CONSENT_OFF",
        message: "FluidGrids workflow Invoices is in control of this machine",
      },
    });
  });
});

describe("parseRequester", () => {
  const v3 = (subject: unknown, over: Record<string, unknown> = {}) => ({
    deskContractVersion: 3,
    subject,
    ...over,
  });

  it("reads a Steward block, a Steward subject, or both, as one Steward", () => {
    const subject = {
      subjectKind: "steward",
      subjectRef: "stw-1",
      displayName: "Ada",
      grantId: "grant-1",
      grantVersion: "1",
      apps: ["Notes"],
    };
    expect(parseRequester({ steward: STEWARD })).toEqual(STEWARD);
    expect(parseRequester(v3(subject))).toEqual(STEWARD);
    expect(parseRequester(v3(subject, { steward: STEWARD }))).toEqual(STEWARD);
    expect(() =>
      parseRequester(v3({ ...subject, subjectRef: "x" }, { steward: STEWARD })),
    ).toThrow("different Stewards");
  });

  it.each([
    ["no requester", {}, "steward is required"],
    ["a text body", "x", "steward is required"],
    ["a text subject", v3("x"), "must be an object"],
    ["both blocks", v3(WORKFLOW, { steward: STEWARD }), "steward block"],
    ["a version 2 request", { subject: WORKFLOW }, "deskContractVersion 3"],
    ["an unknown kind", v3({ ...WORKFLOW, subjectKind: "x" }), "subjectKind"],
    ["a bad ref", v3({ ...WORKFLOW, subjectRef: "a b" }), "subjectRef"],
    [
      "no workflow version",
      v3({ ...WORKFLOW, subjectVersion: undefined }),
      "subjectVersion",
    ],
    [
      "automation without a grant",
      v3({ ...AUTOMATION, grantId: undefined, grantVersion: undefined }),
      "grantId is required",
    ],
    ["half a grant", v3({ ...WORKFLOW, grantId: "g" }), "are invalid"],
    [
      "a forged name",
      v3({ ...WORKFLOW, displayName: "a‮b" }),
      "control characters",
    ],
    ["bad apps", v3({ ...WORKFLOW, apps: ["a\n"] }), "subject.apps"],
  ])("refuses %s", (_name, payload, message) => {
    expect(() => parseRequester(payload)).toThrow(DeskRemoteError);
    expect(() => parseRequester(payload)).toThrow(message);
  });

  it("names a subject without a display name by its ref", () => {
    expect(
      parseRequester(v3({ ...WORKFLOW, displayName: "", apps: undefined })),
    ).toEqual({
      kind: "workflow",
      ref: "invoices",
      version: "3",
      name: "invoices",
      apps: [],
    });
    expect(parseSubjectKey("workflow")).toBeNull();
  });
});

describe("only the person at the machine decides (DR17)", () => {
  const PATH = "/consent/subject/workflow/invoices";
  async function routes(peer: string | null = "127.0.0.1") {
    const t = await setup();
    await t.asSubject(WORKFLOW);
    const app = createDeskRoutes(t.manager, t.safety, { peerOf: () => peer });
    const post = async (
      path: string,
      body?: unknown,
      headers: Record<string, string> = {},
    ) => {
      const res = await app.handle(
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers: { "content-type": "application/json", ...headers },
          body: JSON.stringify(body ?? {}),
        }),
      );
      return {
        status: res.status,
        json: (await res.json()) as Record<string, unknown>,
      };
    };
    return { ...t, app, post };
  }

  it("refuses a tunnel, a remote peer, a web page and an unknown peer", async () => {
    const t = await routes();
    const body = { request: t.digest() };
    const notLocal: Array<Record<string, string>> = [
      { "cf-connecting-ip": "203.0.113.1" },
      { "cf-ray": "x" },
      { "x-forwarded-for": "203.0.113.1" },
      { origin: "https://example.com" },
    ];
    for (const headers of notLocal) {
      expect((await t.post(`${PATH}/approve`, body, headers)).status).toBe(403);
      expect((await t.post(`${PATH}/revoke`, {}, headers)).status).toBe(403);
    }
    for (const peer of ["10.0.0.5", null]) {
      const far = await routes(peer);
      const asked = { request: far.digest() };
      expect((await far.post(`${PATH}/approve`, asked)).status).toBe(403);
      expect((await far.post(`${PATH}/revoke`)).status).toBe(403);
    }
    expect(t.store.read().subjects).toBeUndefined();
    expect(t.store.read().pendingSubjects?.[KEY]).toBeDefined();
  });

  it("lets only the machine itself resume a workspace robot", async () => {
    const t = await routes();
    const tunnel = { "cf-ray": "x" };
    t.safety.kill("test");
    expect((await t.post("/resume", {}, tunnel)).status).toBe(200);
    t.store.enrolRobot("finance", null);
    t.safety.kill("test");
    expect((await t.post("/resume", {}, tunnel)).status).toBe(403);
    expect(code(await t.asSubject(WORKFLOW))).toBe("KILL_SWITCH");
    expect((await t.post("/resume")).status).toBe(200);
  });

  it("offers the bridge nothing that approves, withdraws or enrols", () => {
    const methods = Object.getOwnPropertyNames(DeskRemote.prototype).sort();
    // The live view (S-16552a) adds streaming and takeover input only, and
    // whole scripts (P2-04a) starting, stopping and handing back a job
    // (`resume` is a paused job's, never the kill switch's), and the
    // recorder and the picker (P2-04b) watching the screen.
    expect(methods).toEqual([
      "act",
      "cancel",
      "constructor",
      "fence",
      "health",
      "input",
      "pick",
      "recordStart",
      "recordStop",
      "resume",
      "run",
      "scripts",
      "sessions",
      "streamStart",
      "streamStop",
    ]);
  });

  it("approves and revokes from the machine itself", async () => {
    const t = await routes();
    const listed = await t.app.handle(new Request("http://localhost/consent"));
    const { pendingSubjects } = (await listed.json()) as {
      pendingSubjects: Record<string, { request: string }>;
    };
    const request = pendingSubjects[KEY]!.request;
    const approve = `${PATH}/approve`;
    expect((await t.post(approve)).status).toBe(400);
    expect((await t.post(approve, { request, apps: [1] })).status).toBe(400);
    expect((await t.post(approve, { request, allowShell: 1 })).status).toBe(
      400,
    );
    expect((await t.post(approve, { request: "other" })).status).toBe(409);
    expect(
      (await t.post("/consent/subject/steward/x/approve", { request })).status,
    ).toBe(400);
    expect((await t.post("/consent/subject/steward/x/revoke")).status).toBe(
      400,
    );
    expect(
      (await t.post("/consent/subject/workflow/none/approve", { request }))
        .status,
    ).toBe(404);
    expect(
      (await t.post(approve, { request, apps: ["SAP"], allowShell: true }))
        .json,
    ).toMatchObject({
      approval: { subjectVersion: "3", apps: ["sap"], shell: true },
    });
    expect((await t.post(`${PATH}/revoke`)).json).toEqual({ revoked: true });
  });

  it("answers 503 before the safety layer is ready", async () => {
    const t = await setup();
    const app = createDeskRoutes(t.manager);
    for (const verb of ["approve", "revoke"]) {
      const res = await app.handle(
        new Request(`http://localhost${PATH}/${verb}`, { method: "POST" }),
      );
      expect(res.status).toBe(503);
    }
  });
});

describe("vibe desk for FluidGrids", () => {
  function cli(store: ConsentStore, sessionFile: string) {
    const actions = new Map<string, (...args: unknown[]) => unknown>();
    const out: string[] = [];
    const err: string[] = [];
    const node = (path: string): CliCommand => ({
      command: (name) => node(`${path} ${name.split(" ")[0]}`.trim()),
      description() {
        return this;
      },
      option() {
        return this;
      },
      action(fn) {
        actions.set(path, fn);
        return this;
      },
    });
    registerDeskCommands(node(""), store, sessionFile, {
      out: (l) => void out.push(l),
      err: (l) => void err.push(l),
      fail: () => undefined,
    });
    const run = (name: string, ...args: unknown[]) => {
      out.length = 0;
      err.length = 0;
      actions.get(`desk ${name}`)!(...args);
      return { out: out.join("\n"), err: err.join("\n") };
    };
    return run;
  }

  it("approves and withdraws a workflow version", async () => {
    const t = await setup();
    const run = cli(t.store, t.sessionFile);
    const before = run("status").out;
    expect(before).not.toContain("FluidGrids:");
    await t.asSubject({ ...WORKFLOW, apps: [] });
    const request = t.digest();
    expect(run("status").out).toContain(
      `  FluidGrids workflow Invoices (${KEY}), version 3, asks for apps: (none)\n` +
        `    approve: vibe desk consent approve-subject ${KEY} --request ${request} --apps "<apps it may use>"`,
    );
    expect(run("consent approve-subject", KEY, {}).err).toContain("--request");
    expect(run("consent approve-subject", "x", { request }).err).toContain(
      "workflow:<key>",
    );
    expect(
      run("consent approve-subject", KEY, {
        request,
        apps: "SAP, Notes",
        allowShell: true,
      }).out,
    ).toBe(
      `Approved FluidGrids workflow Invoices (${KEY}), version 3 for apps: "notes", "sap", and shell commands and file writes`,
    );
    expect(run("status").out).toContain("Approved for FluidGrids:");
    expect(run("consent revoke-subject", KEY).out).toContain("Withdrew");
    expect(run("consent revoke-subject", KEY).out).toContain("neither");
    expect(run("status").out).toBe(before);
  });

  it("enrols and releases a workspace robot, with the apps named on purpose", async () => {
    const t = await setup();
    const run = cli(t.store, t.sessionFile);
    expect(run("robot").out).toBe("This machine is not a workspace robot.");
    expect(run("robot", "maybe", {}).err).toContain("on or off");
    expect(run("robot", "on", { allApps: true }).err).toContain("--pool");
    expect(run("robot", "on", { pool: "p" }).err).toContain("--all-apps");
    expect(
      run("robot", "on", { pool: "p", apps: "SAP", allApps: true }).err,
    ).toContain("either");
    expect(run("robot", "on", { pool: "a b", allApps: true }).err).toContain(
      "pool key",
    );
    expect(run("robot", "on", { pool: "p", apps: "SAP" }).out).toContain(
      'apps: "sap"; shell commands and file writes: not allowed',
    );
    expect(
      run("robot", "on", { pool: "p", allApps: true, allowShell: true }).out,
    ).toContain("apps: EVERY APP; shell commands and file writes: ALLOWED");
    expect(run("robot").out).toContain("Workspace robot of pool p");
    expect(run("consent revoke-subject", KEY).out).toContain(
      "may still run here",
    );
    run("kill");
    expect(run("resume").out).toContain("Workspace robot of pool p");
    run("robot", "off");
    expect(t.store.read().robot).toBeUndefined();
  });
});

describe("private-agent approval.apps ∩ subject.apps intersection (BOFF-19529 / BOFF-19880)", () => {
  it("intersects approval.apps with subject.apps (narrows, never widens, fails closed on disjoint)", () => {
    expect(intersectApps(["Notes", "Calculator"], ["notes"])).toEqual([
      "notes",
    ]);
    expect(intersectApps(["Notes"], ["Notes", "Terminal"])).toEqual(["notes"]);
    expect(intersectApps(["Notes"], ["Terminal"])).toEqual([]);

    const approval = {
      name: "Invoices",
      subjectVersion: "3",
      apps: ["notes", "calculator"],
      approvedAt: "2026-12-01T00:00:00.000Z",
      revision: "rev-1",
    };

    // Narrowing: request asks for a subset of approved apps -> only that subset.
    const narrowed = checkSubjectConsent(
      {
        kind: "workflow",
        ref: "invoices",
        version: "3",
        name: "Invoices",
        apps: ["Notes"],
      },
      approval,
      undefined,
    );
    expect(narrowed).toEqual({
      ok: true,
      permit: {
        name: "Invoices",
        apps: ["notes"],
        shell: false,
        revision: "rev-1",
      },
    });

    // Never widens: request asks for approved + unapproved app -> only intersection.
    const bounded = checkSubjectConsent(
      {
        kind: "workflow",
        ref: "invoices",
        version: "3",
        name: "Invoices",
        apps: ["Notes", "Terminal"],
      },
      approval,
      undefined,
    );
    expect(bounded).toEqual({
      ok: true,
      permit: {
        name: "Invoices",
        apps: ["notes"],
        shell: false,
        revision: "rev-1",
      },
    });

    // Disjoint lists fail closed with APPS_NOT_APPROVED.
    const disjoint = checkSubjectConsent(
      {
        kind: "workflow",
        ref: "invoices",
        version: "3",
        name: "Invoices",
        apps: ["Terminal"],
      },
      approval,
      undefined,
    );
    expect(disjoint).toEqual({ ok: false, reason: "APPS_NOT_APPROVED" });

    // Non-empty raw array containing only whitespace also fails closed.
    const blankAsked = checkSubjectConsent(
      {
        kind: "workflow",
        ref: "invoices",
        version: "3",
        name: "Invoices",
        apps: ["   "],
      },
      approval,
      undefined,
    );
    expect(blankAsked).toEqual({ ok: false, reason: "APPS_NOT_APPROVED" });

    // Workspace robot with disjoint robot.apps vs subject.apps fails closed too.
    const robotDisjoint = checkSubjectConsent(
      {
        kind: "workflow",
        ref: "invoices",
        version: "3",
        name: "Invoices",
        apps: ["Terminal"],
      },
      undefined,
      {
        pool: "p1",
        apps: ["notes"],
        enrolledAt: "2026-12-01T00:00:00.000Z",
        revision: "r-1",
      },
    );
    expect(robotDisjoint).toEqual({ ok: false, reason: "APPS_NOT_APPROVED" });
  });

  it("enforces narrowed appScope and refuses disjoint requests without queuing pending consent", async () => {
    const t = await setup();
    // Initial request queues pending consent, person approves Notes + Calculator.
    expect(
      code(await t.asSubject({ ...WORKFLOW, apps: ["Notes", "Calculator"] })),
    ).toBe("CONSENT_REQUIRED");
    t.store.approveSubject("workflow", "invoices", {
      request: t.digest(),
      apps: ["Notes", "Calculator"],
    });

    // Request naming only Notes narrows appScope to ["notes"], never widening to Calculator.
    t.front.app = { name: "Notes" };
    const narrowedRes = await t.asSubject({ ...WORKFLOW, apps: ["Notes"] });
    expect(narrowedRes["ok"]).toBe(true);
    expect(t.scopes.at(-1)).toEqual({ apps: ["notes"] });

    // Request naming approved + unapproved app still narrows to intersection ["notes"].
    const boundedRes = await t.asSubject({
      ...WORKFLOW,
      apps: ["Notes", "Terminal"],
    });
    expect(boundedRes["ok"]).toBe(true);
    expect(t.scopes.at(-1)).toEqual({ apps: ["notes"] });

    // Disjoint app request fails closed with CONSENT_REQUIRED and does NOT queue pending consent.
    const disjointRes = await t.asSubject({
      ...WORKFLOW,
      apps: ["Terminal"],
    });
    expect(disjointRes["ok"]).toBe(false);
    expect(code(disjointRes)).toBe("CONSENT_REQUIRED");
    expect(t.store.read().pendingSubjects?.[KEY]).toBeUndefined();
  });
});
