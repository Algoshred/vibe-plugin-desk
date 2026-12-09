import { describe, expect, it } from "bun:test";

import type {
  DeskJobEvent,
  DeskJobEventEnvelope,
} from "@vibecontrols/plugin-sdk/desk";

import {
  boundEvent,
  type JobBridge,
  jobBridge,
  JobOutbox,
  LocalJobLog,
  OUTBOX_LIMITS,
} from "../run-events.js";

const log = (message: string): DeskJobEvent => ({
  kind: "log",
  level: "info",
  message,
});
const started = (path: string): DeskJobEvent => ({
  kind: "step_started",
  stepId: path,
  stepPath: path,
  action: "invoke",
  at: "t",
});
const succeeded = (path: string): DeskJobEvent => ({
  kind: "step_succeeded",
  stepId: path,
  stepPath: path,
  durationMs: 1,
});
const checkpoint = (stepIndex: number): DeskJobEvent => ({
  kind: "checkpoint",
  stepIndex,
  vars: {},
});
const finished: DeskJobEvent = {
  kind: "finished",
  status: "succeeded",
  stepCount: 1,
  durationMs: 1,
};

function setup() {
  const sent: DeskJobEventEnvelope[] = [];
  const state = { now: 0, epoch: 1, answeredAt: 0, up: true };
  const bridge: JobBridge = {
    publishJobEvent: (envelope) => {
      if (!state.up) return "closed";
      sent.push(envelope);
      return "sent";
    },
    connectionEpoch: () => state.epoch,
    contactAgeMs: () => state.now - state.answeredAt,
  };
  const outbox = new JobOutbox("job-1", {
    bridge: () => bridge,
    now: () => state.now,
  });
  /** Let time pass, one flush per spacing; the server answers when `alive`. */
  const pass = (ms: number, alive = true) => {
    const until = state.now + ms;
    while (state.now < until) {
      state.now += OUTBOX_LIMITS.spacingMs;
      outbox.flush();
      if (alive) state.answeredAt = state.now;
    }
  };
  return { outbox, sent, state, pass };
}

const kinds = (sent: DeskJobEventEnvelope[]) =>
  sent.map(({ seq, event }) => `${seq}:${event.kind}`);

describe("JobOutbox", () => {
  it("sends in order, numbered from 1, at most 4 a second", () => {
    const { outbox, sent, pass } = setup();
    for (let i = 0; i < 9; i += 1) outbox.push(log(String(i)));
    expect(sent).toHaveLength(1);
    pass(1_000);
    expect(sent.length).toBeLessThanOrEqual(5);
    pass(3_000);
    expect(sent.map((e) => e.seq)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    outbox.close();
  });

  it("leaves out a checkpoint and a step start that a later event replaces", () => {
    const { outbox, sent, pass } = setup();
    outbox.push(log("first"));
    outbox.push(started("0"));
    outbox.push(checkpoint(0));
    outbox.push(succeeded("0"));
    outbox.push(started("1"));
    outbox.push(checkpoint(1));
    pass(3_000);
    expect(kinds(sent)).toEqual([
      "1:log",
      "2:step_succeeded",
      "3:step_started",
      "4:checkpoint",
    ]);
    expect(sent[3]?.event).toMatchObject({ stepIndex: 1 });
    outbox.close();
  });

  it("sends unproven events again, with their numbers, after a reconnect", () => {
    const { outbox, sent, state, pass } = setup();
    outbox.push(log("a"));
    pass(OUTBOX_LIMITS.spacingMs * 2);
    expect(outbox.pending).toBe(0);
    outbox.push(log("b"));
    expect(kinds(sent)).toEqual(["1:log", "2:log"]);
    // The connection drops before the server answered anything later.
    state.epoch = 2;
    pass(OUTBOX_LIMITS.spacingMs * 3);
    expect(kinds(sent)).toEqual(["1:log", "2:log", "2:log"]);
    expect(outbox.pending).toBe(0);
    outbox.close();
  });

  it("keeps only the last checkpoint and the end through a long outage", () => {
    const { outbox, sent, state, pass } = setup();
    state.up = false;
    outbox.push(log("old"));
    outbox.push(checkpoint(3));
    outbox.push(finished);
    outbox.push(log("after the end"));
    pass(OUTBOX_LIMITS.maxAgeMs + 1_000, false);
    state.up = true;
    pass(2_000);
    // The dropped log leaves a gap in the numbers.
    expect(sent.map((e) => e.event.kind)).toEqual(["checkpoint", "finished"]);
    expect(sent[0]!.seq).toBeGreaterThan(1);
    expect(outbox.pending).toBe(0);
  });

  it("keeps at most 2 MiB, dropping the oldest first", () => {
    const { outbox, sent, state, pass } = setup();
    state.up = false;
    const big = "x".repeat(400 * 1024);
    for (let i = 0; i < 8; i += 1) outbox.push(log(`${i}${big}`));
    state.up = true;
    pass(5_000);
    expect(sent.length).toBe(5);
    expect(sent.at(-1)?.event).toMatchObject({ kind: "log" });
    expect(JSON.stringify(sent[0]?.event)).toContain('"3x');
    outbox.close();
  });

  it("does not let a long backlog hold the end back", () => {
    const { outbox, sent, pass } = setup();
    for (let i = 0; i < 400; i += 1) outbox.push(log(String(i)));
    outbox.push(finished);
    pass(OUTBOX_LIMITS.finishWithinMs + 1_000);
    expect(sent.at(-1)?.event.kind).toBe("finished");
  });

  it("lets a pause overtake the backlog and ends a cancelled job soon", () => {
    const { outbox, sent, pass } = setup();
    for (let i = 0; i < 100; i += 1) outbox.push(succeeded(String(i)));
    outbox.push({ kind: "paused", reason: "takeover", stepId: "a", at: "t" });
    outbox.push({ kind: "resumed", at: "t" });
    pass(600);
    expect(kinds(sent).slice(0, 3)).toEqual([
      "1:step_succeeded",
      "2:paused",
      "3:resumed",
    ]);
    outbox.push({ ...finished, status: "cancelled" });
    pass(2_500);
    expect(sent.at(-1)?.event.kind).toBe("finished");
    // The newest events before the end are kept.
    expect(sent.at(-2)?.event).toMatchObject({ stepPath: "99" });
  });

  it("sends the end again when asked, and nothing for a job without one", () => {
    const { outbox, sent, pass } = setup();
    outbox.resendFinished();
    expect(sent).toHaveLength(0);
    outbox.push(finished);
    pass(1_000);
    expect(outbox.pending).toBe(0);
    outbox.resendFinished();
    pass(1_000);
    expect(kinds(sent)).toEqual(["1:finished", "1:finished"]);
    outbox.close();
  });

  it("waits while the agent has no bridge for jobs", () => {
    const outbox = new JobOutbox("job-1", { bridge: () => null });
    outbox.push(log("a"));
    expect(outbox.pending).toBe(1);
    outbox.close();
  });
});

describe("boundEvent", () => {
  const big = "x".repeat(OUTBOX_LIMITS.maxEventBytes);

  it("fails a job whose outputs do not fit, and keeps a cancel a cancel", () => {
    expect(boundEvent(finished)).toBe(finished);
    const large: DeskJobEvent = { ...finished, outputs: { big } };
    expect(boundEvent(large)).toMatchObject({
      status: "failed",
      error: { detail: { reason: "result_too_large" } },
    });
    expect(boundEvent({ ...large, status: "cancelled" })).toMatchObject({
      status: "cancelled",
    });
  });

  it("cuts a failure and drops anything else that is too large", () => {
    expect(
      boundEvent({
        kind: "step_failed",
        stepId: "a",
        stepPath: "0",
        durationMs: 1,
        error: { code: "ACTION_FAILED", message: big, detail: { big } },
      }),
    ).toMatchObject({ error: { code: "ACTION_FAILED" } });
    expect(boundEvent(log(big))).toBeNull();
    const { outbox, sent, pass } = setup();
    outbox.push(log(big));
    outbox.push(log("small"));
    pass(500);
    expect(kinds(sent)).toEqual(["2:log"]);
    outbox.close();
  });
});

describe("jobBridge", () => {
  it("needs an agent with every method, and reads odd answers as closed", () => {
    expect(jobBridge(undefined)).toBeNull();
    expect(jobBridge({ publishJobEvent() {} })).toBeNull();
    const bridge = jobBridge({
      publishJobEvent: () => "later",
      connectionEpoch: () => 4,
      contactAgeMs: () => "soon",
    });
    expect(
      bridge?.publishJobEvent({ jobId: "j", seq: 1, event: finished }),
    ).toBe("closed");
    expect(bridge?.connectionEpoch()).toBe(4);
    expect(bridge?.contactAgeMs()).toBeNull();
  });
});

describe("LocalJobLog", () => {
  it("numbers events, keeps no image and ends once", () => {
    const heard: string[] = [];
    const local = new LocalJobLog("j", ({ event }) => heard.push(event.kind));
    local.push({
      kind: "screenshot",
      stepId: "a",
      reason: "failure",
      mime: "image/jpeg",
      dataBase64: "AAAA",
    });
    local.push(finished);
    local.push(log("late"));
    local.resendFinished();
    local.close();
    const failing = new LocalJobLog("j", () => {
      throw new Error("disk full");
    });
    failing.push(finished);
    expect(failing.list()).toHaveLength(1);
    expect(heard).toEqual(["screenshot", "finished"]);
    expect(local.list()).toEqual([{ jobId: "j", seq: 2, event: finished }]);
  });

  it("tracks step_started flush state and applies optional scrub hook", async () => {
    const local = new LocalJobLog("j", undefined, (event) =>
      event.kind === "log"
        ? {
            ...event,
            message: event.message.replaceAll("SECRET", "[REDACTED]"),
          }
        : event,
    );
    expect(await local.waitStepStartedFlushed("s1")).toEqual({
      flushed: false,
      reason: "step_started_not_emitted",
    });
    const aborted = new AbortController();
    aborted.abort();
    expect(await local.waitStepStartedFlushed("s1", aborted.signal)).toEqual({
      flushed: false,
      reason: "aborted",
    });
    local.push(started("s1"));
    expect(await local.waitStepStartedFlushed("s1")).toEqual({
      flushed: true,
      epoch: 0,
    });
    local.push(log("value is SECRET"));
    expect(local.list().at(-1)?.event).toMatchObject({
      kind: "log",
      message: "value is [REDACTED]",
    });
  });
});

describe("JobOutbox secret flush ordering and scrubbing", () => {
  it("resolves waitStepStartedFlushed after step_started leaves on the live connection", async () => {
    const { outbox, sent, state, pass } = setup();
    expect(await outbox.waitStepStartedFlushed("s1")).toEqual({
      flushed: false,
      reason: "step_started_not_emitted",
    });
    // Send one event so spacing holds step_started in queue.
    outbox.push(log("first"));
    outbox.push(started("s1"));
    expect(sent).toHaveLength(1);
    const waiting = outbox.waitStepStartedFlushed("s1");
    pass(OUTBOX_LIMITS.spacingMs);
    expect(await waiting).toEqual({ flushed: true, epoch: 1 });

    // Confirm delivery and evict from entries (two ticks: answer then prune),
    // then reconnect on epoch 2 -> waitStepStartedFlushed fails closed instead of hanging!
    pass(OUTBOX_LIMITS.spacingMs * 2);
    state.epoch = 2;
    expect(await outbox.waitStepStartedFlushed("s1")).toEqual({
      flushed: false,
      reason: "step_started_not_flushed",
    });
    outbox.close();
  });

  it("forwards redeemSecret in jobBridge when present", async () => {
    const calls: unknown[] = [];
    const bridge = jobBridge({
      publishJobEvent: () => "sent",
      connectionEpoch: () => 1,
      contactAgeMs: () => 0,
      redeemSecret: async (req: unknown) => {
        calls.push(req);
        return { ok: true, value: "pw" };
      },
    });
    expect(typeof bridge?.redeemSecret).toBe("function");
    const res = await bridge?.redeemSecret?.({
      jobId: "j1",
      ref: "sr_1",
      stepId: "s1",
    });
    expect(res).toEqual({ ok: true, value: "pw" });
    expect(calls).toEqual([{ jobId: "j1", ref: "sr_1", stepId: "s1" }]);
  });
});
