/**
 * Runs a whole desktop UI script next to the screen (P2-04a; desk contract v3
 * sections 7, 9 and 10.1).
 *
 * The provider's desk guard owns the job: the fence, the idempotent answer,
 * one script per session and the deadline. The UI engine interprets the
 * script. Between the two, every action goes through the own-machine safety
 * checks (`DeskSafety.runInJob`): consent, kill switch, app allow list,
 * system shortcuts, shell permission and pause on input hold for each step
 * of a script exactly as for a single action.
 *
 * - **Start.** Checks in the contract's order: kill switch, remote control,
 *   fence, consent, session usable, schema and capabilities, shell. One
 *   script runs on this machine at a time.
 * - **Cancel.** The script stops between actions and runs its clean-up
 *   steps. An action still running after 3 seconds is aborted, and the job
 *   ends within 10 seconds.
 * - **Pause.** A takeover (a raised fence) or the person's own input aborts
 *   the action in flight and starts no other. `paused` goes out once the
 *   provider's call has ended, or after 1 second. A hand back with a newer
 *   token runs the interrupted step again from its start. A script the
 *   person started here has nobody to hand it back, so it ends instead.
 * - **Bridge loss.** For a job from the server: no new action once the last
 *   answered bridge message is 30 seconds old; at 60 seconds the job ends
 *   `DESK_UNAVAILABLE` (`bridge_lost`) without its clean-up steps.
 * - **Screenshots** leave the machine only from a desk that masks secret
 *   fields itself and did so (X11 today; threat review DR10, BOFF-18783).
 * - **Secrets.** There is no way to type one from a script until the desk
 *   can redeem one-time references (P2-17c): `secret_fill` is not offered.
 * - **Terminal steps** that this desk's capabilities do not cover are refused
 *   `UNSUPPORTED_ON_DESK` before any action runs (`terminal-gate.ts`, TM10).
 */
import {
  createDeskDriver,
  deskBackendFromAct,
  type DeskCallContext,
} from "@burdenoff/ui-engine/desk";
import {
  realClock,
  runDesktopUiScript,
  type UiClock,
  type UiDeskDriver,
  type UiRunEvent,
  type UiRunResult,
} from "@burdenoff/ui-engine/interpret";
import {
  checkDesktopScriptForDesk,
  DESKTOP_SCRIPT_SCHEMA_HASH,
  type DesktopUiScript,
  parseDesktopUiScript,
  UI_SCRIPT_VERSION,
  walkSteps,
} from "@burdenoff/ui-engine/script";
import {
  DESK_V3_LIMITS,
  type DeskAction,
  type DeskActError,
  type DeskCapabilities,
  type DeskJobError,
  type DeskJobEventEnvelope,
  type DeskRunAck,
  type DeskRunContext,
  type DeskRunOutcome,
  type DeskRunRequest,
  type DeskRunResult,
  type DeskSession,
  parseDeskCancelRequest,
  parseDeskResumeRequest,
  parseDeskRunRequest,
} from "@vibecontrols/plugin-sdk/desk";
import type { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import { frameSize, runtimeFrameEncoder } from "./bridge-stream.js";
import {
  type DeskManager,
  DeskManagerError,
  type FenceReason,
} from "./manager.js";
import {
  type JobBridge,
  type JobEvents,
  JobOutbox,
  LocalJobLog,
} from "./run-events.js";
import type {
  DeskRequester,
  DeskRemoteResult,
  DeskSafety,
  SessionEndReason,
} from "./safety.js";
import { pngSize } from "./stream.js";
import { terminalStepRefusal } from "./terminal-gate.js";

export const RUN_LIMITS = {
  /** An action still running this long after a cancel is aborted. */
  cancelActionMs: 3_000,
  /**
   * A cancelled job ends by now, clean-up done or not. The contract allows
   * 10 s; the rest is for the events still queued before the end.
   */
  cancelMs: 7_000,
  /** `paused` waits at most this long for the provider's call to end. */
  quiesceMs: 1_000,
  /** Age of the last answered bridge message: no new action, then the end. */
  contactHoldMs: 30_000,
  contactLostMs: 60_000,
  /** The provider's answer about its session; the server waits 2 s for ours. */
  sessionsMs: 1_500,
  /** Longest single action without a timeout of its own. */
  actionMs: 120_000,
  /** A checkpoint with more variables than this is not recorded. */
  checkpointBytes: 256 * 1024,
  /** A failure's detail over this is left out. */
  detailBytes: 8 * 1024,
  /** JPEG bytes of an inline screenshot: 512 KiB after base64. */
  screenshotBytes: 384 * 1024,
  /** Jobs remembered after they ended. */
  endedJobs: 50,
} as const;

/** Desks that mask secret fields in their screenshots, and say when not. */
export const SELF_MASKING_KINDS: ReadonlySet<string> = new Set(["x11"]);

/** Actions that type a secret: not offered until P2-17c. */
const SECRET_ACTIONS: ReadonlySet<string> = new Set([
  "secret_fill",
  "terminal.secret_fill",
]);

const errorOf = (
  code: DeskActError["code"],
  message: string,
  detail?: Record<string, unknown>,
): DeskActError => (detail ? { code, message, detail } : { code, message });

/** Wall time without the pauses, so a wait does not run out during one. */
export class PausableClock implements UiClock {
  private pausedAt: number | null = null;
  private lost = 0;

  now(): number {
    return (this.pausedAt ?? Date.now()) - this.lost;
  }

  pause(): void {
    this.pausedAt ??= Date.now();
  }

  resume(): void {
    if (this.pausedAt === null) return;
    this.lost += Date.now() - this.pausedAt;
    this.pausedAt = null;
  }

  sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return realClock.sleep(ms, signal);
  }
}

interface Job {
  request: DeskRunRequest;
  requester: DeskRequester;
  provider: string;
  script: DesktopUiScript;
  capabilities: DeskCapabilities;
  allowShell: boolean;
  /** Null for a script the person started here. */
  contact: (() => number | null) | null;
  events: JobEvents;
  clock: PausableClock;
  /** Aborted by a cancel: the engine stops between actions. */
  cancel: AbortController;
  /** The action in flight. */
  action: AbortController | null;
  /** That action belongs to the script's clean-up. */
  cleaningUp: boolean;
  /** Provider calls that have not ended. */
  calls: Set<Promise<void>>;
  state: "running" | "pausing" | "paused" | "ended";
  /** An action was cut off by a pause; its step runs again. */
  interrupted: boolean;
  stepId: string;
  /** Resolves when the state leaves `pausing`. */
  quiesced: Promise<void>;
  /** Wakes everything that waits for the job to go on or end. */
  wake: PromiseWithResolvers<void>;
  /** Ends the job now with this outcome. */
  force: PromiseWithResolvers<DeskRunOutcome>;
  context: DeskRunContext | null;
  /** Gives the session back; null while the job is not in control. */
  release: ((leave?: boolean) => void) | null;
  timers: Array<ReturnType<typeof setTimeout>>;
  shots: Map<string, { mime: "image/jpeg"; dataBase64: string }>;
  lastError: DeskJobError | null;
  steps: number;
  saidNoScreenshots: boolean;
}

export interface DeskRunnerOptions {
  manager: DeskManager;
  safety: DeskSafety;
  /** The agent's bridge for jobs; null when the agent is too old for them. */
  bridge: () => JobBridge | null;
  log?: BoundLogger;
  /** Shorter times for tests. */
  limits?: Partial<Record<keyof typeof RUN_LIMITS, number>>;
  /** Whether the recorder can record this provider's desk (P2-04b). */
  canRecord?: (provider: string) => boolean;
}

/** How a run request arrived. */
export type RunOrigin =
  | { kind: "bridge" }
  | { kind: "local"; onEvent?: (envelope: DeskJobEventEnvelope) => void };

/** The answer to a request that is not a valid one. */
export class DeskRunBadRequest extends Error {
  readonly code = "BAD_REQUEST";
}

type JobAnswer =
  | { ok: true; jobId: string }
  | { ok: false; jobId: string; error: DeskActError };

export class DeskRunner {
  private job: Job | null = null;
  private stopped = false;
  private readonly ended = new Map<string, JobEvents>();
  private readonly limits: Record<keyof typeof RUN_LIMITS, number>;

  constructor(private readonly options: DeskRunnerOptions) {
    this.limits = { ...RUN_LIMITS, ...options.limits };
    options.manager.observeRuns({
      fenceRaised: (provider, deskId, reason) =>
        this.fenceRaised(provider, deskId, reason),
      acting: (provider, deskId) =>
        this.onDesk(provider, deskId) &&
        this.job?.state !== "paused" &&
        this.job?.state !== "ended",
    });
    options.safety.onSessionEvent((event) => {
      if (event.event === "ended" && event.reason) {
        this.sessionEnded(event.reason);
      }
    });
  }

  /** The job running or paused now. */
  current(): { jobId: string; paused: boolean } | null {
    return this.job
      ? { jobId: this.job.request.jobId, paused: this.job.state === "paused" }
      : null;
  }

  /** Events of a script started on this machine, for the local route. */
  localEvents(jobId: string): readonly DeskJobEventEnvelope[] | null {
    const events =
      this.job?.request.jobId === jobId
        ? this.job.events
        : this.ended.get(jobId);
    return events instanceof LocalJobLog ? events.list() : null;
  }

  /** The machine is stopping: end the job now. */
  stop(): void {
    this.stopped = true;
    this.end(errorOf("DESK_OFFLINE", "the desk plugin is stopping"));
    for (const events of this.ended.values()) events.close();
  }

  /**
   * What a script can use on a provider's desk (contract section 6).
   * `secret_fill` and `terminal.secret_fill` are left out until a script can
   * redeem a secret (P2-17c).
   */
  capabilities(
    provider: string,
    shell = this.shellSomewhere(),
  ): DeskCapabilities {
    const desk = this.options.manager.capabilitiesOf(provider);
    return {
      deskContractVersion: 3,
      actions: (desk?.actions ?? []).filter((a) => !SECRET_ACTIONS.has(a)),
      targetKinds: [...(desk?.targetKinds ?? [])],
      selectorPlatforms: [...(desk?.selectorPlatforms ?? [])],
      scriptVersions: [UI_SCRIPT_VERSION],
      scriptSchemaHashes: [DESKTOP_SCRIPT_SCHEMA_HASH],
      recorder: this.options.canRecord?.(provider) ?? false,
      stream: (desk?.actions ?? []).includes("screenshot"),
      allowShell: shell && this.options.manager.shellSetting,
      sessions: true,
    };
  }

  /** {@link capabilities} of the desk a request without a provider goes to. */
  async defaultCapabilities(): Promise<DeskCapabilities | null> {
    const provider = await this.resolve(undefined);
    return typeof provider === "string" ? this.capabilities(provider) : null;
  }

  /** Whether the person allowed shell steps to any workflow on this machine. */
  private shellSomewhere(): boolean {
    const { robot, subjects } = this.options.safety.store.read();
    return (
      robot?.shell === true ||
      Object.values(subjects ?? {}).some((a) => a.shell === true)
    );
  }

  /** The machine's sessions with who is busy on them (contract section 9). */
  async sessions(requested?: string): Promise<DeskSession[]> {
    const provider = await this.resolve(requested);
    if (typeof provider !== "string") return [];
    const sessions = await this.askSessions(provider);
    const job = this.job;
    const holder = this.options.safety.current();
    const busy = job
      ? {
          jobId: job.request.jobId,
          holderKind:
            job.state === "paused"
              ? ("person" as const)
              : (holder?.holderKind ?? ("steward" as const)),
        }
      : holder
        ? { holderKind: holder.holderKind ?? ("steward" as const) }
        : null;
    return (sessions ?? []).map((session) => ({ ...session, busy }));
  }

  private async resolve(requested?: string): Promise<string | DeskActError> {
    try {
      return await this.options.manager.resolveProviderName(requested);
    } catch (err) {
      if (!(err instanceof DeskManagerError)) throw err;
      return errorOf("DESK_OFFLINE", err.message);
    }
  }

  /** `desk.run`, or a script the person starts on this machine. */
  async start(
    payload: unknown,
    requester: DeskRequester,
    origin: RunOrigin,
  ): Promise<DeskRunAck> {
    const parsed = parseDeskRunRequest(payload);
    if (!parsed.ok) throw new DeskRunBadRequest(parsed.error);
    const request = parsed.value;
    const refused = (error: DeskActError): DeskRunAck => ({
      jobId: request.jobId,
      accepted: false,
      error,
    });
    if (this.stopped) {
      return refused(errorOf("DESK_OFFLINE", "the desk plugin is stopping"));
    }
    const provider = await this.resolve(request.provider);
    if (typeof provider !== "string") return refused(provider);

    const { manager, safety } = this.options;
    // Refreshes the switches the guard reads. A machine its owner stopped,
    // or a request nobody approved, never gets as far as its provider.
    const remote = await manager.remoteControlOn();
    const admitted =
      remote && !manager.killSwitchEngaged && safety.permitRun(requester);
    const session =
      admitted && admitted.ok ? await this.unusable(provider) : null;

    const allowShell =
      request.allowShell && admitted !== false && admitted.ok && admitted.shell;
    const capabilities = this.capabilities(provider, allowShell);
    const script = this.check(request, capabilities);
    const bridge = origin.kind === "bridge" ? this.options.bridge() : null;

    let job: Job | null = null;
    const handle = await manager.runScript(
      provider,
      request,
      async (context) => {
        // The guard accepted the request before it calls this.
        job = this.newJob(
          request,
          requester,
          provider,
          script as DesktopUiScript,
          capabilities,
          origin,
        );
        return this.execute(job, context);
      },
      {
        approved: () => safety.permitRun(requester).ok,
        refuse: () => {
          const busy = this.job?.request.jobId;
          if (busy !== undefined) {
            return errorOf(
              "DESK_UNAVAILABLE",
              "another script is running on this machine",
              { busyJobId: busy },
            );
          }
          const holder = safety.scriptBlockedBy(requester, {
            deskId: request.deskId,
            fencingToken: BigInt(request.fencingToken),
          });
          if (holder !== null) {
            return errorOf("DESK_UNAVAILABLE", holder, { reason: "in_use" });
          }
          if (origin.kind === "bridge") {
            if (!bridge) {
              return errorOf(
                "DESK_UNAVAILABLE",
                "the agent on this machine is too old to run scripts; update it",
                { reason: "agent_outdated" },
              );
            }
            const age = bridge.contactAgeMs();
            if (age === null || age >= this.limits.contactHoldMs) {
              return errorOf(
                "DESK_UNAVAILABLE",
                "the machine has lost contact with the server",
                { reason: "bridge_lost" },
              );
            }
          }
          return session ?? ("code" in script ? script : null);
        },
        capabilities,
        allowShell: capabilities.allowShell,
      },
    );
    const { ack, finished } = handle;
    if (ack.replay) {
      // Only a job that is over has an end to send again.
      this.ended.get(request.jobId)?.resendFinished();
      return ack;
    }
    if (ack.error?.code === "CONSENT_REQUIRED" && admitted && !admitted.ok) {
      return refused(errorOf("CONSENT_REQUIRED", admitted.message));
    }
    void finished?.then((result) => {
      if (job) this.finish(job, result);
    });
    return ack;
  }

  /** The provider's sessions, within our time even if it ignores its signal. */
  private async askSessions(
    provider: string,
  ): Promise<DeskSession[] | undefined> {
    const late = Promise.withResolvers<never>();
    const timer = setTimeout(
      () => late.reject(new Error("no answer in time")),
      this.limits.sessionsMs,
    );
    try {
      return await Promise.race([
        this.options.manager.sessionsOf(
          provider,
          AbortSignal.timeout(this.limits.sessionsMs),
        ),
        late.promise,
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Why the provider's session cannot run a script; null when it can. */
  private async unusable(provider: string): Promise<DeskActError | null> {
    let sessions: DeskSession[] | undefined;
    try {
      sessions = await this.askSessions(provider);
    } catch (err) {
      this.options.log?.warn(
        `desk provider ${provider} did not report its session: ${err instanceof Error ? err.message : String(err)}`,
      );
      return errorOf(
        "DESK_UNAVAILABLE",
        "the desk did not say whether its session can be used",
        { reason: "session_unknown" },
      );
    }
    // A provider without sessions (the managed browser) is always usable.
    const session = sessions?.[0];
    if (sessions === undefined) return null;
    if (session?.locked) {
      return errorOf("DESK_UNAVAILABLE", "the screen is locked", {
        reason: "locked",
      });
    }
    return session?.interactive
      ? null
      : errorOf("DESK_UNAVAILABLE", "no interactive session", {
          reason: "no_session",
        });
  }

  /** The parsed script, or why this desk cannot run it. */
  private check(
    request: DeskRunRequest,
    capabilities: DeskCapabilities,
  ): DesktopUiScript | DeskActError {
    if (request.schemaHash !== DESKTOP_SCRIPT_SCHEMA_HASH) {
      return errorOf(
        "UNSUPPORTED_ON_DESK",
        "this desk does not accept the script's schema",
        { schemaHash: request.schemaHash.slice(0, 128) },
      );
    }
    // Terminal steps first, on the script as it arrived (TM10): a terminal
    // step this desk cannot run is refused with its own reason, before the
    // desktop schema, which has no terminal step, sees it.
    const terminal = terminalStepRefusal(request.script, capabilities);
    if (terminal) {
      return errorOf("UNSUPPORTED_ON_DESK", terminal.message, {
        reason: "terminal_step",
        step: terminal.path,
        action: terminal.action,
        terminalReason: terminal.reason,
      });
    }
    let script: DesktopUiScript;
    try {
      script = parseDesktopUiScript(request.script, { resolved: true });
    } catch (err) {
      return errorOf(
        "UNSUPPORTED_ON_DESK",
        `the script is not valid: ${err instanceof Error ? err.message.slice(0, 500) : "unreadable"}`,
        { reason: "invalid_script" },
      );
    }
    const start = request.startAtStep ?? 0;
    if (start > script.steps.length) {
      return errorOf(
        "UNSUPPORTED_ON_DESK",
        "startAtStep is past the script's last step",
        { reason: "invalid_script" },
      );
    }
    const verdict = checkDesktopScriptForDesk(script, capabilities, {
      allowShell: capabilities.allowShell,
    });
    if (verdict.ok) return script;
    return errorOf(
      verdict.code,
      verdict.message,
      verdict.code === "SHELL_NOT_ALLOWED"
        ? { steps: verdict.steps.slice(0, 20) }
        : { shortfalls: verdict.shortfalls.slice(0, 20) },
    );
  }

  private newJob(
    request: DeskRunRequest,
    requester: DeskRequester,
    provider: string,
    script: DesktopUiScript,
    capabilities: DeskCapabilities,
    origin: RunOrigin,
  ): Job {
    const job: Job = {
      request,
      requester,
      provider,
      script: {
        ...script,
        settings: {
          ...script.settings,
          screenshots:
            request.screenshots === "every_step"
              ? "everyStep"
              : request.screenshots === "off"
                ? "never"
                : "onFailure",
        },
      },
      capabilities,
      allowShell: capabilities.allowShell,
      contact:
        origin.kind === "bridge"
          ? () => this.options.bridge()?.contactAgeMs() ?? null
          : null,
      events:
        origin.kind === "bridge"
          ? new JobOutbox(request.jobId, { bridge: this.options.bridge })
          : new LocalJobLog(request.jobId, origin.onEvent),
      clock: new PausableClock(),
      cancel: new AbortController(),
      action: null,
      cleaningUp: false,
      calls: new Set(),
      state: "running",
      interrupted: false,
      stepId: "",
      quiesced: Promise.resolve(),
      wake: Promise.withResolvers<void>(),
      force: Promise.withResolvers<DeskRunOutcome>(),
      context: null,
      release: null,
      timers: [],
      shots: new Map(),
      lastError: null,
      steps: 0,
      saidNoScreenshots: false,
    };
    this.job = job;
    return job;
  }

  /** The guard's executor: interpret the script until it, or we, end it. */
  private async execute(
    job: Job,
    context: DeskRunContext,
  ): Promise<DeskRunOutcome> {
    job.context = context;
    if (!this.takeControl(job)) {
      return {
        status: "failed",
        error: errorOf("CONSENT_REQUIRED", "the approval was withdrawn"),
        stepCount: 0,
      };
    }
    this.options.log?.info(`desk script job ${job.request.jobId} started`);
    this.options.manager.audit("desk.run.started", {
      jobId: job.request.jobId,
      provider: job.provider,
      allowShell: job.allowShell,
    });
    job.events.push({
      kind: "started",
      at: new Date().toISOString(),
      sessionKey: job.request.deskId,
      provider: job.provider,
      stepCount: [...walkSteps(job.script)].length,
    });
    if (job.contact) {
      const watch = setInterval(
        () => this.watchContact(job),
        Math.min(1_000, this.limits.contactLostMs / 4),
      );
      (watch as { unref?: () => void }).unref?.();
      job.timers.push(watch);
    }
    return Promise.race([this.interpret(job), job.force.promise]);
  }

  /** The job's holder is in control of the machine, under the job's token. */
  private takeControl(job: Job): boolean {
    const release = this.options.safety.beginScript(job.requester, {
      deskId: job.request.deskId,
      provider: job.provider,
      fencingToken: job.context?.fencingToken() ?? 0n,
    });
    if (!release) return false;
    job.release = release;
    return true;
  }

  private async interpret(job: Job): Promise<DeskRunOutcome> {
    const { request, script } = job;
    const start = request.startAtStep ?? 0;
    const pastTheEnd = start >= script.steps.length && start > 0;
    const nothingLeft = pastTheEnd && !script.cleanup?.length;
    // Only the outputs are left: evaluate them from the checkpoint, behind a
    // step that does nothing (a script needs one).
    const body: DesktopUiScript = nothingLeft
      ? { ...script, steps: [{ id: "resumed", action: "log", message: "" }] }
      : script;
    const result = await runDesktopUiScript(body, this.driver(job), {
      ...(request.inputs ? { inputs: request.inputs } : {}),
      ...(start > 0 && !nothingLeft
        ? { startAt: pastTheEnd ? "cleanup.0" : String(start) }
        : {}),
      ...(request.checkpoint ? { variables: request.checkpoint.vars } : {}),
      allowShell: job.allowShell,
      schemaHash: request.schemaHash,
      signal: job.cancel.signal,
      onEvent: (event) => {
        if (!nothingLeft) this.report(job, event);
      },
      // A step a pause cut off runs again from its start after the hand back.
      restartStep: async () => {
        if (!job.interrupted) return false;
        job.interrupted = false;
        await this.handedBack(job);
        return job.state === "running";
      },
      onCheckpoint: ({ stepIndex, variables }) => {
        if (nothingLeft) return;
        const bytes = Buffer.byteLength(JSON.stringify(variables), "utf8");
        if (bytes > this.limits.checkpointBytes) return;
        job.events.push({ kind: "checkpoint", stepIndex, vars: variables });
      },
    });
    return this.outcomeOf(job, result);
  }

  private outcomeOf(job: Job, result: UiRunResult): DeskRunOutcome {
    const stepCount = job.steps;
    if (job.cancel.signal.aborted) return { status: "cancelled", stepCount };
    if (result.status === "succeeded") {
      return { status: "succeeded", outputs: result.outputs, stepCount };
    }
    const { code, message, stepId } = result.error ?? {
      code: "ACTION_FAILED",
      message: "the script failed",
    };
    const detail =
      job.lastError?.code === code ? job.lastError.detail : undefined;
    return {
      status: "failed",
      error: { code, message, ...(detail ? { detail } : {}) },
      ...(stepId === undefined ? {} : { failedStep: stepId }),
      stepCount,
    };
  }

  /** The engine's step events in the contract's form. */
  private report(job: Job, event: UiRunEvent): void {
    const { stepId = "", stepPath = "", durationMs = 0 } = event;
    switch (event.kind) {
      case "STEP_STARTED":
        job.stepId = stepId;
        job.interrupted = false;
        job.steps += 1;
        job.events.push({
          kind: "step_started",
          stepId,
          stepPath,
          action: event.action ?? "",
          at: new Date().toISOString(),
        });
        return;
      case "STEP_PASSED":
        this.sendShot(job, event, "step");
        job.events.push({
          kind: "step_succeeded",
          stepId,
          stepPath,
          durationMs,
          ...(event.resolvedBy ? { resolvedBy: event.resolvedBy } : {}),
        });
        return;
      case "STEP_FAILED": {
        this.sendShot(job, event, "failure");
        const detail = event.detail;
        const small =
          detail !== undefined &&
          JSON.stringify(detail).length <= this.limits.detailBytes;
        job.lastError = {
          code: event.errorCode ?? "ACTION_FAILED",
          message: event.message ?? "the step failed",
          ...(small ? { detail } : {}),
        };
        job.events.push({
          kind: "step_failed",
          stepId,
          stepPath,
          durationMs,
          error: job.lastError,
        });
        return;
      }
      case "LOG": {
        const level = event.detail?.["level"];
        job.events.push({
          kind: "log",
          level:
            level === "debug" || level === "warn" || level === "error"
              ? level
              : "info",
          message: (event.message ?? "").slice(
            0,
            DESK_V3_LIMITS.logMessageChars,
          ),
          ...(stepId ? { stepId } : {}),
        });
        return;
      }
      default:
        // Skipped steps say nothing; `finished` comes from the guard.
        return;
    }
  }

  private sendShot(
    job: Job,
    event: UiRunEvent,
    reason: "failure" | "step",
  ): void {
    const shot = job.shots.get(event.screenshotFileId ?? "");
    if (!shot) return;
    job.shots.clear();
    job.events.push({
      kind: "screenshot",
      stepId: event.stepId ?? "",
      reason,
      ...shot,
    });
  }

  private driver(job: Job): UiDeskDriver {
    return createDeskDriver(
      deskBackendFromAct({
        capabilities: () => job.capabilities,
        act: (action, call) => this.act(job, action, call),
      }),
      {
        clock: job.clock,
        secretRefFor: () => undefined,
        ...(job.request.screenshots === "off"
          ? {}
          : { storeScreenshot: (png) => this.keepShot(job, png) }),
      },
    );
  }

  /** One action of the script, through the safety checks and the guard. */
  private async act(
    job: Job,
    action: DeskAction,
    { stepId, timeoutMs, signal }: DeskCallContext,
  ): Promise<DeskRemoteResult> {
    const over = (): DeskRemoteResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: { code: "DESK_UNAVAILABLE", message: "the script was stopped" },
    });
    const cutOff = (): DeskRemoteResult => {
      job.interrupted = true;
      return over();
    };
    await this.inContact(job);
    const context = job.context;
    // The engine passes the cancel signal for every step but the clean-up:
    // one step can need several actions, and none starts after a cancel.
    if (job.state === "ended" || !context || signal?.aborted) return over();
    if (job.state === "running" && context.fenced()) {
      this.pause(job, "takeover");
    }
    if (job.state !== "running") return cutOff();

    const stop = new AbortController();
    job.action = stop;
    job.cleaningUp = signal === undefined;
    const result = await this.options.safety.runInJob(
      job.requester,
      job.provider,
      context,
      action,
      {
        stepId,
        timeoutMs:
          action.type === "shell"
            ? action.timeoutMs
            : (timeoutMs ?? job.request.stepTimeoutMs ?? this.limits.actionMs),
      },
      stop.signal,
      (ended) => {
        job.calls.add(ended);
        void ended.then(() => job.calls.delete(ended));
      },
    );
    if (job.action === stop) job.action = null;
    // The awaits above can change the state; read it afresh.
    const state = this.stateOf(job);
    if (state === "ended") return over();
    if (state !== "running") return cutOff();
    const code = result.error?.code;
    if (
      (code === "STALE_FENCING_TOKEN" || code === "LEASE_PREEMPTED") &&
      context.fenced()
    ) {
      this.pause(job, "takeover");
      return cutOff();
    }
    return action.type === "screenshot" ? this.maskedOnly(job, result) : result;
  }

  private stateOf(job: Job): Job["state"] {
    return job.state;
  }

  /** Drop a screenshot that no one can vouch for (threat review DR10). */
  private maskedOnly(job: Job, result: DeskRemoteResult): DeskRemoteResult {
    if (!result.screenshotPng) return result;
    const kind = this.options.manager.kindOf(job.provider) ?? "";
    // A self-masking desk adds a text when it could not mask.
    if (SELF_MASKING_KINDS.has(kind) && !result.text) return result;
    if (!job.saidNoScreenshots) {
      job.saidNoScreenshots = true;
      job.events.push({
        kind: "log",
        level: "warn",
        message:
          "Screenshots of this desk are not sent: nothing confirms that secret fields are masked.",
      });
    }
    return { ...result, screenshotPng: undefined };
  }

  /** A small JPEG of the screenshot, kept until its step event goes out. */
  private async keepShot(job: Job, png: Uint8Array): Promise<string | null> {
    const encode = runtimeFrameEncoder();
    const screen = pngSize(png);
    if (!encode || !screen) return null;
    const size = frameSize(screen, 1_280);
    for (const quality of [60, 36, 20]) {
      const jpeg = await encode(png, { ...size, quality });
      if (jpeg.byteLength > this.limits.screenshotBytes) continue;
      const id = `shot-${crypto.randomUUID()}`;
      job.shots.set(id, {
        mime: "image/jpeg",
        dataBase64: Buffer.from(jpeg).toString("base64"),
      });
      return id;
    }
    return null;
  }

  // Pause and hand back (contract section 10.1) ------------------------------

  private onDesk(provider: string, deskId: string): boolean {
    return (
      this.job?.provider === provider && this.job.request.deskId === deskId
    );
  }

  private fenceRaised(
    provider: string,
    deskId: string,
    reason: FenceReason,
  ): void {
    const job = this.job;
    if (job && this.onDesk(provider, deskId) && job.context?.fenced()) {
      this.pause(job, reason);
    }
  }

  /** Abort the action in flight, start no other, and then say `paused`. */
  private pause(job: Job, reason: FenceReason): void {
    if (job.state !== "running") return;
    // The clean-up steps of a cancelled script do not wait for a hand back.
    if (job.cancel.signal.aborted) {
      job.force.resolve({ status: "cancelled", stepCount: job.steps });
      return;
    }
    // No server hands a local script back, so it ends here, and nothing it
    // started, or would start, reaches the screen.
    if (!job.contact) {
      this.end(
        errorOf(
          "LEASE_PREEMPTED",
          reason === "user_input"
            ? "you used the mouse or keyboard; start the script again, or first run 'vibe desk pause-on-input off --for workflow'"
            : "someone took over the desk",
        ),
      );
      job.state = "ended";
      job.cancel.abort();
      job.action?.abort();
      return;
    }
    job.state = "pausing";
    job.clock.pause();
    job.action?.abort();
    job.quiesced = Promise.race([
      Promise.all(job.calls),
      realClock.sleep(this.limits.quiesceMs),
    ]).then(() => {
      if (job.state !== "pausing") return;
      job.state = "paused";
      job.events.push({
        kind: "paused",
        reason,
        stepId: job.stepId,
        at: new Date().toISOString(),
      });
    });
  }

  /** Wait until a paused job goes on or ends. */
  private async handedBack(job: Job): Promise<void> {
    while (job.state === "pausing" || job.state === "paused") {
      await job.wake.promise;
    }
  }

  private wake(job: Job): void {
    job.wake.resolve();
    job.wake = Promise.withResolvers<void>();
  }

  /** `desk.resume`: the hand back of a paused job. */
  async resume(payload: unknown): Promise<JobAnswer> {
    const parsed = parseDeskResumeRequest(payload);
    if (!parsed.ok) throw new DeskRunBadRequest(parsed.error);
    const { jobId, fencingToken, secretRefs } = parsed.value;
    const no = (error: DeskActError): JobAnswer => ({
      ok: false,
      jobId,
      error,
    });
    const job = this.job;
    if (!job || job.request.jobId !== jobId) {
      return no(errorOf("DESK_UNAVAILABLE", "no such running job"));
    }
    await job.quiesced;
    if (!(await this.options.manager.remoteControlOn())) {
      return no(
        errorOf("LOCAL_CONSENT_OFF", "remote control is off on this machine"),
      );
    }
    // Nothing below awaits, so the person cannot take over in between.
    if (job.state !== "paused") {
      return no(errorOf("DESK_UNAVAILABLE", "the job is not paused"));
    }
    if (this.options.manager.killSwitchEngaged) {
      return no(errorOf("KILL_SWITCH", "the kill switch is engaged"));
    }
    const permit = this.options.safety.permitRun(job.requester);
    if (!permit.ok) return no(errorOf("CONSENT_REQUIRED", permit.message));
    const blocked = this.options.safety.scriptBlockedBy(job.requester, {
      deskId: job.request.deskId,
      fencingToken: BigInt(fencingToken),
    });
    if (blocked !== null) return no(errorOf("DESK_UNAVAILABLE", blocked));
    const answer = this.options.manager.resumeRun(job.provider, {
      jobId,
      deskId: job.request.deskId,
      fencingToken,
      ...(secretRefs ? { secretRefs } : {}),
    });
    if (!answer.ok) return no(answer.error);
    job.release?.();
    job.release = null;
    this.takeControl(job);
    job.state = "running";
    job.clock.resume();
    job.events.push({ kind: "resumed", at: new Date().toISOString() });
    this.wake(job);
    return { ok: true, jobId };
  }

  // Ending ------------------------------------------------------------------

  /** `desk.cancel`: stop between actions, clean up, end within 10 seconds. */
  cancel(payload: unknown): JobAnswer & { cancelled: boolean } {
    const parsed = parseDeskCancelRequest(payload);
    if (!parsed.ok) throw new DeskRunBadRequest(parsed.error);
    const { jobId } = parsed.value;
    const job = this.job;
    // A job that is over, or never ran here, has nothing left to stop.
    if (!job || job.request.jobId !== jobId) {
      return { ok: true, jobId, cancelled: false };
    }
    if (job.cancel.signal.aborted) return { ok: true, jobId, cancelled: true };
    job.cancel.abort();
    const cancelled = () =>
      job.force.resolve({ status: "cancelled", stepCount: job.steps });
    if (job.state !== "running") {
      // A person has the desk: the clean-up steps could not act.
      cancelled();
    } else {
      job.timers.push(
        setTimeout(() => {
          if (!job.cleaningUp) job.action?.abort();
        }, this.limits.cancelActionMs),
        setTimeout(cancelled, this.limits.cancelMs),
      );
    }
    return { ok: true, jobId, cancelled: true };
  }

  /** End the job now, without its clean-up steps. */
  private end(error: DeskActError): void {
    const job = this.job;
    job?.force.resolve({ status: "failed", error, stepCount: job.steps });
  }

  /** The safety layer ended the session a job runs under. */
  private sessionEnded(reason: SessionEndReason): void {
    // While the job takes control, the session that ends is an older one.
    if (!this.job?.release) return;
    switch (reason) {
      case "consent_revoked":
        this.end(
          errorOf(
            "CONSENT_REQUIRED",
            "the person at this machine withdrew or changed the approval",
          ),
        );
        return;
      case "superseded":
        this.end(
          errorOf("LEASE_PREEMPTED", "a newer lease took over this desk"),
        );
        return;
      case "stopped":
        this.end(errorOf("DESK_OFFLINE", "the desk plugin is stopping"));
        return;
      case "preempted":
        // The raised fence paused the job. Someone else may use the machine
        // until the hand back.
        this.job.release();
        this.job.release = null;
        return;
      default:
        // The guard ends the job on the kill switch.
        return;
    }
  }

  private watchContact(job: Job): void {
    const age = job.contact?.() ?? null;
    if (age !== null && age < this.limits.contactLostMs) return;
    this.end(
      errorOf(
        "DESK_UNAVAILABLE",
        "the machine lost contact with the server, so the script stopped",
        { reason: "bridge_lost" },
      ),
    );
  }

  /** Hold the next action while the server has not answered for a while. */
  private async inContact(job: Job): Promise<void> {
    if (!job.contact) return;
    const lost = () =>
      (job.contact?.() ?? Number.POSITIVE_INFINITY) >=
      this.limits.contactHoldMs;
    while (lost() && job.state !== "ended") await realClock.sleep(100);
  }

  /** The guard settled the job: exactly one `finished` event. */
  private finish(job: Job, result: DeskRunResult): void {
    const held = job.state === "paused" || job.state === "pausing";
    job.state = "ended";
    for (const timer of job.timers) clearTimeout(timer);
    job.cancel.abort();
    job.action?.abort();
    const release = job.release;
    job.release = null;
    // Nothing follows a local script, so its holder leaves at once.
    release?.(job.contact === null);
    this.wake(job);
    if (this.job === job) this.job = null;
    const outcome = {
      status: result.status,
      stepCount: result.stepCount,
      durationMs: result.durationMs,
      ...(result.outputs ? { outputs: result.outputs } : {}),
      ...(result.error ? { error: result.error } : {}),
      ...(result.failedStep ? { failedStep: result.failedStep } : {}),
    };
    const error =
      held && outcome.error?.code === "TIMEOUT"
        ? errorOf(
            "LEASE_PREEMPTED",
            "a person still had the desk when the job's time was up",
          )
        : outcome.error;
    job.events.push({
      kind: "finished",
      ...outcome,
      ...(error ? { error } : {}),
    });
    this.options.log?.info(
      `desk script job ${job.request.jobId} ended: ${outcome.status}${error ? ` (${error.code})` : ""}`,
    );
    this.options.manager.audit("desk.run.finished", {
      jobId: job.request.jobId,
      provider: job.provider,
      status: outcome.status,
      steps: outcome.stepCount,
      ...(error ? { error: error.code } : {}),
    });
    this.ended.set(job.request.jobId, job.events);
    const [oldest] = this.ended.keys();
    if (this.ended.size > this.limits.endedJobs && oldest !== undefined) {
      this.ended.get(oldest)?.close();
      this.ended.delete(oldest);
    }
  }
}
