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
 *   fields itself and did so (X11 and Windows today; threat review DR10,
 *   BOFF-18783). Screenshots are suppressed during and right after a secret
 *   step (DR4).
 * - **Secrets** (`P2-17c`, `BOFF-19880`): job-scoped `desk-secret` resolver
 *   redeems one-time references via `desk.secret.redeem { jobId, ref, stepId }`
 *   only after `step_started` has flushed, verifies desktop `expectedOrigin` /
 *   `expectedWindow` bindings `{ app, windowTitle?, processName }` before
 *   typing, zeroes secret byte buffers in `finally`, and scrubs resolved
 *   secrets and references from every emitted event, error, log, and mask.
 * - **Terminal steps** that this desk's capabilities do not cover are refused
 *   `UNSUPPORTED_ON_DESK` before any action runs (`terminal-gate.ts`, TM10).
 */
import {
  createDeskDriver,
  deskBackendFromAct,
  type DeskCallContext,
  isDeskWireTreeSnapshot,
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
  type DeskTarget,
  type DeskWindow,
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
import {
  type AuthorizedOnMachineVaultRef,
  type DeskSecretResolver,
  desktopOsOf,
  type DesktopWindowBinding,
  JobSecretResolver,
  type LiveDesktopState,
  mergeDesktopWindowBindings,
  parseDesktopWindowBinding,
  type RefProvenance,
  SECRET_REDACTED,
  SecretScrubber,
  verifyDesktopWindowBinding,
} from "./secret.js";
import {
  type LocalVaultDestination,
  type LocalVaultErrorCode,
  type LocalVaultFailureReason,
  LocalVaultResolver,
  type MachineVaultKind,
  type MachineVaultRef,
  parseMachineVaultRef,
} from "./secrets/local-vault.js";
import {
  parseRecordingSettings,
  type RecordedFrame,
  RECORDING_LIMITS,
  type RecordingPut,
  type RecordingSettings,
  SessionRecorder,
} from "./record.js";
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
export const SELF_MASKING_KINDS: ReadonlySet<string> = new Set([
  "x11",
  "windows",
]);

/** Terminal secret actions remain disabled until the terminal provider ships. */
const DISABLED_SECRET_ACTIONS: ReadonlySet<string> = new Set([
  "terminal.secret_fill",
]);

/**
 * UI actions whose completion genuinely navigates, closes, or switches focus
 * away from the screen after a secret step. Same-screen actions (`click`,
 * `doubleClick`, `invoke`, `type`, `setValue`, `clear`, `select`, `check`, etc.)
 * and read-only steps (`log`, `set`, `waitFor`, `screenshot`) keep screenshot
 * & live-view suppression active while a secret may still be visible (for
 * example, clicking "show password" or a checkbox). Suppression is released
 * ONLY after one of these actions completes (`STEP_PASSED`) or on job finish.
 */
const CAPTURE_SUPPRESSION_RELEASE_ACTIONS: ReadonlySet<string> = new Set([
  "navigate",
  "goBack",
  "reload",
  "closeTab",
  "closeApp",
  "closeWindow",
  "close_window",
  "focusWindow",
  "focus_window",
  "openApp",
  "windowState",
]);

/**
 * Whether a target carries an explicit app or non-wildcard window binding.
 * Unscoped `find` targets (`text`, `image`, `point`, or `selector` without
 * `app`/`window`) must not be stamped with post-hoc focused window provenance.
 */
function hasExplicitWindowScope(target: DeskTarget | undefined): boolean {
  if (!target) return false;
  if (target.by === "window") {
    return target.app.trim().length > 0;
  }
  if (target.by === "selector") {
    const hasApp = target.app !== undefined && target.app.trim().length > 0;
    const hasWindow =
      target.window !== undefined &&
      ((target.window.title !== undefined &&
        target.window.title.trim().length > 0 &&
        target.window.titleMatch !== "wildcard") ||
        (target.window.processName !== undefined &&
          target.window.processName.trim().length > 0) ||
        (target.window.class !== undefined &&
          target.window.class.trim().length > 0));
    return hasApp || hasWindow;
  }
  return false;
}

/** Maximum finished-job scrubbers retained while a recorder is active/flushing. */
const MAX_RETAINED_SCRUBBERS = 8;

const secretDecoder = new TextDecoder("utf-8", { fatal: false });

const errorOf = (
  code: DeskActError["code"],
  message: string,
  detail?: Record<string, unknown>,
): DeskActError => (detail ? { code, message, detail } : { code, message });

/** Extended `DeskCapabilities` advertising dynamically detected local vault kinds (P5-09b, §52.2). */
export interface DeskCapabilitiesWithLocalVaults extends DeskCapabilities {
  /** Supported on-machine vault kinds configured on this machine (contract §44.4, §52.2). */
  localVaults: MachineVaultKind[];
  /** Alias matching `wspace-integrations-svc` P5-09a `machineVaultKinds`. */
  localVaultKinds: MachineVaultKind[];
}

/** Optional ON_MACHINE fields accepted on a `secret_fill` action routed into `DeskRunner`. */
interface OnMachineSecretFillFields {
  retrieval?: "ON_MACHINE" | "CONTROL_PLANE";
  machineVaultRef?: MachineVaultRef;
  reference?: MachineVaultRef;
  expectedWindow?: DesktopWindowBinding;
}

const ON_MACHINE_SENTINEL_PREFIX = "__boff_on_machine_vault__:";

function onMachineSentinel(nonce: string, stepId: string): string {
  return `${ON_MACHINE_SENTINEL_PREFIX}${nonce}:${stepId}`;
}

function isLocalVaultErrorCode(value: unknown): value is LocalVaultErrorCode {
  return (
    value === "LOCAL_VAULT_UNAVAILABLE" ||
    value === "LOCAL_VAULT_REF_NOT_ALLOWED"
  );
}

function isPlainObj(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Verify that no script step embeds a `machineVaultRef` or `reference` object
 * directly in the script body (OV2), within a strict traversal depth and node
 * budget so oversized/deep payloads fail closed (P5-15).
 */
const MAX_SCRIPT_TRAVERSAL_DEPTH = 32;
const MAX_SCRIPT_TRAVERSAL_NODES = 10_000;

function assertScriptHasNoMachineVaultRef(value: unknown): void {
  const budget = { nodes: 0 };
  const visit = (node: unknown, depth: number): void => {
    if (depth > MAX_SCRIPT_TRAVERSAL_DEPTH) {
      throw new DeskRunBadRequest(
        "script exceeds maximum nesting depth during secret-reference inspection",
      );
    }
    if (node === null || typeof node !== "object") return;
    budget.nodes += 1;
    if (budget.nodes > MAX_SCRIPT_TRAVERSAL_NODES) {
      throw new DeskRunBadRequest(
        "script exceeds maximum node budget during secret-reference inspection",
      );
    }
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1);
      return;
    }
    const rec = node as Record<string, unknown>;
    if ("machineVaultRef" in rec || "reference" in rec) {
      throw new DeskRunBadRequest(
        "script steps must not contain machineVaultRef or reference fields",
      );
    }
    for (const v of Object.values(rec)) {
      visit(v, depth + 1);
    }
  };
  visit(value, 0);
}

function parseOnMachineStepEntry(
  entry: unknown,
  label: string,
): AuthorizedOnMachineVaultRef {
  if (!isPlainObj(entry)) {
    throw new DeskRunBadRequest(`${label} must be an object`);
  }
  if ("ref" in entry && entry["ref"] !== undefined) {
    throw new DeskRunBadRequest(
      `${label} cannot mix a control-plane ref with an ON_MACHINE vault reference`,
    );
  }
  const stepId = entry["stepId"];
  if (
    typeof stepId !== "string" ||
    stepId.length === 0 ||
    stepId.length > DESK_V3_LIMITS.idChars
  ) {
    throw new DeskRunBadRequest(`${label}.stepId must be a non-empty string`);
  }
  const retrieval = entry["retrieval"];
  if (retrieval !== undefined && retrieval !== "ON_MACHINE") {
    throw new DeskRunBadRequest(
      `${label}.retrieval must be ON_MACHINE for a local vault reference`,
    );
  }
  const hasMachineVaultRef = entry["machineVaultRef"] !== undefined;
  const hasReference = entry["reference"] !== undefined;
  if (!hasMachineVaultRef && !hasReference) {
    throw new DeskRunBadRequest(
      `${label} requires machineVaultRef or reference`,
    );
  }
  if (hasMachineVaultRef && hasReference) {
    throw new DeskRunBadRequest(
      `${label} must specify only one of machineVaultRef or reference`,
    );
  }
  const rawRef = hasMachineVaultRef
    ? entry["machineVaultRef"]
    : entry["reference"];
  const parsedRef = parseMachineVaultRef(rawRef);
  if (!parsedRef.ok) {
    throw new DeskRunBadRequest(`${label}: ${parsedRef.message}`);
  }
  let expectedWindow: DesktopWindowBinding | undefined;
  if (entry["expectedWindow"] !== undefined) {
    const parsedWin = parseDesktopWindowBinding(entry["expectedWindow"]);
    if (!parsedWin.ok) {
      throw new DeskRunBadRequest(
        `${label}.expectedWindow: ${parsedWin.message}`,
      );
    }
    expectedWindow = parsedWin.value;
  }
  return {
    stepId,
    reference: parsedRef.value,
    ...(expectedWindow !== undefined ? { expectedWindow } : {}),
  };
}

/**
 * Take the session recording setting (`recording { mode }`, P5-13c) out of a
 * `desk.run` payload. The rest goes to the SDK parser unchanged, so a desk
 * without recordings and this one read the same request the same way.
 */
export function extractRecording(payload: unknown): {
  runPayload: unknown;
  recording: RecordingSettings | null;
} {
  if (!isPlainObj(payload) || !Object.hasOwn(payload, "recording")) {
    return { runPayload: payload, recording: null };
  }
  const { recording: raw, ...rest } = payload;
  try {
    return { runPayload: rest, recording: parseRecordingSettings(raw) };
  } catch (err) {
    throw new DeskRunBadRequest(
      err instanceof Error ? err.message : "recording is not valid",
    );
  }
}

/**
 * Extract step-bound ON_MACHINE vault references from a `desk.run` payload
 * before passing the control-plane-only payload to SDK `parseDeskRunRequest`.
 * Enforces OV1 (no mixing control-plane and ON_MACHINE on the same stepId) and
 * OV2 (no `machineVaultRef`/`reference` embedded in `script`).
 */
function extractOnMachineRunPayload(payload: unknown): {
  sanitizedPayload: unknown;
  onMachineVaultRefs: Map<string, AuthorizedOnMachineVaultRef>;
} {
  const onMachineVaultRefs = new Map<string, AuthorizedOnMachineVaultRef>();
  if (!isPlainObj(payload)) {
    return { sanitizedPayload: payload, onMachineVaultRefs };
  }
  // Enforce array length caps BEFORE scanning or copying entries (P5-15).
  if (
    payload["secretRefs"] !== undefined &&
    (!Array.isArray(payload["secretRefs"]) ||
      payload["secretRefs"].length > DESK_V3_LIMITS.runSecretRefs)
  ) {
    throw new DeskRunBadRequest(
      `secretRefs must be an array of at most ${DESK_V3_LIMITS.runSecretRefs} entries`,
    );
  }
  if (
    payload["machineVaultRefs"] !== undefined &&
    (!Array.isArray(payload["machineVaultRefs"]) ||
      payload["machineVaultRefs"].length > DESK_V3_LIMITS.runSecretRefs)
  ) {
    throw new DeskRunBadRequest(
      `machineVaultRefs must be an array of at most ${DESK_V3_LIMITS.runSecretRefs} entries`,
    );
  }
  const totalBindingEntries =
    (Array.isArray(payload["secretRefs"]) ? payload["secretRefs"].length : 0) +
    (Array.isArray(payload["machineVaultRefs"])
      ? payload["machineVaultRefs"].length
      : 0);
  if (totalBindingEntries > DESK_V3_LIMITS.runSecretRefs) {
    throw new DeskRunBadRequest(
      `combined secretRefs and machineVaultRefs must be at most ${DESK_V3_LIMITS.runSecretRefs} entries`,
    );
  }
  assertScriptHasNoMachineVaultRef(payload["script"]);

  const controlPlaneStepIds = new Set<string>();
  const addOnMachine = (entry: AuthorizedOnMachineVaultRef, label: string) => {
    if (
      onMachineVaultRefs.has(entry.stepId) ||
      controlPlaneStepIds.has(entry.stepId)
    ) {
      throw new DeskRunBadRequest(
        `${label} duplicates or conflicts with another secret binding for stepId '${entry.stepId}'`,
      );
    }
    if (onMachineVaultRefs.size >= DESK_V3_LIMITS.runSecretRefs) {
      throw new DeskRunBadRequest(
        `machineVaultRefs must be at most ${DESK_V3_LIMITS.runSecretRefs} entries`,
      );
    }
    onMachineVaultRefs.set(entry.stepId, entry);
  };

  let sanitizedSecretRefs: unknown = payload["secretRefs"];
  if (Array.isArray(payload["secretRefs"])) {
    const kept: unknown[] = [];
    for (const [i, item] of payload["secretRefs"].entries()) {
      const isOnMachine =
        isPlainObj(item) &&
        (item["retrieval"] === "ON_MACHINE" ||
          item["machineVaultRef"] !== undefined ||
          item["reference"] !== undefined);
      if (isOnMachine) {
        addOnMachine(
          parseOnMachineStepEntry(item, `secretRefs[${i}]`),
          `secretRefs[${i}]`,
        );
      } else {
        if (isPlainObj(item) && typeof item["stepId"] === "string") {
          if (onMachineVaultRefs.has(item["stepId"])) {
            throw new DeskRunBadRequest(
              `secretRefs[${i}] conflicts with an ON_MACHINE binding for stepId '${item["stepId"]}'`,
            );
          }
          controlPlaneStepIds.add(item["stepId"]);
        }
        kept.push(item);
      }
    }
    sanitizedSecretRefs = kept.length > 0 ? kept : undefined;
  }

  if (payload["machineVaultRefs"] !== undefined) {
    const list = payload["machineVaultRefs"];
    if (!Array.isArray(list) || list.length > DESK_V3_LIMITS.runSecretRefs) {
      throw new DeskRunBadRequest(
        `machineVaultRefs must be an array of at most ${DESK_V3_LIMITS.runSecretRefs} entries`,
      );
    }
    for (const [i, item] of list.entries()) {
      addOnMachine(
        parseOnMachineStepEntry(item, `machineVaultRefs[${i}]`),
        `machineVaultRefs[${i}]`,
      );
    }
  }

  if (
    onMachineVaultRefs.size === 0 &&
    payload["machineVaultRefs"] === undefined
  ) {
    return { sanitizedPayload: payload, onMachineVaultRefs };
  }
  const copy: Record<string, unknown> = { ...payload };
  delete copy["machineVaultRefs"];
  if (sanitizedSecretRefs === undefined) {
    delete copy["secretRefs"];
  } else {
    copy["secretRefs"] = sanitizedSecretRefs;
  }
  return { sanitizedPayload: copy, onMachineVaultRefs };
}

/**
 * Construct a `DeskRemoteResult` carrying a Phase 5 local vault contract code
 * (`LOCAL_VAULT_UNAVAILABLE` or `LOCAL_VAULT_REF_NOT_ALLOWED`, §52.2).
 */
function localVaultRemoteFailure(
  code: LocalVaultErrorCode,
  reason: string,
  message: string,
): DeskRemoteResult {
  return {
    ok: false,
    provenance: "UNTRUSTED",
    error: {
      // Phase 5 contract codes (§52.2) are forwarded via ui-engine's `deskCode`
      // detail and promoted onto `DeskJobError` (`code: string`), until
      // `@vibecontrols/plugin-sdk` publishes the Phase 5 `DeskErrorCode` union.
      code: code as DeskActError["code"],
      message,
      detail: { reason },
    },
  };
}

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
  /** A paused step still needs a fresh `step_started` emitted on hand back. */
  needsFreshStepStart: boolean;
  stepId: string;
  stepPath: string;
  stepAction: string;
  /** The secret_fill step interrupted by a pause, if any (contract section 10.1). */
  interruptedSecretStepId: string | null;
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
  scrubber: SecretScrubber;
  secretResolver: JobSecretResolver;
  secretStepActive: boolean;
  suppressScreenshotAfterSecret: boolean;
  captureSuppressed: boolean;
  deadlineMs: number;
  /** Element refs produced by the latest `find` or `snapshot` in this job. */
  refs: Map<string, RefProvenance>;
  /** Attempt counter for binding browser `desk-secret` lookups to one fill. */
  secretAttemptSeq: number;
  /** Step-bound ON_MACHINE vault references authorized for this job (P5-09b). */
  onMachineVaultRefs: ReadonlyMap<string, AuthorizedOnMachineVaultRef>;
  /** Per-job unguessable nonce used to route ON_MACHINE steps through ui-engine. */
  localVaultNonce: string;
  /** The session recording of this job (P5-13c), when it records. */
  recorder: SessionRecorder | null;
  /** Active browser `secret_fill` attempt, if one is currently in flight. */
  activeBrowserSecret: {
    attemptId: number;
    stepId: string;
    ref: string;
    origin: string;
    signal: AbortSignal;
    deadlineMs: number;
    mode: "control_plane" | "on_machine";
    consumed: boolean;
    onMachine?: AuthorizedOnMachineVaultRef;
    localError?: {
      code: LocalVaultErrorCode;
      reason: string;
      message: string;
    };
  } | null;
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
  /** Whether a recorder or picker is currently active/flushing events (P2-17c). */
  isRecorderActive?: () => boolean;
  /** Optional on-machine local vault resolver (P5-09b); defaults to local agent config. */
  localVault?: LocalVaultResolver;
  /** How session recordings PUT their uploads (P5-13c); `fetch` by default. */
  recordingPut?: RecordingPut;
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
  private readonly retainedScrubbers: SecretScrubber[] = [];
  private retainedScrubbersOverflowed = false;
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

  /**
   * Job-scoped `"desk-secret"` provider for desk providers (such as
   * `desk-browser`) that resolve one-time secret references via the registry.
   * Bound strictly to the active job, attempt, ref, origin, signal, and deadline.
   */
  secretResolverProvider(): DeskSecretResolver {
    return {
      resolve: async (secretRef, request) => {
        const job = this.job;
        const active = job?.activeBrowserSecret;
        if (
          !job ||
          !active ||
          job.state !== "running" ||
          job.request.deskId !== request.deskId ||
          active.origin !== request.origin ||
          active.ref !== secretRef ||
          (request.stepId !== undefined && request.stepId !== active.stepId)
        ) {
          return null;
        }
        const attemptId = active.attemptId;
        const expectedAttempt = () =>
          this.job === job &&
          job.state === "running" &&
          job.activeBrowserSecret?.attemptId === attemptId;

        if (active.mode === "on_machine") {
          // P5-10: atomically claim per-attempt handle so duplicate/stale calls never re-read the vault.
          if (!active.onMachine || active.consumed) return null;
          active.consumed = true;
          // OV1: ON_MACHINE resolves locally ONLY; never falls back to bridge.redeemSecret.
          // P5-01: forward verified page origin as destination for owner-pinned allow-list checks.
          const resolved = await job.secretResolver.resolveLocal({
            reference: active.onMachine.reference,
            stepId: active.stepId,
            expectedWindow: active.onMachine.expectedWindow,
            destination: { origin: active.origin },
            signal: active.signal,
            stepDeadlineMs: active.deadlineMs,
            expectedAttempt,
          });
          if (!resolved.ok) {
            if (job.activeBrowserSecret?.attemptId === attemptId) {
              job.activeBrowserSecret.localError = {
                code: resolved.code,
                reason: resolved.reason,
                message: resolved.message,
              };
            }
            return null;
          }
          try {
            if (!expectedAttempt() || active.signal.aborted) {
              return null;
            }
            return secretDecoder.decode(resolved.bytes);
          } finally {
            resolved.zero();
          }
        }

        const redeemed = await job.secretResolver.redeem({
          ref: secretRef,
          stepId: active.stepId,
          signal: active.signal,
          stepDeadlineMs: active.deadlineMs,
          expectedAttempt,
        });
        if (!redeemed.ok) return null;
        try {
          if (
            this.job !== job ||
            job.state !== "running" ||
            job.activeBrowserSecret?.attemptId !== attemptId ||
            active.signal.aborted
          ) {
            return null;
          }
          return secretDecoder.decode(redeemed.bytes);
        } finally {
          redeemed.zero();
        }
      },
    };
  }

  /**
   * Active secret scrubber for the running job plus any recently finished jobs
   * whose scrubber is still retained while a recorder is active/flushing.
   */
  activeScrubber(): { scrubText(text: string): string } | undefined {
    if (this.retainedScrubbersOverflowed) {
      return {
        scrubText: (text: string) =>
          text.length === 0 ? text : SECRET_REDACTED,
      };
    }
    const scrubbers: SecretScrubber[] = [];
    if (this.job) scrubbers.push(this.job.scrubber);
    for (const retained of this.retainedScrubbers) {
      if (retained !== this.job?.scrubber) scrubbers.push(retained);
    }
    if (scrubbers.length === 0) return undefined;
    if (scrubbers.length === 1) return scrubbers[0];
    return {
      scrubText: (text: string) => {
        let out = text;
        for (const scrubber of scrubbers) {
          out = scrubber.scrubText(out);
        }
        return out;
      },
    };
  }

  /** Drop any retained post-job secret scrubbers once the recorder is idle. */
  clearRetainedScrubbers(): void {
    this.retainedScrubbersOverflowed = false;
    for (const scrubber of this.retainedScrubbers.splice(0)) {
      scrubber.clear();
    }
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
    this.clearRetainedScrubbers();
    for (const events of this.ended.values()) events.close();
  }

  /** Return the active on-machine local vault resolver (injected or from agent config). */
  private resolveLocalVault(): LocalVaultResolver {
    return (
      this.options.localVault ??
      new LocalVaultResolver(this.options.manager.localVaultConfig())
    );
  }

  /**
   * What a script can use on a provider's desk (contract section 6 & §52.2).
   * `secret_fill` is advertised when the provider supports it AND either the
   * agent bridge supports `desk.secret.redeem` or at least one local vault kind
   * is configured on this machine.
   */
  capabilities(
    provider: string,
    shell = this.shellSomewhere(),
    canRedeemSecrets = typeof this.options.bridge()?.redeemSecret ===
      "function",
  ): DeskCapabilitiesWithLocalVaults {
    const desk = this.options.manager.capabilitiesOf(provider);
    const kind = this.options.manager.kindOf(provider);
    const rawActions = desk?.actions ?? [];
    const actions = rawActions.filter(
      (a) => a !== "secret_fill" && !DISABLED_SECRET_ACTIONS.has(a),
    );
    const localVaultKinds =
      kind === "browser" || ownBool(desk, "enforcesExpectedWindow") === true
        ? this.resolveLocalVault().supportedKinds()
        : [];
    const providerSupportsSecretFill =
      kind === "browser"
        ? rawActions.includes("secret_fill")
        : rawActions.includes("type") &&
          this.options.manager.enforcesAppScope(provider) &&
          (rawActions.includes("list_windows") ||
            this.options.manager.hasActiveApp(provider));
    if (
      (canRedeemSecrets || localVaultKinds.length > 0) &&
      providerSupportsSecretFill
    ) {
      actions.push("secret_fill");
    }
    const nativeRecordInput = ownBool(desk, "nativeRecordInput");
    const nativePickPoint = ownBool(desk, "nativePickPoint");
    const recordingIndicator = ownBool(desk, "recordingIndicator");
    const enforcesExpectedWindow = ownBool(desk, "enforcesExpectedWindow");
    return {
      deskContractVersion: 3,
      actions,
      targetKinds: [...(desk?.targetKinds ?? [])],
      selectorPlatforms: [...(desk?.selectorPlatforms ?? [])],
      scriptVersions: [UI_SCRIPT_VERSION],
      scriptSchemaHashes: [DESKTOP_SCRIPT_SCHEMA_HASH],
      recorder: this.options.canRecord?.(provider) ?? false,
      stream: rawActions.includes("screenshot"),
      allowShell: shell && this.options.manager.shellSetting,
      sessions: true,
      localVaults: [...localVaultKinds],
      localVaultKinds: [...localVaultKinds],
      ...(nativeRecordInput !== undefined ? { nativeRecordInput } : {}),
      ...(nativePickPoint !== undefined ? { nativePickPoint } : {}),
      ...(recordingIndicator !== undefined ? { recordingIndicator } : {}),
      ...(enforcesExpectedWindow !== undefined
        ? { enforcesExpectedWindow }
        : {}),
    };
  }

  /** {@link capabilities} of the desk a request without a provider goes to. */
  async defaultCapabilities(): Promise<DeskCapabilitiesWithLocalVaults | null> {
    await this.options.manager.refreshLocalVaultConfig();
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
  async sessions(
    requested?: string,
    signal?: AbortSignal,
    options?: { requireConsent?: boolean },
  ): Promise<DeskSession[]> {
    const provider = await this.resolve(requested);
    if (typeof provider !== "string") return [];
    if (
      options?.requireConsent &&
      (!this.options.manager.remoteControlCached ||
        this.options.manager.killSwitchEngaged)
    ) {
      return [];
    }
    const sessions = await this.askSessions(provider, signal);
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
    const rawList = Array.isArray(sessions) ? sessions : [];
    const limit = Math.min(rawList.length, 64);
    const out: DeskSession[] = [];
    for (let i = 0; i < limit; i += 1) {
      const desc = Object.getOwnPropertyDescriptor(rawList, i);
      const session =
        desc !== undefined && "value" in desc
          ? (desc.value as DeskSession | undefined)
          : undefined;
      if (typeof session !== "object" || session === null) continue;
      // Copy own data properties only (no getter invocation and no __proto__
      // prototype mutation on provider records).
      const copy: Record<string, unknown> = {};
      for (const key of Object.keys(session)) {
        if (key === "__proto__") continue;
        const kd = Object.getOwnPropertyDescriptor(session, key);
        if (kd !== undefined && "value" in kd) {
          Object.defineProperty(copy, key, {
            value: kd.value,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
      }
      copy["busy"] = busy;
      out.push(copy as unknown as DeskSession);
    }
    return out;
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
    const { runPayload, recording } = extractRecording(payload);
    const { sanitizedPayload, onMachineVaultRefs } =
      extractOnMachineRunPayload(runPayload);
    const parsed = parseDeskRunRequest(sanitizedPayload);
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
    const bridge = origin.kind === "bridge" ? this.options.bridge() : null;
    const canRedeemSecrets =
      origin.kind === "bridge" && typeof bridge?.redeemSecret === "function";
    const capabilities = this.capabilities(
      provider,
      allowShell,
      canRedeemSecrets,
    );
    const script = this.check(request, capabilities);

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
          onMachineVaultRefs,
          recording,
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
    callerSignal?: AbortSignal,
  ): Promise<DeskSession[] | undefined> {
    const timeout = AbortSignal.timeout(this.limits.sessionsMs);
    const signals = [timeout, this.options.manager.safetySignal];
    if (callerSignal) signals.push(callerSignal);
    const signal = AbortSignal.any(signals);
    if (signal.aborted) throw new Error("sessions request aborted");
    const late = Promise.withResolvers<never>();
    const onAbort = () => late.reject(new Error("no answer in time"));
    signal.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(onAbort, this.limits.sessionsMs);
    try {
      return await Promise.race([
        this.options.manager.sessionsOf(provider, signal),
        late.promise,
      ]);
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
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
    onMachineVaultRefs: ReadonlyMap<
      string,
      AuthorizedOnMachineVaultRef
    > = new Map(),
    recording: RecordingSettings | null = null,
  ): Job {
    const scrubber = new SecretScrubber();
    for (const entry of request.secretRefs ?? []) {
      scrubber.registerRef(entry.ref);
    }
    const events: JobEvents =
      origin.kind === "bridge"
        ? new JobOutbox(request.jobId, {
            bridge: this.options.bridge,
            scrub: (event) => scrubber.scrubEvent(event),
          })
        : new LocalJobLog(request.jobId, origin.onEvent, (event) =>
            scrubber.scrubEvent(event),
          );
    const deadlineMs = Date.now() + request.timeoutMs;
    const jobRef: { current: Job | null } = { current: null };
    const secretResolver = new JobSecretResolver({
      jobId: request.jobId,
      deskId: request.deskId,
      bridge: this.options.bridge,
      events,
      activeStepId: () => jobRef.current?.stepId ?? "",
      authorizedRef: (stepId) => jobRef.current?.context?.secretRef(stepId),
      authorizedLocalVaultRef: (stepId) =>
        jobRef.current?.onMachineVaultRefs.get(stepId),
      // P5-06: dynamically read & refresh machine-owner local vault policy on every retrieval.
      localVault: () => this.resolveLocalVault(),
      refreshLocalVault: async () => {
        if (!this.options.localVault) {
          await this.options.manager.refreshLocalVaultConfig();
        }
        return this.resolveLocalVault();
      },
      isFenced: () => jobRef.current?.context?.fenced() ?? true,
      deadlineMs,
      scrubber,
    });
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
      events,
      clock: new PausableClock(),
      cancel: new AbortController(),
      action: null,
      cleaningUp: false,
      calls: new Set(),
      state: "running",
      interrupted: false,
      needsFreshStepStart: false,
      stepId: "",
      stepPath: "",
      stepAction: "",
      interruptedSecretStepId: null,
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
      scrubber,
      secretResolver,
      secretStepActive: false,
      suppressScreenshotAfterSecret: false,
      captureSuppressed: false,
      deadlineMs,
      refs: new Map(),
      secretAttemptSeq: 0,
      onMachineVaultRefs,
      localVaultNonce: crypto.randomUUID(),
      recorder: null,
      activeBrowserSecret: null,
    };
    if (recording) {
      job.recorder = this.recorderFor(job, recording, origin);
    }
    jobRef.current = job;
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
    job.recorder?.start();
    if (job.contact) {
      const watch = setInterval(
        () => this.watchContact(job),
        Math.min(1_000, this.limits.contactLostMs / 4),
      );
      (watch as { unref?: () => void }).unref?.();
      job.timers.push(watch);
    }
    const outcome = await Promise.race([
      this.interpret(job),
      job.force.promise,
    ]);
    // Finish the recording while the task and its lease are still live: the
    // server accepts its last uploads only until the job's end is reported.
    // Bounded, so a slow upload delays the end by seconds at most, and a
    // cancel or the kill switch arriving meanwhile cuts it short.
    if (!job.recorder) return outcome;
    const hurry = new AbortController();
    const late: { outcome: DeskRunOutcome | null } = { outcome: null };
    const onCancel = () => hurry.abort();
    job.cancel.signal.addEventListener("abort", onCancel, { once: true });
    void job.force.promise.then((forced) => {
      late.outcome = forced;
      hurry.abort();
    });
    try {
      await this.endRecording(
        job,
        outcome.status,
        outcome.error?.code,
        hurry.signal,
      );
    } finally {
      job.cancel.signal.removeEventListener("abort", onCancel);
    }
    // The kill switch (or another forced end) during the recording's end wins.
    return late.outcome ?? outcome;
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
      // Preserve `job.interrupted` until after `handedBack(job)` so `resume()`
      // emits a fresh `step_started` event before the restarted attempt runs.
      restartStep: async () => {
        if (!job.interrupted) return false;
        await this.handedBack(job);
        job.interrupted = false;
        return job.state === "running";
      },
      onCheckpoint: ({ stepIndex, variables }) => {
        if (nothingLeft) return;
        const cleanVars = job.scrubber.scrubUnknown(variables);
        const bytes = Buffer.byteLength(JSON.stringify(cleanVars), "utf8");
        if (bytes > this.limits.checkpointBytes) return;
        job.events.push({ kind: "checkpoint", stepIndex, vars: cleanVars });
      },
    });
    return this.outcomeOf(job, result);
  }

  private outcomeOf(job: Job, result: UiRunResult): DeskRunOutcome {
    const stepCount = job.steps;
    if (job.cancel.signal.aborted) return { status: "cancelled", stepCount };
    if (result.status === "succeeded") {
      return {
        status: "succeeded",
        outputs: job.scrubber.scrubUnknown(result.outputs),
        stepCount,
      };
    }
    const {
      code: rawCode,
      message,
      stepId,
    } = result.error ?? {
      code: "ACTION_FAILED",
      message: "the script failed",
    };
    const code =
      rawCode === "DRIVER_ERROR" &&
      job.lastError !== null &&
      isLocalVaultErrorCode(job.lastError.code)
        ? job.lastError.code
        : rawCode;
    const detail =
      job.lastError?.code === code ? job.lastError.detail : undefined;
    return {
      status: "failed",
      error: {
        code,
        message: job.scrubber.scrubText(message),
        ...(detail ? { detail: job.scrubber.scrubUnknown(detail) } : {}),
      },
      ...(stepId === undefined
        ? {}
        : { failedStep: job.scrubber.scrubText(stepId) }),
      stepCount,
    };
  }

  private enterSecretCaptureSuppression(job: Job): void {
    job.suppressScreenshotAfterSecret = true;
    job.shots.clear();
    if (!job.captureSuppressed) {
      job.captureSuppressed = true;
      this.options.manager.suppressCapture(job.provider, job.request.deskId);
    }
  }

  private leaveSecretCaptureSuppression(job: Job): void {
    job.suppressScreenshotAfterSecret = false;
    if (job.captureSuppressed) {
      job.captureSuppressed = false;
      this.options.manager.releaseCaptureSuppression(
        job.provider,
        job.request.deskId,
      );
    }
  }

  /** The engine's step events in the contract's form. */
  private report(job: Job, event: UiRunEvent): void {
    const { stepId = "", stepPath = "", durationMs = 0 } = event;
    switch (event.kind) {
      case "STEP_STARTED":
        job.stepId = stepId;
        job.stepPath = stepPath;
        job.stepAction = event.action ?? "";
        job.interrupted = false;
        job.needsFreshStepStart = false;
        job.interruptedSecretStepId = null;
        job.steps += 1;
        job.recorder?.mark({ kind: "step_started", stepId, stepPath });
        if (event.action === "typeSecret") {
          job.recorder?.markSensitive();
          job.secretStepActive = true;
          this.enterSecretCaptureSuppression(job);
        } else {
          // Never release secret capture suppression on STEP_STARTED (while
          // target lookup runs and the secret may still be visible on screen).
          job.secretStepActive = false;
        }
        job.events.push({
          kind: "step_started",
          stepId,
          stepPath,
          action: event.action ?? "",
          at: new Date().toISOString(),
        });
        return;
      case "STEP_PASSED": {
        const wasSecretStep = job.secretStepActive;
        job.needsFreshStepStart = false;
        if (wasSecretStep || job.suppressScreenshotAfterSecret) {
          job.shots.clear();
          job.secretStepActive = false;
        } else {
          this.sendShot(job, event, "step");
        }
        const completedAction = event.action ?? job.stepAction;
        if (
          !wasSecretStep &&
          job.suppressScreenshotAfterSecret &&
          CAPTURE_SUPPRESSION_RELEASE_ACTIONS.has(completedAction)
        ) {
          this.leaveSecretCaptureSuppression(job);
        }
        job.recorder?.mark({ kind: "step_succeeded", stepId, stepPath });
        job.events.push({
          kind: "step_succeeded",
          stepId,
          stepPath,
          durationMs,
          ...(event.resolvedBy
            ? { resolvedBy: job.scrubber.scrubText(event.resolvedBy) }
            : {}),
        });
        return;
      }
      case "STEP_FAILED": {
        job.needsFreshStepStart = false;
        if (job.secretStepActive || job.suppressScreenshotAfterSecret) {
          job.shots.clear();
          job.secretStepActive = false;
        } else {
          this.sendShot(job, event, "failure");
        }
        const detail =
          event.detail !== undefined
            ? job.scrubber.scrubUnknown(event.detail)
            : undefined;
        const small =
          detail !== undefined &&
          JSON.stringify(detail).length <= this.limits.detailBytes;
        const deskCode =
          detail !== undefined && isPlainObj(detail)
            ? detail["deskCode"]
            : undefined;
        const effectiveCode = isLocalVaultErrorCode(deskCode)
          ? deskCode
          : (event.errorCode ?? "ACTION_FAILED");
        job.lastError = {
          code: effectiveCode,
          message: job.scrubber.scrubText(event.message ?? "the step failed"),
          ...(small ? { detail } : {}),
        };
        job.recorder?.mark({
          kind: "step_failed",
          stepId,
          stepPath,
          errorCode: job.lastError.code,
        });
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
          message: job.scrubber
            .scrubText(event.message ?? "")
            .slice(0, DESK_V3_LIMITS.logMessageChars),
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
    if (job.secretStepActive || job.suppressScreenshotAfterSecret) {
      job.shots.clear();
      return;
    }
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
        secretRefFor: (stepId) =>
          job.onMachineVaultRefs.has(stepId)
            ? onMachineSentinel(job.localVaultNonce, stepId)
            : job.context?.secretRef(stepId),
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
    call: DeskCallContext,
  ): Promise<DeskRemoteResult> {
    if (action.type === "secret_fill") {
      return this.performSecretFill(job, action, call);
    }
    const { stepId, timeoutMs, signal } = call;
    const over = (): DeskRemoteResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: { code: "DESK_UNAVAILABLE", message: "the script was stopped" },
    });
    const cutOff = (): DeskRemoteResult => {
      job.interrupted = true;
      job.needsFreshStepStart = true;
      if (job.stepAction === "typeSecret" || job.secretStepActive) {
        job.interruptedSecretStepId = job.stepId || stepId;
      }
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
    // Screenshots are suppressed during and right after a secret step (DR4).
    if (
      action.type === "screenshot" &&
      (job.secretStepActive || job.suppressScreenshotAfterSecret)
    ) {
      return { ok: true, provenance: "UNTRUSTED" };
    }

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
      { scrubText: (text) => job.scrubber.scrubText(text) },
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
    if (result.ok) {
      if (action.type === "find" && Array.isArray(result.matches)) {
        job.refs.clear();
        const sourceTargetScoped = hasExplicitWindowScope(action.target);
        const anyScopedMatch =
          sourceTargetScoped ||
          result.matches.some((m) => hasExplicitWindowScope(m.selector));
        let sourceWindow: DeskWindow | undefined;
        if (
          anyScopedMatch &&
          (job.secretStepActive || job.stepAction === "typeSecret") &&
          this.options.manager.kindOf(job.provider) !== "browser"
        ) {
          const remaining = Math.max(
            1,
            Math.min(
              job.deadlineMs - Date.now(),
              timeoutMs ?? job.request.stepTimeoutMs ?? this.limits.actionMs,
            ),
          );
          const inspectStop = new AbortController();
          job.action = inspectStop;
          const inspectSignal = signal
            ? AbortSignal.any([inspectStop.signal, signal])
            : inspectStop.signal;
          const live = await this.inspectLiveDesktopWindow(
            job,
            context,
            stepId,
            remaining,
            inspectSignal,
          );
          if (job.action === inspectStop) job.action = null;
          const stateAfterInspect = this.stateOf(job);
          if (stateAfterInspect === "ended") return over();
          if (stateAfterInspect !== "running") return cutOff();
          if (context.fenced()) {
            this.pause(job, "takeover");
            return cutOff();
          }
          if (
            !live.listWindowsFailed &&
            !live.activeAppFailed &&
            live.windows
          ) {
            const focused = live.windows.filter((w) => w.focused === true);
            if (focused.length === 1) {
              sourceWindow = focused[0];
            }
          }
        }
        for (const match of result.matches) {
          const matchScoped =
            sourceTargetScoped || hasExplicitWindowScope(match.selector);
          job.refs.set(match.ref, {
            match,
            sourceTarget: action.target,
            ...(sourceWindow && matchScoped ? { sourceWindow } : {}),
          });
        }
      } else if (
        action.type === "snapshot" &&
        isDeskWireTreeSnapshot(result.snapshot)
      ) {
        job.refs.clear();
        for (const node of result.snapshot.nodes) {
          job.refs.set(node.ref, {
            match: node,
            ...(result.snapshot.window
              ? { sourceWindow: result.snapshot.window }
              : {}),
          });
        }
      }
    }
    if (action.type === "screenshot") {
      if (
        job.secretStepActive ||
        job.suppressScreenshotAfterSecret ||
        this.options.manager.isCaptureSuppressed(
          job.provider,
          job.request.deskId,
        )
      ) {
        return { ok: true, provenance: "UNTRUSTED" };
      }
      const masked = this.maskedOnly(job, result);
      return masked.text !== undefined
        ? { ...masked, text: job.scrubber.scrubText(masked.text) }
        : masked;
    }
    return this.scrubResult(job, result);
  }

  /**
   * Execute a `secret_fill` step (contract section 7.4; threat review DR4):
   * - suppresses screenshots and live-view frames during and right after the step;
   * - redeems the one-time reference only after `step_started` has flushed;
   * - verifies the desktop window binding `{ app, windowTitle?, processName }`
   *   and target/ref ownership against the live focused window across Windows,
   *   macOS, and Linux before typing any character;
   * - narrows provider `appScope`, forwards `expectedWindow`, enforces expiry
   *   as an abort signal AND synchronously at provider dispatch, zeroes secret
   *   bytes in `finally`, and scrubs all errors/results.
   */
  private async performSecretFill(
    job: Job,
    action: Extract<DeskAction, { type: "secret_fill" }> &
      OnMachineSecretFillFields,
    { stepId, timeoutMs, signal }: DeskCallContext,
  ): Promise<DeskRemoteResult> {
    job.secretStepActive = true;
    this.enterSecretCaptureSuppression(job);

    const authorizedOnMachine = job.onMachineVaultRefs.get(stepId);
    const directRefCandidate = action.machineVaultRef ?? action.reference;
    const isSentinelRef =
      typeof action.secretRef === "string" &&
      action.secretRef.startsWith(ON_MACHINE_SENTINEL_PREFIX);
    const isOnMachineMode =
      authorizedOnMachine !== undefined ||
      directRefCandidate !== undefined ||
      action.retrieval === "ON_MACHINE" ||
      isSentinelRef;

    if (!isOnMachineMode && action.secretRef.length > 0) {
      job.scrubber.registerRef(action.secretRef);
    }

    const over = (): DeskRemoteResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: { code: "DESK_UNAVAILABLE", message: "the script was stopped" },
    });
    const cutOff = (): DeskRemoteResult => {
      job.interrupted = true;
      job.needsFreshStepStart = true;
      job.interruptedSecretStepId = stepId;
      return over();
    };
    const secretFailure = (
      reason: string,
      message: string,
    ): DeskRemoteResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: {
        code: "ORIGIN_MISMATCH",
        message: job.scrubber.scrubText(message),
        detail: { reason },
      },
    });

    await this.inContact(job);
    const context = job.context;
    if (job.state === "ended" || !context || signal?.aborted) return over();
    if (job.state === "running" && context.fenced()) {
      this.pause(job, "takeover");
    }
    if (job.state !== "running") return cutOff();

    // Validate ON_MACHINE binding before doing any work (OV1 & OV2: never
    // fall back to control-plane `desk.secret.redeem`).
    let onMachineEntry: AuthorizedOnMachineVaultRef | undefined;
    if (isOnMachineMode) {
      if (!authorizedOnMachine) {
        return localVaultRemoteFailure(
          "LOCAL_VAULT_REF_NOT_ALLOWED",
          "ref_mismatch",
          "no authorized on-machine vault reference exists for this step",
        );
      }
      if (isSentinelRef) {
        if (
          action.secretRef !== onMachineSentinel(job.localVaultNonce, stepId)
        ) {
          return localVaultRemoteFailure(
            "LOCAL_VAULT_REF_NOT_ALLOWED",
            "ref_mismatch",
            "on-machine secret reference sentinel did not match this step",
          );
        }
      }
      if (directRefCandidate !== undefined) {
        const parsedDirect = parseMachineVaultRef(directRefCandidate);
        if (
          !parsedDirect.ok ||
          parsedDirect.value.kind !== authorizedOnMachine.reference.kind ||
          parsedDirect.value.path !== authorizedOnMachine.reference.path ||
          parsedDirect.value.field !== authorizedOnMachine.reference.field
        ) {
          return localVaultRemoteFailure(
            "LOCAL_VAULT_REF_NOT_ALLOWED",
            "ref_mismatch",
            "action machineVaultRef did not match the step's authorized reference",
          );
        }
      }
      onMachineEntry = authorizedOnMachine;
    }

    const stepBudgetMs =
      timeoutMs ?? job.request.stepTimeoutMs ?? this.limits.actionMs;
    const stepDeadlineMs = Math.min(job.deadlineMs, Date.now() + stepBudgetMs);
    const remainingForStep = stepDeadlineMs - Date.now();
    if (remainingForStep <= 0) {
      return isOnMachineMode
        ? localVaultRemoteFailure(
            "LOCAL_VAULT_UNAVAILABLE",
            "expired",
            "the secret step has expired",
          )
        : secretFailure("expired", "the secret reference has expired");
    }
    const stop = new AbortController();
    const stepTimerSignal = AbortSignal.timeout(remainingForStep);
    const combinedSignal = AbortSignal.any([
      stop.signal,
      stepTimerSignal,
      ...(signal ? [signal] : []),
    ]);
    job.action = stop;
    job.cleaningUp = signal === undefined;
    const attemptId = ++job.secretAttemptSeq;

    try {
      const kind = this.options.manager.kindOf(job.provider);
      // Browser desks check page origin natively and resolve via the
      // registered `"desk-secret"` provider (`secretResolverProvider`),
      // bound strictly to this attempt's ref, origin, signal, and deadline.
      if (kind === "browser") {
        if (!isOnMachineMode) {
          const flushed = await job.events.waitStepStartedFlushed(
            stepId,
            combinedSignal,
          );
          if (!flushed.flushed) {
            const state = this.stateOf(job);
            if (state === "ended") return over();
            if (state !== "running") return cutOff();
            return secretFailure(
              flushed.reason,
              "step_started was not flushed before secret redemption",
            );
          }
        }
        // P5-10: mint a fresh unpredictable per-attempt handle so delayed or
        // duplicate callbacks from a prior attempt can never match a retry/resume.
        const browserRef = isOnMachineMode
          ? onMachineSentinel(crypto.randomUUID(), stepId)
          : action.secretRef;
        job.activeBrowserSecret = {
          attemptId,
          stepId,
          ref: browserRef,
          origin: action.expectedOrigin,
          signal: combinedSignal,
          deadlineMs: stepDeadlineMs,
          mode: isOnMachineMode ? "on_machine" : "control_plane",
          consumed: false,
          ...(onMachineEntry ? { onMachine: onMachineEntry } : {}),
        };
        const browserAction: Extract<DeskAction, { type: "secret_fill" }> = {
          type: "secret_fill",
          target: action.target,
          secretRef: browserRef,
          expectedOrigin: action.expectedOrigin,
        };
        let browserResult: DeskRemoteResult;
        let recordedLocalError:
          | { code: LocalVaultErrorCode; reason: string; message: string }
          | undefined;
        try {
          browserResult = await this.options.safety.runInJob(
            job.requester,
            job.provider,
            context,
            browserAction,
            { stepId, timeoutMs: Math.max(1, stepDeadlineMs - Date.now()) },
            combinedSignal,
            (ended) => {
              job.calls.add(ended);
              void ended.then(() => job.calls.delete(ended));
            },
            {
              extraAdmit: () =>
                Date.now() >= stepDeadlineMs
                  ? "the secret reference has expired"
                  : null,
              scrubText: (text) => job.scrubber.scrubText(text),
            },
          );
          if (job.activeBrowserSecret?.attemptId === attemptId) {
            recordedLocalError = job.activeBrowserSecret.localError;
          }
        } finally {
          if (job.activeBrowserSecret?.attemptId === attemptId) {
            job.activeBrowserSecret = null;
          }
        }
        const state = this.stateOf(job);
        if (state === "ended") return over();
        if (state !== "running") return cutOff();
        const code = browserResult.error?.code;
        if (
          (code === "STALE_FENCING_TOKEN" || code === "LEASE_PREEMPTED") &&
          context.fenced()
        ) {
          this.pause(job, "takeover");
          return cutOff();
        }
        if (browserResult.ok) {
          return { ok: true, provenance: "UNTRUSTED" };
        }
        if (recordedLocalError) {
          return localVaultRemoteFailure(
            recordedLocalError.code,
            recordedLocalError.reason,
            job.scrubber.scrubText(recordedLocalError.message),
          );
        }
        if (code === "DESK_OFFLINE") {
          return isOnMachineMode
            ? localVaultRemoteFailure(
                "LOCAL_VAULT_UNAVAILABLE",
                "request_failed",
                "local vault secret fill could not be completed",
              )
            : secretFailure(
                "secret_unavailable",
                "secret fill could not be completed",
              );
        }
        return this.scrubResult(job, browserResult);
      }

      // Desktop target (`windows`, `macos`, `x11`): fail closed if the provider
      // does not enforce narrowed `appScope`, and parse step-level desktop
      // `expectedOrigin` before redeeming so malformed bindings fail closed
      // without burning a one-time reference or touching the local vault.
      if (!this.options.manager.enforcesAppScope(job.provider)) {
        return secretFailure(
          "unverifiable_window",
          "this desktop provider does not enforce app scope; refusing secret_fill",
        );
      }
      let stepBinding: DesktopWindowBinding | undefined;
      if (action.expectedOrigin.trim().length > 0) {
        const parsed = parseDesktopWindowBinding(action.expectedOrigin);
        if (!parsed.ok) {
          return secretFailure(parsed.reason, parsed.message);
        }
        stepBinding = parsed.value;
      }
      let actionWindowBinding: DesktopWindowBinding | undefined;
      if (action.expectedWindow !== undefined) {
        const parsedActionWin = parseDesktopWindowBinding(
          action.expectedWindow,
        );
        if (!parsedActionWin.ok) {
          return secretFailure(parsedActionWin.reason, parsedActionWin.message);
        }
        actionWindowBinding = parsedActionWin.value;
      }

      const expectedAttempt = () =>
        this.job === job &&
        job.state === "running" &&
        job.secretAttemptSeq === attemptId;

      let resolvedBytes: Uint8Array;
      let resolvedExpectedWindow: DesktopWindowBinding | undefined;
      let resolvedExpiresAtMs: number | undefined;
      let zeroSecret: () => void;

      if (isOnMachineMode && onMachineEntry) {
        // P5-11: desktop ON_MACHINE requires atomic expectedWindow enforcement
        // on the provider so focus shifts cannot redirect plaintext.
        const liveProviderCaps = this.options.manager.capabilitiesOf(
          job.provider,
        );
        if (ownBool(liveProviderCaps, "enforcesExpectedWindow") !== true) {
          return {
            ok: false,
            provenance: "UNTRUSTED",
            error: {
              code: "UNSUPPORTED_ON_DESK",
              message:
                "desktop ON_MACHINE secret_fill requires a provider that enforces expectedWindow atomically",
            },
          };
        }
        // Pre-validate desktop window binding & live focused window BEFORE
        // retrieving the credential from the local vault (P5-01, P5-11).
        const preBindings: DesktopWindowBinding[] = [
          ...(stepBinding ? [stepBinding] : []),
          ...(actionWindowBinding ? [actionWindowBinding] : []),
          ...(onMachineEntry.expectedWindow
            ? [onMachineEntry.expectedWindow]
            : []),
        ];
        const preOs = desktopOsOf(kind);
        const preMerged = mergeDesktopWindowBindings(preBindings, preOs);
        if (!preMerged.ok) {
          return secretFailure(preMerged.reason, preMerged.message);
        }
        const preRemaining = stepDeadlineMs - Date.now();
        if (preRemaining <= 0) {
          return localVaultRemoteFailure(
            "LOCAL_VAULT_UNAVAILABLE",
            "expired",
            "the secret step has expired",
          );
        }
        const preLive = await this.inspectLiveDesktopWindow(
          job,
          context,
          stepId,
          preRemaining,
          combinedSignal,
        );
        const stateAfterPreInspect = this.stateOf(job);
        if (stateAfterPreInspect === "ended") return over();
        if (stateAfterPreInspect !== "running") return cutOff();
        if (context.fenced()) {
          this.pause(job, "takeover");
          return cutOff();
        }
        const preRefProvenance =
          action.target.by === "ref"
            ? (job.refs.get(action.target.ref) ?? null)
            : undefined;
        for (const binding of preBindings) {
          const preVerdict = verifyDesktopWindowBinding(binding, preLive, {
            os: preOs,
            target: action.target,
            refProvenance: preRefProvenance,
          });
          if (!preVerdict.ok) {
            return secretFailure(preVerdict.reason, preVerdict.message);
          }
        }

        // OV1: ON_MACHINE resolves strictly locally — NEVER calls bridge.redeemSecret.
        // P5-01: pass verified desktop destination for owner-pinned allow-list checks.
        const local = await job.secretResolver.resolveLocal({
          reference: onMachineEntry.reference,
          stepId,
          expectedWindow: onMachineEntry.expectedWindow,
          destination: {
            app: preMerged.value.app,
            processName: preMerged.value.processName,
          },
          signal: combinedSignal,
          stepDeadlineMs,
          expectedAttempt,
        });
        if (!local.ok) {
          const state = this.stateOf(job);
          if (state === "ended") return over();
          if (state !== "running") return cutOff();
          if (local.reason === "fenced" && context.fenced()) {
            this.pause(job, "takeover");
            return cutOff();
          }
          return localVaultRemoteFailure(
            local.code,
            local.reason,
            job.scrubber.scrubText(local.message),
          );
        }
        resolvedBytes = local.bytes;
        resolvedExpectedWindow = local.expectedWindow;
        zeroSecret = local.zero;
      } else {
        const redeemed = await job.secretResolver.redeem({
          ref: action.secretRef,
          stepId,
          signal: combinedSignal,
          stepDeadlineMs,
          expectedAttempt,
        });
        if (!redeemed.ok) {
          const state = this.stateOf(job);
          if (state === "ended") return over();
          if (state !== "running") return cutOff();
          if (redeemed.reason === "fenced" && context.fenced()) {
            this.pause(job, "takeover");
            return cutOff();
          }
          return secretFailure(redeemed.reason, redeemed.message);
        }
        resolvedBytes = redeemed.bytes;
        resolvedExpectedWindow = redeemed.expectedWindow;
        resolvedExpiresAtMs = redeemed.expiresAtMs;
        zeroSecret = redeemed.zero;
      }

      try {
        const bindings: DesktopWindowBinding[] = [
          ...(stepBinding ? [stepBinding] : []),
          ...(actionWindowBinding ? [actionWindowBinding] : []),
          ...(resolvedExpectedWindow ? [resolvedExpectedWindow] : []),
        ];
        if (bindings.length === 0) {
          return secretFailure(
            "invalid_window_binding",
            "desktop secret_fill requires an expected window binding",
          );
        }
        const effectiveDeadlineMs =
          resolvedExpiresAtMs !== undefined
            ? Math.min(stepDeadlineMs, resolvedExpiresAtMs)
            : stepDeadlineMs;
        const remainingBeforeInspect = effectiveDeadlineMs - Date.now();
        if (remainingBeforeInspect <= 0) {
          return secretFailure("expired", "the secret reference has expired");
        }
        const fillTimerSignal = AbortSignal.timeout(remainingBeforeInspect);
        const fillSignal = AbortSignal.any([combinedSignal, fillTimerSignal]);

        // Pin the exact active backend and wrapper generation BEFORE inspecting
        // the live desktop window so a same-name provider reload between window
        // verification and secret typing can never receive plaintext (H5).
        const pinnedBeforeInspect = this.options.manager.backendPinOf(
          job.provider,
        );
        if (!pinnedBeforeInspect) {
          return {
            ok: false,
            provenance: "UNTRUSTED",
            error: {
              code: "DESK_OFFLINE",
              message: `desk provider '${job.provider}' is not available`,
            },
          };
        }

        const live = await this.inspectLiveDesktopWindow(
          job,
          context,
          stepId,
          remainingBeforeInspect,
          fillSignal,
        );
        const stateBeforeVerify = this.stateOf(job);
        if (stateBeforeVerify === "ended") return over();
        if (stateBeforeVerify !== "running") return cutOff();
        if (context.fenced()) {
          this.pause(job, "takeover");
          return cutOff();
        }
        const pinnedAfterInspect = this.options.manager.backendPinOf(
          job.provider,
        );
        if (
          !pinnedAfterInspect ||
          pinnedAfterInspect.activeBackend !==
            pinnedBeforeInspect.activeBackend ||
          pinnedAfterInspect.rawBackend !== pinnedBeforeInspect.rawBackend ||
          pinnedAfterInspect.wrapperGeneration !==
            pinnedBeforeInspect.wrapperGeneration
        ) {
          return {
            ok: false,
            provenance: "UNTRUSTED",
            error: {
              code: "DESK_OFFLINE",
              message:
                "the desk provider changed while verifying the desktop window; refusing secret typing",
            },
          };
        }

        const os = desktopOsOf(kind);
        const mergedBinding = mergeDesktopWindowBindings(bindings, os);
        if (!mergedBinding.ok) {
          return secretFailure(mergedBinding.reason, mergedBinding.message);
        }
        const refProvenance =
          action.target.by === "ref"
            ? (job.refs.get(action.target.ref) ?? null)
            : undefined;
        const narrowAppCandidates = new Set<string>();
        for (const binding of bindings) {
          const verdict = verifyDesktopWindowBinding(binding, live, {
            os,
            target: action.target,
            refProvenance,
          });
          if (!verdict.ok) {
            return secretFailure(verdict.reason, verdict.message);
          }
          narrowAppCandidates.add(binding.app);
          narrowAppCandidates.add(binding.processName);
          narrowAppCandidates.add(verdict.matchedWindow.app);
          narrowAppCandidates.add(verdict.matchedWindow.processName);
        }

        const finalLocalDestination: LocalVaultDestination | undefined =
          isOnMachineMode && onMachineEntry
            ? {
                app: mergedBinding.value.app,
                processName: mergedBinding.value.processName,
              }
            : undefined;

        if (isOnMachineMode && onMachineEntry) {
          if (!this.options.localVault) {
            await this.options.manager.refreshLocalVaultConfig();
          }
          const stateAfterPolicyRefresh = this.stateOf(job);
          if (stateAfterPolicyRefresh === "ended") return over();
          if (stateAfterPolicyRefresh !== "running") return cutOff();
          if (context.fenced()) {
            this.pause(job, "takeover");
            return cutOff();
          }
          const postInspectAuth = this.resolveLocalVault().isAuthorized(
            onMachineEntry.reference,
            finalLocalDestination,
          );
          if (!postInspectAuth.ok) {
            zeroSecret();
            return localVaultRemoteFailure(
              "LOCAL_VAULT_REF_NOT_ALLOWED",
              postInspectAuth.reason,
              "local vault authorization was revoked before typing",
            );
          }
        }

        const remainingBeforeType = effectiveDeadlineMs - Date.now();
        if (fillSignal.aborted || remainingBeforeType <= 0) {
          return secretFailure(
            remainingBeforeType <= 0 ? "expired" : "aborted",
            remainingBeforeType <= 0
              ? "the secret reference expired before typing"
              : "secret fill was aborted before typing",
          );
        }

        const providerCaps = this.options.manager.capabilitiesOf(job.provider);
        // Once a job is admitted on an atomic `enforcesExpectedWindow` desk,
        // never silently downgrade to an unbound `type` if the provider
        // reloads or fails its capability check (H6).
        const jobRequiresAtomic =
          isOnMachineMode ||
          ownBool(job.capabilities, "enforcesExpectedWindow") === true;
        const liveEnforcesAtomic =
          ownBool(providerCaps, "enforcesExpectedWindow") === true;
        if (jobRequiresAtomic && !liveEnforcesAtomic) {
          return {
            ok: false,
            provenance: "UNTRUSTED",
            error: {
              code: "UNSUPPORTED_ON_DESK",
              message:
                "the desk provider changed and no longer enforces expectedWindow on type",
            },
          };
        }
        const enforcesExpectedWindow = jobRequiresAtomic || liveEnforcesAtomic;
        const typeAction: DeskAction = {
          type: "type",
          target: action.target,
          text: secretDecoder.decode(resolvedBytes),
          ...(enforcesExpectedWindow
            ? { expectedWindow: mergedBinding.value }
            : {}),
        };
        let expiredAtDispatch = false;
        let revokedAtDispatch: LocalVaultFailureReason | null = null;
        const typeResult = await this.options.safety.runInJob(
          job.requester,
          job.provider,
          context,
          typeAction,
          { stepId, timeoutMs: remainingBeforeType },
          fillSignal,
          (ended) => {
            job.calls.add(ended);
            void ended.then(() => job.calls.delete(ended));
          },
          {
            extraAdmit: () => {
              if (Date.now() >= effectiveDeadlineMs) {
                expiredAtDispatch = true;
                return "the secret reference expired before typing";
              }
              if (context.fenced()) {
                return "the desk lease was fenced out before typing";
              }
              if (isOnMachineMode && onMachineEntry) {
                const liveAuth = this.resolveLocalVault().isAuthorized(
                  onMachineEntry.reference,
                  finalLocalDestination,
                );
                if (!liveAuth.ok) {
                  revokedAtDispatch = liveAuth.reason;
                  zeroSecret();
                  return "local vault authorization was revoked before typing";
                }
              }
              return null;
            },
            narrowApps: [...narrowAppCandidates],
            expectedWindow: mergedBinding.value,
            pinnedBackend: pinnedBeforeInspect.activeBackend,
            pinnedWrapperGeneration: pinnedBeforeInspect.wrapperGeneration,
            requireAtomicExpectedWindow: enforcesExpectedWindow,
            scrubText: (text) => job.scrubber.scrubText(text),
          },
        );
        const stateAfterType = this.stateOf(job);
        if (stateAfterType === "ended") return over();
        if (stateAfterType !== "running") return cutOff();
        if (revokedAtDispatch !== null) {
          return localVaultRemoteFailure(
            "LOCAL_VAULT_REF_NOT_ALLOWED",
            revokedAtDispatch,
            "local vault authorization was revoked before typing",
          );
        }
        if (expiredAtDispatch) {
          return secretFailure(
            "expired",
            "the secret reference expired before typing",
          );
        }
        const typeCode = typeResult.error?.code;
        if (
          (typeCode === "STALE_FENCING_TOKEN" ||
            typeCode === "LEASE_PREEMPTED") &&
          context.fenced()
        ) {
          this.pause(job, "takeover");
          return cutOff();
        }
        if (typeResult.ok) {
          return { ok: true, provenance: "UNTRUSTED" };
        }
        // Never echo backend error text on a secret fill if it failed with an
        // opaque backend error (matches desk-browser DR4 rule).
        if (typeCode === "DESK_OFFLINE") {
          return {
            ok: false,
            provenance: "UNTRUSTED",
            error: { code: "DESK_OFFLINE", message: "secret fill failed" },
          };
        }
        return this.scrubResult(job, typeResult);
      } finally {
        zeroSecret();
      }
    } finally {
      if (job.action === stop) job.action = null;
    }
  }

  /** Gather live focused window & active app info to verify a desktop binding. */
  private async inspectLiveDesktopWindow(
    job: Job,
    context: DeskRunContext,
    stepId: string,
    timeoutMs: number,
    signal: AbortSignal,
  ): Promise<LiveDesktopState> {
    const caps = this.options.manager.capabilitiesOf(job.provider);
    const supportsListWindows = caps?.actions.includes("list_windows") ?? false;
    const supportsActiveApp = this.options.manager.hasActiveApp(job.provider);
    const state: LiveDesktopState = {};

    if (supportsListWindows) {
      try {
        const res = await this.options.safety.runInJob(
          job.requester,
          job.provider,
          context,
          { type: "list_windows" },
          { stepId, timeoutMs: Math.min(timeoutMs, this.limits.sessionsMs) },
          signal,
          (ended) => {
            job.calls.add(ended);
            void ended.then(() => job.calls.delete(ended));
          },
        );
        if (res.ok && Array.isArray(res.windows)) {
          state.windows = res.windows;
        } else {
          state.listWindowsFailed = true;
        }
      } catch {
        state.listWindowsFailed = true;
      }
    }

    if (supportsActiveApp) {
      try {
        const active = await this.options.manager.activeApp(
          job.provider,
          signal,
        );
        if (active !== undefined) {
          state.activeApp = active;
        } else {
          state.activeAppFailed = true;
        }
      } catch {
        state.activeAppFailed = true;
      }
    }

    return state;
  }

  /** Scrub every text/error field on a `DeskRemoteResult` before returning it. */
  private scrubResult(job: Job, result: DeskRemoteResult): DeskRemoteResult {
    const scrubbedText =
      result.text !== undefined
        ? job.scrubber.scrubText(result.text)
        : undefined;
    const scrubbedError = result.error
      ? {
          code: result.error.code,
          message: job.scrubber.scrubText(result.error.message),
          ...(result.error.detail !== undefined
            ? { detail: job.scrubber.scrubUnknown(result.error.detail) }
            : {}),
        }
      : undefined;
    if (
      scrubbedText === result.text &&
      scrubbedError === undefined &&
      result.error === undefined
    ) {
      return result;
    }
    return {
      ...result,
      ...(scrubbedText !== undefined ? { text: scrubbedText } : {}),
      ...(scrubbedError !== undefined ? { error: scrubbedError } : {}),
    };
  }

  private stateOf(job: Job): Job["state"] {
    return job.state;
  }

  // Session recordings (P5-13c) ---------------------------------------------

  /** Finish the job's recording, within a bound that keeps the job's end prompt. */
  private async endRecording(
    job: Job,
    status: DeskRunOutcome["status"],
    errorCode?: string,
    hurry?: AbortSignal,
  ): Promise<void> {
    const recorder = job.recorder;
    if (!recorder) return;
    const outcome =
      status === "succeeded"
        ? "succeeded"
        : status === "cancelled"
          ? "cancelled"
          : "failed";
    // A cancel, the kill switch or a lost bridge ends the job promptly.
    const prompt =
      outcome === "cancelled" ||
      errorCode === "KILL_SWITCH" ||
      errorCode === "DESK_UNAVAILABLE";
    const withinMs = prompt
      ? RECORDING_LIMITS.finishCancelledWithinMs
      : Math.min(
          RECORDING_LIMITS.finishWithinMs,
          Math.max(1_000, job.deadlineMs - Date.now()),
        );
    try {
      await recorder.finish(outcome, withinMs, hurry);
    } catch {
      // finish never throws; a recording never fails the run.
    }
  }

  /**
   * The recorder of a job that asked for one, or null (with a log line) when
   * this machine cannot record it: a local script, an agent without the
   * recording channel, or a desk that does not mask secret fields itself.
   */
  private recorderFor(
    job: Job,
    settings: RecordingSettings,
    origin: RunOrigin,
  ): SessionRecorder | null {
    const bridge = origin.kind === "bridge" ? this.options.bridge() : null;
    const request = bridge?.recordingRequest;
    const kind = this.options.manager.kindOf(job.provider) ?? "";
    const why =
      origin.kind !== "bridge"
        ? "local scripts are not recorded"
        : !bridge || typeof request !== "function"
          ? "the agent on this machine is too old to upload recordings; update it"
          : !SELF_MASKING_KINDS.has(kind)
            ? "this desk does not mask secret fields itself, so it is not recorded"
            : !runtimeFrameEncoder()
              ? "this runtime cannot encode frames"
              : null;
    if (why !== null || !bridge || typeof request !== "function") {
      job.events.push({
        kind: "log",
        level: "warn",
        message: `Session recording is off for this run: ${why ?? "unavailable"}.`,
      });
      return null;
    }
    return new SessionRecorder({
      jobId: job.request.jobId,
      settings,
      capture: (signal) => this.recordFrame(job, signal),
      ...(this.options.recordingPut ? { put: this.options.recordingPut } : {}),
      request: (recordingRequest, signal) =>
        request.call(bridge, recordingRequest, signal),
      log: (level, message) => {
        const text = job.scrubber.scrubText(message);
        if (level === "warn") this.options.log?.warn(text);
        else this.options.log?.info(text);
      },
    });
  }

  /**
   * One recording frame: a screenshot under the person's app scope (windows
   * of apps they did not approve are blacked out by the provider), from a
   * desk that masked its secret fields, never during or right after a secret
   * step and never while a person has the desk. Null skips the frame.
   */
  private async recordFrame(
    job: Job,
    signal: AbortSignal,
  ): Promise<RecordedFrame | null> {
    const { manager, safety } = this.options;
    const { deskId } = job.request;
    const quiet = () =>
      job.state !== "running" ||
      job.secretStepActive ||
      job.suppressScreenshotAfterSecret ||
      manager.isCaptureSuppressed(job.provider, deskId);
    if (quiet() || !job.context) return null;
    const permit = await safety.permitWatch(job.requester, job.provider, {
      deskId,
      fencingToken: job.context.fencingToken(),
    });
    if (!permit.ok || quiet()) return null;
    const epoch = manager.captureEpochOf(job.provider, deskId);
    const shot = await manager.inspect(
      job.provider,
      deskId,
      { type: "screenshot" },
      {
        timeoutMs: RECORDING_LIMITS.frameIntervalMs * 4,
        ...(permit.appScope ? { appScope: permit.appScope } : {}),
        signal,
      },
    );
    // A self-masking desk adds a text when it could not mask.
    if (!shot.ok || !shot.screenshotPng || shot.text) return null;
    const encode = runtimeFrameEncoder();
    const screen = pngSize(shot.screenshotPng);
    if (!encode || !screen) return null;
    const size = frameSize(
      screen,
      RECORDING_LIMITS.maxFrameWidth,
      RECORDING_LIMITS.maxFrameHeight,
    );
    const jpeg = await encode(shot.screenshotPng, {
      ...size,
      quality: RECORDING_LIMITS.jpegQuality,
    });
    // Drop the frame if a secret step began while it was taken or encoded.
    if (quiet() || manager.captureEpochOf(job.provider, deskId) !== epoch) {
      return null;
    }
    return { jpeg, width: size.width, height: size.height };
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
    if (
      job.secretStepActive ||
      job.suppressScreenshotAfterSecret ||
      this.options.manager.isCaptureSuppressed(job.provider, job.request.deskId)
    ) {
      return null;
    }
    const epochBefore = this.options.manager.captureEpochOf(
      job.provider,
      job.request.deskId,
    );
    const encode = runtimeFrameEncoder();
    const screen = pngSize(png);
    if (!encode || !screen) return null;
    const size = frameSize(screen, 1_280);
    for (const quality of [60, 36, 20]) {
      const jpeg = await encode(png, { ...size, quality });
      if (
        job.secretStepActive ||
        job.suppressScreenshotAfterSecret ||
        this.options.manager.isCaptureSuppressed(
          job.provider,
          job.request.deskId,
        ) ||
        this.options.manager.captureEpochOf(
          job.provider,
          job.request.deskId,
        ) !== epochBefore
      ) {
        return null;
      }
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
    // P5-14: inspect raw resume secretRefs before SDK projection so contradictory
    // ON_MACHINE or unknown fields are rejected fail-closed instead of stripped.
    if (isPlainObj(payload) && payload["secretRefs"] !== undefined) {
      const rawRefs = payload["secretRefs"];
      if (!Array.isArray(rawRefs)) {
        throw new DeskRunBadRequest("secretRefs must be an array");
      }
      for (const [i, item] of rawRefs.entries()) {
        if (!isPlainObj(item)) {
          throw new DeskRunBadRequest(`secretRefs[${i}] must be an object`);
        }
        for (const key of Object.keys(item)) {
          if (key !== "stepId" && key !== "ref") {
            throw new DeskRunBadRequest(
              `secretRefs[${i}] contains unsupported field '${key}' on desk.resume`,
            );
          }
        }
      }
    }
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
    // P5-06: refresh local vault policy on handback alongside remoteControlOn.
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
    // Validate replacement `secretRefs` BEFORE touching the guard (contract section 10.1):
    // a replacement reference is accepted ONLY for an interrupted control-plane `secret_fill` step
    // (never for an ON_MACHINE step, OV1).
    if (secretRefs && secretRefs.length > 0) {
      if (
        secretRefs.length !== 1 ||
        job.interruptedSecretStepId === null ||
        job.onMachineVaultRefs.has(job.interruptedSecretStepId) ||
        secretRefs[0]!.stepId !== job.interruptedSecretStepId ||
        secretRefs[0]!.stepId !== job.stepId ||
        job.secretResolver.isConsumed(secretRefs[0]!.ref)
      ) {
        return no(
          errorOf(
            "DESK_UNAVAILABLE",
            "replacement secretRefs must contain one fresh reference for the interrupted secret_fill step",
          ),
        );
      }
    }
    const answer = this.options.manager.resumeRun(job.provider, {
      jobId,
      deskId: job.request.deskId,
      fencingToken,
      ...(secretRefs ? { secretRefs } : {}),
    });
    if (!answer.ok) return no(answer.error);
    for (const entry of secretRefs ?? []) {
      job.scrubber.registerRef(entry.ref);
    }
    job.release?.();
    job.release = null;
    this.takeControl(job);
    job.state = "running";
    job.clock.resume();
    const resumedAt = new Date().toISOString();
    job.events.push({ kind: "resumed", at: resumedAt });
    // Emit a fresh `step_started` for the restarted step so any post-handback
    // `desk.secret.redeem` awaits THIS attempt's flushed `step_started`, never
    // the pre-takeover one (contract section 7.4 & 10.1).
    if ((job.interrupted || job.needsFreshStepStart) && job.stepId) {
      job.needsFreshStepStart = false;
      job.events.push({
        kind: "step_started",
        stepId: job.stepId,
        stepPath: job.stepPath,
        action: job.stepAction,
        at: resumedAt,
      });
    }
    job.interruptedSecretStepId = null;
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
    job.activeBrowserSecret = null;
    // Normally finished before the job's end (execute); this covers a job
    // the guard ended on its own. A recording never changes the job's end.
    void this.endRecording(job, result.status, result.error?.code);
    this.leaveSecretCaptureSuppression(job);
    job.secretResolver.dispose();
    for (const timer of job.timers) clearTimeout(timer);
    job.cancel.abort();
    job.action?.abort();
    const release = job.release;
    job.release = null;
    if (this.job === job) this.job = null;
    // Workflow and local scripts release their safety session immediately when
    // the job finishes so sequential workflow runs are not blocked by the idle
    // TTL; interactive Steward sessions stay active for follow-up actions.
    release?.(job.contact === null || "kind" in job.requester);
    this.wake(job);
    const rawError = result.error
      ? {
          code: result.error.code,
          message: job.scrubber.scrubText(result.error.message),
          ...(result.error.detail !== undefined
            ? { detail: job.scrubber.scrubUnknown(result.error.detail) }
            : {}),
        }
      : undefined;
    const outcome = {
      status: result.status,
      stepCount: result.stepCount,
      durationMs: result.durationMs,
      ...(result.outputs
        ? { outputs: job.scrubber.scrubUnknown(result.outputs) }
        : {}),
      ...(rawError ? { error: rawError } : {}),
      ...(result.failedStep
        ? { failedStep: job.scrubber.scrubText(result.failedStep) }
        : {}),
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
      job.scrubber.scrubText(
        `desk script job ${job.request.jobId} ended: ${outcome.status}${error ? ` (${error.code})` : ""}`,
      ),
    );
    if (this.options.isRecorderActive?.() === false) {
      job.scrubber.clear();
      this.clearRetainedScrubbers();
    } else if (this.retainedScrubbers.length >= MAX_RETAINED_SCRUBBERS) {
      // Never silently drop coverage for an earlier job while a recorder is
      // active/flushing: fail closed until the recorder goes idle.
      this.retainedScrubbersOverflowed = true;
      job.scrubber.clear();
    } else {
      this.retainedScrubbers.push(job.scrubber);
    }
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

/** Read an own boolean data property fail-closed (never inherited or getter). */
function ownBool(
  obj: object | null | undefined,
  key: string,
): boolean | undefined {
  if (!obj) return undefined;
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc !== undefined &&
    "value" in desc &&
    typeof desc.value === "boolean"
    ? desc.value
    : undefined;
}
