/**
 * DeskManager: routes desk actions to the registered desk providers.
 *
 * Desk providers (browser, x11, macOS, Windows) register a `DeskBackend`
 * under the `desk` provider type. The manager never calls a backend directly:
 * each provider is wrapped once in the SDK's `createDeskGuard`, which enforces
 * fencing, idempotency, workspace-folder confinement, timeouts, `UNTRUSTED`
 * provenance, local consent and the kill switch.
 *
 * The guard wraps a thin indirection, not the backend object itself, and
 * resolves the live backend from the registry on every action. A provider
 * that is reloaded or updated therefore keeps its fencing tokens and
 * idempotency keys: a stale Steward cannot act after a takeover just because
 * the provider plugin restarted. A provider that disappears answers
 * `DESK_OFFLINE` until it registers again.
 */
import { mkdir } from "node:fs/promises";
import { join } from "node:path";

import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import {
  DESK_V2_ACTION_TYPES,
  DESK_V2_TARGET_KINDS,
  DESK_V3_LIMITS,
  type DeskAction,
  type DeskActError,
  type DeskActionType,
  type DeskActRequest,
  type DeskActResult,
  type DeskBackend,
  type DeskBackendResult,
  type DeskCapabilities,
  type DeskGuard,
  type DeskIndicatorState,
  type DeskPickPointOptions,
  type DeskPickPointResult,
  type DeskPoint,
  type DeskProviderCapabilities,
  type DeskProviderRecordInput,
  type DeskRecordingState,
  type DeskRunContext,
  type DeskRunHandle,
  type DeskRunRequest,
  type DeskRunStep,
  type DeskScriptExecutor,
  type DeskSession,
  type DeskUserInput,
  type DeskViewingState,
  createDeskGuard,
  deskResultFor,
  parseDeskPickPointResult,
  parseDeskProviderRecordInput,
  parseDeskRecordingState,
} from "@vibecontrols/plugin-sdk/desk";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import type { DesktopWindowBinding } from "./secret.js";
import {
  LOCAL_VAULT_CONFIG,
  type LocalVaultConfig,
  parseLocalVaultAllowList,
} from "./secrets/local-vault.js";
import {
  DESK_VISION_PLUGIN_NAME,
  DESK_VISION_PROVIDER_TYPE,
  type DecodedCaptureCheck,
  type DeskVisionProvider,
  isDeskVisionProvider,
  projectProviderCapabilities,
  supportsVisionCaptureCheck,
  wrapWithVision,
} from "./vision.js";

export const DESK_PROVIDER_TYPE = "desk";

/** Provider type `@vibecontrols/vibe-plugin-desk-terminal` registers under. */
export const DESK_TERMINAL_PROVIDER_TYPE = "desk-terminal";

/** Plugin name `@vibecontrols/vibe-plugin-desk-terminal` registers with. */
export const DESK_TERMINAL_PLUGIN_NAME = "desk-terminal";

const PROVIDER_NAME_RE = /^[A-Za-z0-9._:@/-]{1,128}$/;
const MAX_PROVIDER_ENTRIES = 64;
const MAX_RAW_PROVIDER_NAME_LENGTH = 256;
const PERMISSION_KEY_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const PERMISSION_NAME_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const DISALLOWED_PERMISSION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const MAX_PERMISSION_KEYS = 32;
const MAX_SCAN_PERMISSION_KEYS = 128;
const MAX_MISSING_PERMISSIONS = 64;
const MAX_SCAN_MISSING_PERMISSIONS = 256;
const MAX_RAW_PERMISSION_NAME_LENGTH = 256;
const MAX_SCREEN_DIMENSION = 100_000;
const MAX_SCREEN_SCALE = 16;
const DIAGNOSTICS_PROBE_TIMEOUT_MS = 3_000;

/** The actions a takeover on the live-view stream can send (`input`). */
const STREAM_INPUT_ACTIONS: ReadonlySet<DeskActionType> = new Set([
  "click",
  "scroll",
  "type",
  "key",
]);

/** What the recorder and the picker may do to look at a screen (`inspect`). */
const INSPECT_ACTIONS: ReadonlySet<DeskActionType> = new Set([
  "find",
  "screenshot",
  "highlight",
  "list_windows",
]);

/** Agent config keys (`vibe config --set <key>=<value>`). */
export const DESK_CONFIG = {
  /** Must be "on" before any action runs. Off by default (spec §5.8). */
  remoteControl: "desk.remote-control",
  /** "on" refuses every action immediately. */
  killSwitch: "desk.kill-switch",
  /** The only folder file and shell actions may touch. */
  workspaceFolder: "desk.workspace-folder",
  /** Provider plugin used when a request names none. */
  defaultProvider: "desk.default-provider",
  /**
   * "off" refuses every shell and file-write step of a script, whatever the
   * person approved. Otherwise the approval decides (`--allow-shell`, off by
   * default).
   */
  allowShell: "desk.allow-shell",
  /** Machine owner's allow-list of local vault path prefixes (P5-09b, OV2). */
  localVaultAllow: LOCAL_VAULT_CONFIG.allow,
  /** Loopback HashiCorp Vault Agent URL override (P5-09b, OV4). */
  localVaultAgentAddr: LOCAL_VAULT_CONFIG.vaultAgentAddr,
  /** Machine-owner-configured absolute path to CyberArk CLIPasswordSDK (OV3). */
  localVaultCyberarkCliPath: LOCAL_VAULT_CONFIG.cyberarkCliPath,
  /** Conjur appliance/agent URL override (P5-09b). */
  localVaultConjurUrl: LOCAL_VAULT_CONFIG.conjurUrl,
  /** Conjur account override (P5-09b). */
  localVaultConjurAccount: LOCAL_VAULT_CONFIG.conjurAccount,
  /** Conjur local identity / `.netrc` file path (P5-09b). */
  localVaultConjurIdentityFile: LOCAL_VAULT_CONFIG.conjurIdentityFile,
  /** Short-lived Conjur authn token file path (P5-09b). */
  localVaultConjurTokenFile: LOCAL_VAULT_CONFIG.conjurTokenFile,
  /** PEM CA bundle path for non-loopback HTTPS Conjur (P5-09b). */
  localVaultConjurCaFile: LOCAL_VAULT_CONFIG.conjurCaFile,
  /** Dedicated Windows Credential Manager target prefix (P5-09b, OV5). */
  localVaultWindowsPrefix: LOCAL_VAULT_CONFIG.windowsTargetPrefix,
} as const;

const ON = new Set(["on", "true", "1", "yes"]);
const OFF = new Set(["off", "false", "0", "no"]);

/** The subset of the agent's ServiceRegistry the manager uses. */
interface DeskServiceRegistry {
  getProvider?<T>(type: string): T | undefined;
  getProviderByName?<T>(type: string, name: string): T | undefined;
  listProvidersForType?(
    type: string,
  ): string[] | Array<{ pluginName: string; isDefault: boolean }>;
}

/** The application a desktop action lands in (B4.6 app allow list). */
export interface DeskAppInfo {
  /** Display name, e.g. "Safari". */
  name: string;
  /** Platform id when there is one: macOS bundle id, Windows exe, X11 WM_CLASS. */
  bundleId?: string;
}

export type {
  DeskIndicatorState,
  DeskPickPointOptions,
  DeskPickPointResult,
  DeskPoint,
  DeskProviderRecordInput,
  DeskRecordingState,
  DeskUserInput,
  DeskViewingState,
};

/** Alias for {@link DeskProviderRecordInput} preserved for existing callers. */
export type DeskRecordInput = DeskProviderRecordInput;

/**
 * Takeover input from the live view, as the recorder and the picker see it
 * (P2-04b). Taps hear only input that passed every check of
 * {@link DeskManager.input}.
 */
export interface DeskInputTap {
  /**
   * Snapshot an active pick generation at input receipt (before async
   * preflight) so a pick-intended click is still swallowed if a racing native
   * pick resolves before preflight completes.
   */
  capturePickId?(
    provider: string | undefined,
    action: DeskAction,
    deskId: string,
  ): number | null;
  /**
   * True takes the action, so it never reaches the provider: the picker's
   * click on the element the person points at.
   */
  intercept?(
    provider: string,
    action: DeskAction,
    deskId: string,
    armedPickId?: number | null,
  ): boolean;
  /**
   * Called at dispatch admission (right before `backend.act`) to bind the
   * action to the recording active at admission time. Returns an optional
   * completion callback invoked only when `backend.act` succeeds.
   */
  beforeApply?(
    provider: string,
    action: DeskAction,
    deskId: string,
  ): (() => void) | void;
  /** The provider ran the action and answered ok (legacy fallback when `beforeApply` is absent). */
  applied?(provider: string, action: DeskAction, deskId: string): void;
}

/**
 * The apps one own-machine action may touch (BOFF-18156). The meta passes it
 * to a provider that sets {@link DeskSafetyHooks.enforcesAppScope}, as
 * `context.appScope` of `DeskBackend.act`.
 */
/** Key of the scope tag on a provider's result; a symbol, so it never reaches a caller's JSON. */
const SCOPE_TAG: unique symbol = Symbol("desk.appScope");
/** Key of the per-call admission re-check on a context passed into desk-vision. */
const ADMIT_TAG: unique symbol = Symbol("desk.admit");
/**
 * Per-call metadata attached to the cloned action sent through `createDeskGuard`
 * (own enumerable symbol so `{ ...action }` inside the SDK guard preserves it,
 * and stripped before calling `backend.act` so providers never see it).
 */
const CALL_META_TAG: unique symbol = Symbol("desk.callMeta");

interface CallMeta {
  epoch?: AbortSignal;
  callerSignal?: AbortSignal;
  standaloneFenceSignal?: AbortSignal;
  appScope?: DeskAppScope;
  expectedWindow?: DesktopWindowBinding;
  pinnedBackend?: DeskBackend;
  pinnedWrapperGeneration?: number;
  requireAtomicExpectedWindow?: boolean;
  admit?: () => string | null;
  tracker?: (ended: Promise<void>) => void;
  leaseGeneration?: string;
  wrapperGeneration?: number;
}

type TaggedDeskAction = DeskAction & { [CALL_META_TAG]?: CallMeta };

function attachCallMeta(action: DeskAction, meta: CallMeta): TaggedDeskAction {
  return { ...action, [CALL_META_TAG]: meta };
}

/**
 * Call the provider at once, right after the safety checks (no microtask gap in
 * which a stop could land before the call), turning a synchronous throw into a
 * rejection so it takes the same tagged path as an asynchronous one.
 */
function dispatch(
  backend: DeskBackend,
  action: DeskAction,
  context: Parameters<DeskBackend["act"]>[1],
): Promise<DeskBackendResult> {
  try {
    return backend.act(action, context);
  } catch (err) {
    // The original value: a non-Error throw keeps the generic message below.
    return Promise.reject(err);
  }
}

/**
 * What a stored result was made for, as one comparable value: the action
 * type and the sorted app list (null without a scope). The action type keeps
 * a result of one kind (a desktop snapshot) from answering a request of
 * another (a workspace-file action, which carries no app scope).
 */
function scopeSignature(
  action: DeskAction,
  appScope: DeskAppScope | undefined,
  leaseGeneration: string,
  wrapperGeneration: number,
): string {
  return JSON.stringify([
    action.type,
    appScope ? [...appScope.apps].sort() : null,
    leaseGeneration,
    wrapperGeneration,
  ]);
}

/** The answer for a stored result made for another action or app scope; a fresh object each time. */
function scopeChanged(): DeskActResult {
  return {
    ok: false,
    provenance: "UNTRUSTED",
    error: {
      code: "LOCAL_CONSENT_OFF",
      message:
        "the stored result of this request was made for another action or app scope, so it cannot be returned; the original action may already have run, so check before sending it again",
    },
  };
}

export interface DeskAppScope {
  /**
   * The approved apps, trimmed and lower-cased. An app is in scope when its
   * name or its platform id (`DeskAppInfo.bundleId`), trimmed and
   * lower-cased, is in this list.
   */
  readonly apps: readonly string[];
}

/** What a scope-aware provider receives in `act`'s context. */
export interface DeskAppScopedContext {
  appScope?: DeskAppScope;
  /** Desktop window binding enforced at input time for secret typing (P2-17c). */
  expectedWindow?: DesktopWindowBinding;
}

/**
 * The refusal message for an app outside the allow list. A provider uses it
 * for every app-scope refusal, with `none` when no app's window is at the
 * target, so the meta can audit the app.
 */
export function notOnAllowList(app: string): string {
  return `app '${app}' is not on the allow list`;
}

/**
 * Optional hooks a desk provider implements on top of `DeskBackend` for
 * own-machine safety (BOFF-16567). Desktop providers report the frontmost
 * app, so the app allow list can be enforced, and draw the on-screen
 * "Steward in control" indicator.
 *
 * `enforcesAppScope` (BOFF-18156): true when `act` honours
 * `context.appScope`. With a scope, the provider must refuse with
 * `LOCAL_CONSENT_OFF` and the message {@link notOnAllowList} when
 *
 * - a point, ref or window target lands in a window of an app outside the
 *   scope (the app that would receive the input, not the app in front);
 * - the app in front is outside the scope, or changed, after a target was
 *   clicked or focused and before a keystroke is sent (`type`, `key`);
 * - an untargeted `scroll` would reach an app outside the scope under the
 *   pointer;
 *
 * and it must leave out of a `snapshot` every element and window of an app
 * outside the scope (covered windows included), and black out of a
 * `screenshot` every pixel that an app outside the scope draws. Without the
 * flag, the meta runs only the actions whose input goes to the app in front
 * (`focus_window`, `key`, an untargeted `type`) on a person's own machine.
 *
 * `onUserInput` (S-16567): subscribe to the person's own input. The provider
 * calls the listener for real mouse and keyboard input only, never for
 * injected input (its own actions included), and may coalesce bursts (one
 * call per 100 ms is plenty). It starts watching on the first subscription
 * and stops when the returned function has been called for every
 * subscription. The meta subscribes only while a session whose holder kind
 * pauses on input is active.
 */
export interface DeskSafetyHooks {
  activeApp?(signal: AbortSignal): Promise<DeskAppInfo | null>;
  showIndicator?(state: DeskIndicatorState | null): void;
  /**
   * Show or hide the "being viewed" state of the live-view stream over the
   * bridge (S-16552a, desk contract v3 section 10). Separate from
   * `showIndicator`, so a provider that does not implement it keeps exactly
   * today's "in control" indicator.
   */
  showViewing?(state: DeskViewingState | null): void;
  /**
   * Show or hide the "being recorded" indicator (BOFF-19528, contract §17.5),
   * independent of `showIndicator` and `showViewing`. May return a Promise for
   * IPC-backed providers so the recorder waits for visibility acknowledgement
   * before subscribing to local input (H4).
   */
  showRecording?(state: DeskRecordingState | null): void | Promise<void>;
  onUserInput?(listener: (input: DeskUserInput) => void): () => void;
  /**
   * The recorder (P2-04b / BOFF-19528): report the person's own input in
   * detail ({@link DeskProviderRecordInput}) until the returned function is
   * called. The meta subscribes only while a recording on this provider runs.
   */
  onRecordInput?(
    listener: (input: DeskProviderRecordInput) => void,
  ): () => void;
  /**
   * The picker (P2-04b / BOFF-19528): let the person point at one element on
   * this screen and return where they clicked, in signed virtual-desktop
   * pixels, without passing the click on to the app under it. Null when they
   * cancelled or `options.signal` / `options.timeoutMs` expired.
   */
  pickPoint?(
    options: DeskPickPointOptions,
  ): Promise<DeskPickPointResult | null>;
  readonly enforcesAppScope?: boolean;
}

/** What a provider on desk contract v3 may add to `DeskBackend`. */
interface DeskSessionSource {
  sessions?(signal?: AbortSignal): Promise<DeskSession[]>;
}

/** Optional provider diagnostics surfaced on v3 `desk.health`. */
interface DeskProviderDiagnosticsSource {
  permissions?(signal?: AbortSignal): Promise<unknown>;
  health?(signal?: AbortSignal): Promise<unknown>;
}

/** Sanitized screen dimensions reported by a desk session or provider health hook. */
export interface DeskScreenSize {
  width: number;
  height: number;
  scale?: number;
}

/** Sanitized diagnostic facts collected from an active desk provider. */
export interface DeskProviderHealthExtras {
  permissions?: Record<string, boolean>;
  missingPermissions?: string[];
  screenSize?: DeskScreenSize;
}

/** Safety and active-provider readiness snapshot returned by `DeskManager.health()`. */
export interface DeskManagerHealth {
  ready: boolean;
  remoteControl: boolean;
  killSwitch: boolean;
  /** Registered `desk` provider count (preserved for v2 / `/api/desk/health` callers). */
  providers: number;
  /** Active provider plugin names (e.g. `["desk-x11", "desk-vision"]`). */
  providerNames: string[];
  /** Count of active provider names (`providerNames.length`). */
  providerCount: number;
}

/** Why a desk's fence rose: a takeover or a new lease, or the person's own input. */
export type FenceReason = "takeover" | "user_input";

/** The script runner's view of the desks (P2-04a, `run.ts`). */
export interface DeskRunObserver {
  /** The desk's fence rose: a running job with a lower token must pause. */
  fenceRaised(provider: string, deskId: string, reason: FenceReason): void;
  /** True while a script may still be driving this desk. */
  acting(provider: string, deskId: string): boolean;
}

/** What the desk meta decides about one `run` request, asked by the guard. */
export interface DeskRunTerms {
  /** The person approved the request's subject. A refusal is recorded as pending. */
  approved: () => boolean;
  /** Any other reason not to start, with the error to answer. */
  refuse: () => DeskActError | null;
  capabilities: DeskCapabilities;
  allowShell: boolean;
}

/** Actions of a script that only look: not audited one by one. */
const LOOK_ACTIONS: ReadonlySet<DeskActionType> = new Set([
  "find",
  "get",
  "snapshot",
  "screenshot",
  "list_windows",
  "highlight",
]);

export interface DeskProviderInfo {
  pluginName: string;
  isDefault: boolean;
  /** Missing when the registered object is not a valid desk backend. */
  kind?: string;
  actions: DeskActionType[];
  /** Desk contract v3 only. */
  capabilities?: DeskProviderCapabilities;
}

export class DeskManagerError extends Error {
  constructor(
    readonly code: "NO_PROVIDER" | "NOT_READY",
    message: string,
  ) {
    super(message);
    this.name = "DeskManagerError";
  }
}

/** True when `value` has the shape of a `DeskBackend`. */
export function isDeskBackend(value: unknown): value is DeskBackend {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<DeskBackend>;
  return (
    typeof candidate.kind === "string" &&
    Array.isArray(candidate.actions) &&
    typeof candidate.act === "function"
  );
}

export interface DeskManagerOptions {
  /** Profile data directory; the default workspace folder lives under it. */
  dataDir: string;
  logger?: BoundLogger;
  /**
   * Optional pixel-level verdict hook passed into the single-decoder
   * desk-vision capture pipeline. Tests use it to verify decoded-pixel parity.
   */
  checkDecodedPixels?: DecodedCaptureCheck;
}

export class DeskManager {
  private host: HostServices | undefined;
  private registry: DeskServiceRegistry | undefined;
  private folder: string | undefined;
  private readonly guards = new Map<string, DeskGuard>();
  // Cached desk-vision wrapper per provider plugin so vision refs (`vis:*`)
  // persist across actions until either the provider or desk-vision reloads.
  private readonly wrappedBackends = new Map<
    string,
    {
      raw: DeskBackend;
      vision: DeskVisionProvider;
      wrapped: DeskBackend;
      controller: AbortController;
    }
  >();
  // Direct top-level `screenshot` actions dispatched through the guard; the
  // vision capture adapter passes these straight through to the raw provider.
  private readonly topLevelScreenshots = new WeakSet<DeskAction>();
  // Per-(provider, deskId) fence abort signal and lease generation: raising the
  // fence aborts any in-flight standalone action and partitions vision refs.
  private readonly deskFenceControllers = new Map<string, AbortController>();
  private readonly deskLeaseGenerations = new Map<string, number>();
  private readonly deskSyncedFences = new Map<string, bigint>();
  private readonly wrapperGenerations = new Map<string, number>();
  // Pairs of (raw backend, vision provider) whose wrap() failed or returned a
  // non-backend, tracked so read-only health checks never invoke wrap() yet
  // still exclude known-broken vision wrappers.
  private readonly failedVisionWraps = new WeakMap<
    DeskBackend,
    WeakSet<DeskVisionProvider>
  >();
  // Deduplicates concurrent v3 diagnostic probes per provider plugin.
  private readonly inFlightDiagnostics = new Map<
    string,
    Promise<DeskProviderHealthExtras>
  >();
  private killGeneration = 0;
  // In-flight deduplication for concurrent standalone `act` calls with the same
  // (provider, deskId, idempotencyKey).
  private readonly inFlightActs = new Map<string, Promise<void>>();
  // Refreshed from agent config before each action; the guard reads them
  // synchronously.
  private consent = false;
  private killed = false;
  private shell = true;
  private stopped = false;
  private localVaultCfg: LocalVaultConfig = {};
  private localVaultPolicyFingerprint = "";
  private localVaultPolicyRev = 0;
  // Kill switch pressed through the own-machine safety layer (CLI, HTTP).
  private localKill = false;
  // Aborted by the kill switch: every action in flight stops at once.
  private epoch = new AbortController();
  // Who wants to hear about the person's input, and the provider
  // subscriptions that feed them (S-16567).
  private readonly inputListeners = new Set<
    (provider: string, input: DeskUserInput) => void
  >();
  private readonly inputSubscriptions = new Map<
    string,
    { backend: DeskBackend; stop: () => void }
  >();
  // Track which backend and recording currently own a recording indicator so
  // clearing reaches it across reloads/stops and a stale recording can never
  // wipe a newer recording's indicator (Finding #1).
  private readonly activeRecordingIndicators = new Map<
    string,
    { backend: DeskBackend & DeskSafetyHooks; recordingId: string }
  >();
  // Backends whose `showRecording(null)` failed transiently; retried on stop() (H4).
  private readonly pendingIndicatorClears = new Set<
    DeskBackend & DeskSafetyHooks
  >();
  // Backends with an unacknowledged async `showRecording(state)` in flight so
  // `manager.stop()` always queues a serialized clear behind them (MEDIUM-3).
  private readonly pendingIndicatorShows = new Set<
    DeskBackend & DeskSafetyHooks
  >();
  // Serializes asynchronous `showRecording` clear/show transitions per backend
  // so an in-flight clear from a prior recording can never apply after a newer
  // recording shows its indicator (HIGH-2).
  private readonly indicatorChains = new WeakMap<
    DeskBackend & DeskSafetyHooks,
    Promise<void>
  >();
  // Shared capture suppression state (P2-17c / DR4): prevents both job
  // screenshots and live-view frames from capturing during secret steps.
  private readonly captureSuppressionCounts = new Map<string, number>();
  private readonly captureEpochs = new Map<string, number>();
  private observer: DeskRunObserver | null = null;
  // The recorder and the picker listen to takeover input (P2-04b).
  private readonly inputTaps = new Set<DeskInputTap>();
  // The terms of the `run` request being decided. The guard reads them
  // before its first await, so two requests never see each other's.
  private runTerms: DeskRunTerms | null = null;

  constructor(private readonly options: DeskManagerOptions) {}

  /** Bind to the host and prepare the workspace folder. */
  async init(host: HostServices): Promise<void> {
    this.host = host;
    // The agent registry is a superset of the SDK façade; narrow it once here.
    this.registry = host.serviceRegistry as DeskServiceRegistry | undefined;
    const configured = (
      await host.getConfig?.(DESK_CONFIG.workspaceFolder)
    )?.trim();
    const folder = configured || join(this.options.dataDir, "desk-workspace");
    // 0700: the folder holds whatever the Steward reads and writes.
    await mkdir(folder, { recursive: true, mode: 0o700 });
    this.folder = folder;
    this.stopped = false;
    await this.refreshSafety();
    this.options.logger?.info(
      `desk manager ready (remote control ${this.consent ? "on" : "off"})`,
    );
  }

  /**
   * Show or hide the "being viewed" state on every provider that draws it
   * (S-16552a). Providers without `showViewing` are not called at all.
   */
  showViewing(state: DeskViewingState | null): void {
    for (const { pluginName } of this.entries()) {
      const hooks = this.hooksOf(pluginName);
      if (typeof hooks?.showViewing !== "function") continue;
      try {
        hooks.showViewing(state);
      } catch (err) {
        this.options.logger?.warn(
          `desk provider ${pluginName} could not show the viewing state: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }

  /**
   * Show or hide the "being recorded" indicator on a provider (BOFF-19528).
   * Independent of `showIndicator` and `showViewing`. Returns `true` when the
   * indicator updated (or the provider has no `showRecording` hook), and
   * `false` if the state was invalid or the provider threw while showing it.
   */
  /**
   * Show or hide the "being recorded" indicator on a provider (BOFF-19528),
   * awaiting any Promise returned by IPC-backed providers with a bounded
   * timeout and fail-closed rollback before local input recording begins (H4).
   */
  async showRecordingAsync(
    pluginName: string,
    state: DeskRecordingState,
    options: {
      targetBackend?: DeskBackend;
      timeoutMs: number;
      signal?: AbortSignal;
    },
  ): Promise<boolean> {
    const parsed = parseDeskRecordingState(state);
    if (!parsed.ok) {
      this.options.logger?.warn(
        `refusing malformed recording indicator state for ${pluginName}`,
      );
      return false;
    }
    const backend = (options.targetBackend ?? this.backendOf(pluginName)) as
      (DeskBackend & DeskSafetyHooks) | undefined;
    if (typeof backend?.showRecording !== "function") return false;
    const timeout = AbortSignal.timeout(options.timeoutMs);
    const signal = options.signal
      ? AbortSignal.any([options.signal, this.epoch.signal, timeout])
      : AbortSignal.any([this.epoch.signal, timeout]);
    if (signal.aborted) return false;
    // Wait for any in-flight clear/update on this exact backend to settle
    // within the startup budget before showing the new indicator so an older
    // async clear can never hide the new recording's overlay (HIGH-2).
    const prior = this.indicatorChains.get(backend);
    if (prior) {
      let onPriorAbort: (() => void) | undefined;
      const priorSettled = await new Promise<boolean>((resolve) => {
        if (signal.aborted) {
          resolve(false);
          return;
        }
        onPriorAbort = () => resolve(false);
        signal.addEventListener("abort", onPriorAbort, { once: true });
        prior.then(
          () => resolve(!signal.aborted),
          () => resolve(false),
        );
      }).finally(() => {
        if (onPriorAbort) signal.removeEventListener("abort", onPriorAbort);
      });
      if (!priorSettled || signal.aborted) {
        this.options.logger?.warn(
          `desk provider ${pluginName} still had a pending recording indicator clear; refusing startup`,
        );
        return false;
      }
    }
    let rawReturn: void | Promise<void>;
    try {
      rawReturn = backend.showRecording(parsed.value);
    } catch (err) {
      this.options.logger?.warn(
        `desk provider ${pluginName} could not show the recording indicator: ${err instanceof Error ? err.message : String(err)}`,
      );
      this.tryClearIndicatorBackend(pluginName, backend);
      return false;
    }
    const isThenable =
      rawReturn !== null &&
      rawReturn !== undefined &&
      typeof (rawReturn as PromiseLike<unknown>).then === "function";
    if (!isThenable) {
      if (signal.aborted) {
        this.tryClearIndicatorBackend(pluginName, backend);
        return false;
      }
      this.pendingIndicatorClears.delete(backend);
      this.activeRecordingIndicators.set(pluginName, {
        backend,
        recordingId: parsed.value.recordingId,
      });
      return true;
    }
    const showPromise = Promise.resolve(rawReturn).then(
      () => undefined,
      () => undefined,
    );
    this.pendingIndicatorShows.add(backend);
    const chainedShow = (this.indicatorChains.get(backend) ?? Promise.resolve())
      .then(() => showPromise)
      .finally(() => {
        this.pendingIndicatorShows.delete(backend);
        if (this.indicatorChains.get(backend) === chainedShow) {
          this.indicatorChains.delete(backend);
        }
      });
    this.indicatorChains.set(backend, chainedShow);
    let onAbort: (() => void) | undefined;
    const outcome = await new Promise<"ok" | "aborted" | "rejected">(
      (resolve) => {
        onAbort = () => resolve("aborted");
        if (signal.aborted || this.stopped) {
          resolve("aborted");
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
        Promise.resolve(rawReturn).then(
          () => resolve("ok"),
          () => resolve("rejected"),
        );
      },
    ).finally(() => {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    });
    if (outcome !== "ok" || signal.aborted || this.stopped) {
      this.options.logger?.warn(
        `desk provider ${pluginName} did not confirm the recording indicator (${outcome})`,
      );
      this.tryClearIndicatorBackend(pluginName, backend);
      return false;
    }
    this.pendingIndicatorClears.delete(backend);
    this.activeRecordingIndicators.set(pluginName, {
      backend,
      recordingId: parsed.value.recordingId,
    });
    return true;
  }

  private tryClearIndicatorBackend(
    pluginName: string,
    target: DeskBackend & DeskSafetyHooks,
  ): boolean {
    if (typeof target.showRecording !== "function") return true;
    const invokeClear = (): boolean => {
      try {
        const ret = target.showRecording!(null);
        if (
          ret !== null &&
          ret !== undefined &&
          typeof (ret as PromiseLike<unknown>).then === "function"
        ) {
          this.pendingIndicatorClears.add(target);
          const clearDone = Promise.resolve(ret).then(
            () => {
              this.pendingIndicatorClears.delete(target);
            },
            () => {
              this.options.logger?.warn(
                `desk provider ${pluginName} failed to clear the recording indicator asynchronously`,
              );
            },
          );
          const chainedClear = clearDone.finally(() => {
            if (this.indicatorChains.get(target) === chainedClear) {
              this.indicatorChains.delete(target);
            }
          });
          this.indicatorChains.set(target, chainedClear);
        } else {
          this.pendingIndicatorClears.delete(target);
        }
        return true;
      } catch (err) {
        this.pendingIndicatorClears.add(target);
        this.options.logger?.warn(
          `desk provider ${pluginName} could not clear the recording indicator: ${err instanceof Error ? err.message : String(err)}`,
        );
        return false;
      }
    };
    const prior = this.indicatorChains.get(target);
    if (prior) {
      // Serialize the clear invocation strictly AFTER any in-flight async
      // show/clear on this backend so a cancelled show completing later can
      // never leave the recording indicator visible (MEDIUM-1).
      this.pendingIndicatorClears.add(target);
      const deferred = prior
        .then(async () => {
          if (typeof target.showRecording !== "function") {
            this.pendingIndicatorClears.delete(target);
            return;
          }
          try {
            await Promise.resolve(target.showRecording(null));
            this.pendingIndicatorClears.delete(target);
          } catch {
            this.options.logger?.warn(
              `desk provider ${pluginName} failed to clear the recording indicator after prior operation`,
            );
          }
        })
        .finally(() => {
          if (this.indicatorChains.get(target) === deferred) {
            this.indicatorChains.delete(target);
          }
        });
      this.indicatorChains.set(target, deferred);
      return true;
    }
    return invokeClear();
  }

  showRecording(
    pluginName: string,
    state: DeskRecordingState | null,
    targetBackend?: DeskBackend,
    recordingId?: string,
  ): boolean {
    if (state !== null) {
      const parsed = parseDeskRecordingState(state);
      if (!parsed.ok) {
        this.options.logger?.warn(
          `refusing malformed recording indicator state for ${pluginName}`,
        );
        return false;
      }
      const backend = (targetBackend ?? this.backendOf(pluginName)) as
        (DeskBackend & DeskSafetyHooks) | undefined;
      if (typeof backend?.showRecording !== "function") return false;
      try {
        const ret = backend.showRecording(parsed.value);
        if (
          ret !== null &&
          ret !== undefined &&
          typeof (ret as PromiseLike<unknown>).then === "function"
        ) {
          void Promise.resolve(ret).catch(() => {
            this.tryClearIndicatorBackend(pluginName, backend);
          });
        }
        this.pendingIndicatorClears.delete(backend);
        this.activeRecordingIndicators.set(pluginName, {
          backend,
          recordingId: parsed.value.recordingId,
        });
        return true;
      } catch (err) {
        this.options.logger?.warn(
          `desk provider ${pluginName} could not show the recording indicator: ${err instanceof Error ? err.message : String(err)}`,
        );
        this.tryClearIndicatorBackend(pluginName, backend);
        return false;
      }
    }
    const tracked = this.activeRecordingIndicators.get(pluginName);
    if (
      recordingId !== undefined &&
      tracked &&
      tracked.recordingId !== recordingId
    ) {
      // A newer recording owns the indicator on this provider: never clear its
      // active overlay; only clean up a distinct stale backend instance if given.
      if (targetBackend && targetBackend !== tracked.backend) {
        this.tryClearIndicatorBackend(
          pluginName,
          targetBackend as DeskBackend & DeskSafetyHooks,
        );
      }
      return true;
    }
    this.activeRecordingIndicators.delete(pluginName);
    const current = this.backendOf(pluginName) as
      (DeskBackend & DeskSafetyHooks) | undefined;
    const targets = new Set<DeskBackend & DeskSafetyHooks>();
    if (targetBackend)
      targets.add(targetBackend as DeskBackend & DeskSafetyHooks);
    if (tracked) targets.add(tracked.backend);
    if (current) targets.add(current);
    let ok = true;
    for (const target of targets) {
      if (!this.tryClearIndicatorBackend(pluginName, target)) ok = false;
    }
    return ok;
  }

  /** True when the provider (or pinned backend) implements `showRecording`. */
  hasRecordingIndicator(
    pluginName: string,
    targetBackend?: DeskBackend,
  ): boolean {
    const backend = (targetBackend ?? this.backendOf(pluginName)) as
      (DeskBackend & DeskSafetyHooks) | undefined;
    return typeof backend?.showRecording === "function";
  }

  /** The currently registered raw backend object for identity comparison. */
  backendInstanceOf(pluginName: string): DeskBackend | undefined {
    return this.backendOf(pluginName);
  }

  /**
   * Snapshot the exact active (possibly vision-wrapped) backend, raw backend,
   * and wrapper generation for `pluginName` before window verification so
   * secret_fill dispatch refuses any mid-flight provider reload (H5).
   */
  backendPinOf(pluginName: string): {
    activeBackend: DeskBackend;
    rawBackend: DeskBackend;
    wrapperGeneration: number;
  } | null {
    const rawBackend = this.backendOf(pluginName);
    const activeBackend = this.activeBackendOf(pluginName);
    if (!rawBackend || !activeBackend) return null;
    return {
      activeBackend,
      rawBackend,
      wrapperGeneration: this.wrapperGenerationOf(pluginName),
    };
  }

  /** Signal aborted immediately whenever the kill switch is engaged. */
  killSignal(): AbortSignal {
    return this.epoch.signal;
  }

  /** Forget every guard. In-flight actions finish; new ones are refused. */
  stop(): void {
    this.stopped = true;
    const toClear = new Set<DeskBackend & DeskSafetyHooks>([
      ...this.pendingIndicatorClears,
      ...this.pendingIndicatorShows,
    ]);
    for (const { backend } of this.activeRecordingIndicators.values()) {
      toClear.add(backend);
    }
    for (const backend of toClear) {
      this.tryClearIndicatorBackend("shutdown", backend);
    }
    this.activeRecordingIndicators.clear();
    this.pendingIndicatorClears.clear();
    this.pendingIndicatorShows.clear();
    this.guards.clear();
    for (const entry of this.wrappedBackends.values()) {
      entry.controller.abort();
    }
    this.wrappedBackends.clear();
    for (const controller of this.deskFenceControllers.values()) {
      controller.abort();
    }
    this.deskFenceControllers.clear();
    this.deskSyncedFences.clear();
    this.inputListeners.clear();
    this.syncInputSubscriptions();
  }

  private deskKey(pluginName: string, deskId: string): string {
    return `${pluginName}\0${deskId}`;
  }

  private deskFenceSignal(pluginName: string, deskId: string): AbortSignal {
    const key = this.deskKey(pluginName, deskId);
    let controller = this.deskFenceControllers.get(key);
    if (!controller || controller.signal.aborted) {
      controller = new AbortController();
      this.deskFenceControllers.set(key, controller);
    }
    return controller.signal;
  }

  private leaseGenerationOf(pluginName: string, deskId: string): string {
    return `${this.killGeneration}:${this.deskLeaseGenerations.get(this.deskKey(pluginName, deskId)) ?? 0}`;
  }

  private bumpDeskLease(pluginName: string, deskId: string): void {
    const key = this.deskKey(pluginName, deskId);
    this.deskLeaseGenerations.set(
      key,
      (this.deskLeaseGenerations.get(key) ?? 0) + 1,
    );
    const previous = this.deskFenceControllers.get(key);
    this.deskFenceControllers.set(key, new AbortController());
    previous?.abort();
  }

  /**
   * Rotate the desk's lease generation and abort pending standalone calls ONLY
   * when the SDK guard's fence actually advanced beyond both `beforeFence` and
   * the highest fence already synced for this desk (idempotent per fence value
   * so concurrent callers can never double-rotate for a single advance).
   */
  private syncFenceAdvance(
    pluginName: string,
    deskId: string,
    beforeFence: bigint | null,
  ): void {
    const key = this.deskKey(pluginName, deskId);
    const afterFence = this.guardFor(pluginName).fenceOf(deskId);
    if (afterFence === null) return;
    const synced = this.deskSyncedFences.get(key);
    const baseline =
      beforeFence !== null && synced !== undefined
        ? beforeFence > synced
          ? beforeFence
          : synced
        : (synced ?? beforeFence);
    if (baseline === null || afterFence > baseline) {
      this.deskSyncedFences.set(key, afterFence);
      this.bumpDeskLease(pluginName, deskId);
    }
  }

  private wrapperGenerationOf(pluginName: string): number {
    return this.wrapperGenerations.get(pluginName) ?? 0;
  }

  private bumpWrapperGeneration(pluginName: string): void {
    this.wrapperGenerations.set(
      pluginName,
      (this.wrapperGenerations.get(pluginName) ?? 0) + 1,
    );
  }

  private dropWrappedBackend(pluginName: string): void {
    const existing = this.wrappedBackends.get(pluginName);
    if (!existing) return;
    this.wrappedBackends.delete(pluginName);
    this.bumpWrapperGeneration(pluginName);
    existing.controller.abort();
  }

  get workspaceFolder(): string | undefined {
    return this.folder;
  }

  /** Abort signal that fires immediately when the kill switch is engaged. */
  get safetySignal(): AbortSignal {
    return this.epoch.signal;
  }

  private entries(): Array<{ pluginName: string; isDefault: boolean }> {
    const raw = this.registry?.listProvidersForType?.(DESK_PROVIDER_TYPE) ?? [];
    return raw.map((entry) =>
      typeof entry === "string"
        ? { pluginName: entry, isDefault: false }
        : entry,
    );
  }

  private hooksOf(pluginName: string): DeskSafetyHooks | undefined {
    return this.backendOf(pluginName) as
      (DeskBackend & DeskSafetyHooks) | undefined;
  }

  /** The provider's kind ("browser", "x11", "macos", …), if it is registered. */
  kindOf(pluginName: string): string | undefined {
    return this.backendOf(pluginName)?.kind;
  }

  /**
   * The app in front on that provider's desk. Undefined when the provider
   * cannot tell (it does not implement `activeApp`), null when no app is in
   * front.
   */
  async activeApp(
    pluginName: string,
    signal: AbortSignal,
  ): Promise<DeskAppInfo | null | undefined> {
    const hooks = this.hooksOf(pluginName);
    if (typeof hooks?.activeApp !== "function") return undefined;
    if (signal.aborted) {
      throw new Error("activeApp lookup aborted");
    }
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(new Error("activeApp lookup aborted"));
      signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      return await Promise.race([hooks.activeApp(signal), aborted]);
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

  /** True when the provider reports the frontmost app (`activeApp` hook). */
  hasActiveApp(pluginName: string): boolean {
    return typeof this.hooksOf(pluginName)?.activeApp === "function";
  }

  /** True when the provider honours `context.appScope` (BOFF-18156). */
  enforcesAppScope(pluginName: string): boolean {
    return this.hooksOf(pluginName)?.enforcesAppScope === true;
  }

  /** Show or hide the "Steward in control" indicator on every provider. */
  showIndicator(state: DeskIndicatorState | null): void {
    for (const { pluginName } of this.entries()) {
      const hooks = this.hooksOf(pluginName);
      if (typeof hooks?.showIndicator !== "function") continue;
      try {
        hooks.showIndicator(state);
      } catch (err) {
        this.options.logger?.warn(
          `desk provider ${pluginName} could not update the indicator: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }

  /**
   * Press the kill switch: refuse every new action and abort every action in
   * flight now. A backend that ignores its signal is answered KILL_SWITCH
   * without waiting for it.
   */
  engageKillSwitch(): void {
    this.localKill = true;
    this.killGeneration += 1;
    const previous = this.epoch;
    this.epoch = new AbortController();
    previous.abort();
    for (const controller of this.deskFenceControllers.values()) {
      controller.abort();
    }
    this.deskFenceControllers.clear();
    for (const guard of this.guards.values()) guard.killRuns();
  }

  /**
   * Capture suppression key: desktop providers share one physical display so
   * suppression covers every `deskId`/`sessionKey` on that provider, while
   * browser providers isolate sessions per `(pluginName, deskId)` (DR4).
   */
  private captureSuppressionKey(pluginName: string, deskId: string): string {
    return this.kindOf(pluginName) === "browser"
      ? `desk:${pluginName}\0${deskId}`
      : `provider:${pluginName}`;
  }

  /** Mark screenshots & live-view frames suppressed during a secret step (DR4). */
  suppressCapture(pluginName: string, deskId: string): void {
    const key = this.captureSuppressionKey(pluginName, deskId);
    this.captureSuppressionCounts.set(
      key,
      (this.captureSuppressionCounts.get(key) ?? 0) + 1,
    );
    this.captureEpochs.set(key, (this.captureEpochs.get(key) ?? 0) + 1);
  }

  /** Release one capture suppression hold. */
  releaseCaptureSuppression(pluginName: string, deskId: string): void {
    const primary = this.captureSuppressionKey(pluginName, deskId);
    const deskFallback = `desk:${pluginName}\0${deskId}`;
    const key = this.captureSuppressionCounts.has(primary)
      ? primary
      : this.captureSuppressionCounts.has(deskFallback)
        ? deskFallback
        : primary;
    const current = this.captureSuppressionCounts.get(key) ?? 0;
    if (current <= 1) {
      this.captureSuppressionCounts.delete(key);
    } else {
      this.captureSuppressionCounts.set(key, current - 1);
    }
    this.captureEpochs.set(key, (this.captureEpochs.get(key) ?? 0) + 1);
  }

  /** True while screenshots & live-view frames are suppressed (e.g. secret step). */
  isCaptureSuppressed(pluginName: string, deskId: string): boolean {
    const key = this.captureSuppressionKey(pluginName, deskId);
    return (this.captureSuppressionCounts.get(key) ?? 0) > 0;
  }

  /** Monotonic epoch that increments whenever capture suppression toggles. */
  captureEpochOf(pluginName: string, deskId: string): number {
    const key = this.captureSuppressionKey(pluginName, deskId);
    return this.captureEpochs.get(key) ?? 0;
  }

  /** The script runner, which hears of every raised fence. */
  observeRuns(observer: DeskRunObserver): void {
    this.observer = observer;
  }

  /** What the provider can do on contract v3; a version 2 provider's own list. */
  capabilitiesOf(pluginName: string): DeskProviderCapabilities | null {
    const backend = this.activeBackendOf(pluginName);
    if (!backend) return null;
    try {
      const reported = backend.capabilities?.();
      if (reported) return projectProviderCapabilities(reported);
    } catch (err) {
      this.options.logger?.warn(
        `desk provider ${pluginName} did not report its capabilities: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    return {
      actions: DESK_V2_ACTION_TYPES.filter((a) => backend.actions.includes(a)),
      targetKinds: [...DESK_V2_TARGET_KINDS],
      selectorPlatforms: [],
    };
  }

  /** The provider's sessions; undefined when it does not report them. */
  async sessionsOf(
    pluginName: string,
    signal: AbortSignal,
  ): Promise<DeskSession[] | undefined> {
    const source = this.backendOf(pluginName) as
      (DeskBackend & DeskSessionSource) | undefined;
    if (typeof source?.sessions !== "function") return undefined;
    return source.sessions(signal);
  }

  /**
   * Start a script as one job of the provider's guard (contract section 7):
   * fence, idempotency, one script per session and the job's deadline. Every
   * action of the script comes back through {@link actInRun}.
   */
  async runScript(
    pluginName: string,
    request: DeskRunRequest,
    executor: DeskScriptExecutor,
    terms: DeskRunTerms,
  ): Promise<DeskRunHandle> {
    const guard = this.guardFor(pluginName);
    const beforeFence = guard.fenceOf(request.deskId);
    let refused: DeskActError | null = null;
    this.runTerms = {
      ...terms,
      refuse: () => (refused = terms.refuse()),
    };
    try {
      const running = guard.run(request, executor);
      this.runTerms = null;
      const handle = await running;
      if (handle.ack.accepted) {
        this.syncFenceAdvance(pluginName, request.deskId, beforeFence);
      }
      return refused && !handle.ack.accepted
        ? { ...handle, ack: { ...handle.ack, error: refused } }
        : handle;
    } finally {
      this.runTerms = null;
    }
  }

  /** One action of a running script, with the same last checks as {@link act}. */
  async actInRun(
    pluginName: string,
    run: DeskRunContext,
    action: DeskAction,
    step: DeskRunStep,
    options: {
      signal: AbortSignal;
      appScope?: DeskAppScope;
      expectedWindow?: DesktopWindowBinding;
      pinnedBackend?: DeskBackend;
      pinnedWrapperGeneration?: number;
      requireAtomicExpectedWindow?: boolean;
      admit?: () => string | null;
      track: (ended: Promise<void>) => void;
    },
  ): Promise<DeskActResult> {
    const leaseGen = this.leaseGenerationOf(pluginName, run.request.deskId);
    // Resolve active backend first so wrapperGeneration reflects any reload,
    // and enforce any caller-supplied pin captured before window verification (H5).
    const activeBackend = this.activeBackendOf(pluginName);
    const wrapperGen = this.wrapperGenerationOf(pluginName);
    if (
      (options.pinnedBackend && activeBackend !== options.pinnedBackend) ||
      (options.pinnedWrapperGeneration !== undefined &&
        wrapperGen !== options.pinnedWrapperGeneration)
    ) {
      return {
        ok: false,
        provenance: "UNTRUSTED",
        error: {
          code: "DESK_OFFLINE",
          message:
            "the desk provider changed between window verification and secret typing; refusing action",
        },
      };
    }
    const pinnedBackend =
      options.pinnedBackend ??
      (options.expectedWindow ? activeBackend : undefined);
    const call = attachCallMeta(action, {
      epoch: this.epoch.signal,
      callerSignal: options.signal,
      tracker: options.track,
      leaseGeneration: leaseGen,
      wrapperGeneration: wrapperGen,
      ...(options.appScope ? { appScope: options.appScope } : {}),
      ...(options.expectedWindow
        ? { expectedWindow: options.expectedWindow }
        : {}),
      ...(pinnedBackend ? { pinnedBackend } : {}),
      ...(options.pinnedWrapperGeneration !== undefined
        ? { pinnedWrapperGeneration: options.pinnedWrapperGeneration }
        : {}),
      ...(options.requireAtomicExpectedWindow !== undefined
        ? { requireAtomicExpectedWindow: options.requireAtomicExpectedWindow }
        : {}),
      ...(options.admit ? { admit: options.admit } : {}),
    });
    const guarded = await run.act(call, step);
    const result =
      this.withinScope(guarded, call, options.appScope, leaseGen, wrapperGen) ??
      scopeChanged();
    if (!LOOK_ACTIONS.has(action.type)) {
      this.host?.audit?.emit("desk.act", {
        provider: pluginName,
        deskId: run.request.deskId,
        jobId: run.request.jobId,
        action: action.type,
        ok: result.ok,
        ...(result.error ? { error: result.error.code } : {}),
      });
    }
    return result;
  }

  /** Hand a paused job back with its new token (contract section 10.1). */
  resumeRun(
    pluginName: string,
    request: {
      jobId: string;
      deskId: string;
      fencingToken: string;
      secretRefs?: ReadonlyArray<{ stepId: string; ref: string }>;
    },
  ): ReturnType<DeskGuard["resume"]> {
    const guard = this.guardFor(pluginName);
    const beforeFence = guard.fenceOf(request.deskId);
    // A token above every one seen is a newer lease, as `desk.fence` says it.
    guard.raiseFence(request.deskId, request.fencingToken);
    this.syncFenceAdvance(pluginName, request.deskId, beforeFence);
    return guard.resume(
      request.jobId,
      request.fencingToken,
      request.secretRefs,
    );
  }

  /** Whether the provider reports the person's own input in detail (P2-04b). */
  recordsInput(pluginName: string): boolean {
    return typeof this.hooksOf(pluginName)?.onRecordInput === "function";
  }

  /** Whether the provider lets the person point at an element itself (P2-04b). */
  picksPoints(pluginName: string): boolean {
    return typeof this.hooksOf(pluginName)?.pickPoint === "function";
  }

  /**
   * Listen to the person's own input in detail on one provider (P2-04b /
   * BOFF-19528). Null when the provider cannot report it. Every incoming
   * event is validated fail-closed via `parseDeskProviderRecordInput` inside
   * a protected boundary so malformed events or proxies never throw out of
   * the provider callback or log raw input text.
   */
  watchRecordInput(
    pluginName: string,
    listener: (input: DeskProviderRecordInput) => void,
    onMalformed?: (boundaryLost: boolean) => void,
    targetBackend?: DeskBackend,
  ): (() => void) | null {
    const hooks = (targetBackend ?? this.backendOf(pluginName)) as
      (DeskBackend & DeskSafetyHooks) | undefined;
    if (typeof hooks?.onRecordInput !== "function") return null;
    const isWindowOrUnknownKind = (raw: unknown): boolean => {
      if (typeof raw !== "object" || raw === null) return true;
      try {
        const desc = Object.getOwnPropertyDescriptor(raw, "kind");
        if (!desc || !("value" in desc)) return true;
        return (
          desc.value !== "pointer" &&
          desc.value !== "key" &&
          desc.value !== "text"
        );
      } catch {
        return true;
      }
    };
    const stop = hooks.onRecordInput((rawInput: unknown) => {
      let parsed: ReturnType<typeof parseDeskProviderRecordInput>;
      try {
        parsed = parseDeskProviderRecordInput(rawInput);
      } catch {
        this.options.logger?.warn(
          `desk provider ${pluginName} emitted malformed record input`,
        );
        try {
          onMalformed?.(true);
        } catch {
          // Ignore malformed-counter failure.
        }
        return;
      }
      if (!parsed.ok) {
        this.options.logger?.warn(
          `desk provider ${pluginName} emitted malformed record input`,
        );
        try {
          onMalformed?.(isWindowOrUnknownKind(rawInput));
        } catch {
          // Ignore malformed-counter failure.
        }
        return;
      }
      try {
        listener(parsed.value);
      } catch {
        this.options.logger?.warn(
          `desk recorder could not process a native input event from ${pluginName}`,
        );
      }
    });
    return () => {
      try {
        stop();
      } catch {
        // The provider is gone; nothing left to stop.
      }
    };
  }

  /**
   * Ask the provider for the point the person picks (P2-04b / BOFF-19528)
   * with a bounded wait enforced by the manager itself so a stubborn hook can
   * never hang. Distinguishes explicit cancellation (`cancelled`) from
   * malformed results (`invalid`) and thrown hooks (`error`).
   */
  async pickPointDetailed(
    pluginName: string,
    options: DeskPickPointOptions | AbortSignal,
  ): Promise<
    | { status: "point"; point: DeskPoint }
    | { status: "cancelled" }
    | { status: "invalid" }
    | { status: "error" }
  > {
    const hooks = this.hooksOf(pluginName);
    if (typeof hooks?.pickPoint !== "function") return { status: "cancelled" };
    const rawTimeoutMs =
      options instanceof AbortSignal
        ? DESK_V3_LIMITS.pickTimeoutDefaultMs
        : options.timeoutMs;
    if (!Number.isFinite(rawTimeoutMs) || rawTimeoutMs <= 0) {
      return { status: "cancelled" };
    }
    const timeoutMs = Math.min(
      Math.round(rawTimeoutMs),
      DESK_V3_LIMITS.pickTimeoutMaxMs,
    );
    const callerSignal =
      options instanceof AbortSignal ? options : options.signal;
    const localTimer = new AbortController();
    const signal = callerSignal
      ? AbortSignal.any([callerSignal, this.epoch.signal, localTimer.signal])
      : AbortSignal.any([this.epoch.signal, localTimer.signal]);
    if (signal.aborted) return { status: "cancelled" };

    let timer: ReturnType<typeof setTimeout> | null = null;
    let onAbort: (() => void) | undefined;
    const bounded = new Promise<
      | { kind: "aborted" }
      | { kind: "resolved"; value: unknown }
      | { kind: "rejected" }
    >((resolve) => {
      onAbort = () => resolve({ kind: "aborted" });
      signal.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => {
        localTimer.abort();
        resolve({ kind: "aborted" });
      }, timeoutMs);
      // Invoke `hooks.pickPoint` synchronously (no deferred microtask gap)
      // right after the caller's synchronous consent check (LOW-1).
      try {
        Promise.resolve(hooks.pickPoint!({ timeoutMs, signal })).then(
          (value) => resolve({ kind: "resolved", value }),
          () => resolve({ kind: "rejected" }),
        );
      } catch {
        resolve({ kind: "rejected" });
      }
    });

    try {
      const outcome = await bounded;
      if (outcome.kind === "aborted") return { status: "cancelled" };
      if (outcome.kind === "rejected") {
        this.options.logger?.warn(
          `desk provider ${pluginName} native pickPoint failed`,
        );
        return { status: "error" };
      }
      const picked = outcome.value;
      if (picked === null || picked === undefined) {
        return { status: "cancelled" };
      }
      let parsed: ReturnType<typeof parseDeskPickPointResult>;
      try {
        parsed = parseDeskPickPointResult(picked);
      } catch {
        this.options.logger?.warn(
          `desk provider ${pluginName} returned malformed pickPoint result`,
        );
        return { status: "invalid" };
      }
      if (!parsed.ok) {
        this.options.logger?.warn(
          `desk provider ${pluginName} returned malformed pickPoint result`,
        );
        return { status: "invalid" };
      }
      return {
        status: "point",
        point: { x: parsed.value.x, y: parsed.value.y },
      };
    } finally {
      if (timer) clearTimeout(timer);
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

  /**
   * Ask the provider for the point the person picks (P2-04b / BOFF-19528);
   * null if it cannot, timed out, was aborted, or returned invalid data.
   */
  async pickPoint(
    pluginName: string,
    options: DeskPickPointOptions | AbortSignal,
  ): Promise<DeskPoint | null> {
    const res = await this.pickPointDetailed(pluginName, options);
    return res.status === "point" ? res.point : null;
  }

  /** Hear takeover input on the live view (P2-04b). Returns the function that stops. */
  tapInput(tap: DeskInputTap): () => void {
    this.inputTaps.add(tap);
    return () => {
      this.inputTaps.delete(tap);
    };
  }

  /**
   * Snapshot the armed pick generation at live-view socket/bridge ingress so a
   * pick-intended click queued behind earlier inputs is still swallowed if a
   * racing native pick settles before `input()` runs (M9).
   */
  capturePickId(
    provider: string | undefined,
    action: DeskAction,
    deskId: string,
  ): number | null {
    for (const tap of this.inputTaps) {
      try {
        const id = tap.capturePickId?.(provider, action, deskId);
        if (id !== undefined && id !== null) return id;
      } catch {
        // Ignore tap failure at ingress.
      }
    }
    return null;
  }

  /** Whether a script is acting on the desk right now (P2-04a). */
  scriptActing(pluginName: string, deskId: string): boolean {
    return this.observer?.acting(pluginName, deskId) ?? false;
  }

  /**
   * A read-only look at a provider's screen for the recorder and the picker
   * (P2-04b): `find`, `screenshot`, `highlight` or `list_windows`. Like a
   * live-view frame it is not an action of a lease: it neither checks nor
   * raises the fence, takes no idempotency slot and starts no session. The
   * kill switch and remote control still hold, and an app scope reaches
   * only a provider that enforces it.
   */
  async inspect(
    pluginName: string,
    deskId: string,
    action: DeskAction,
    options: {
      timeoutMs: number;
      appScope?: DeskAppScope;
      signal?: AbortSignal;
      /**
       * When true (used ONLY for eager click-time `find` ownership probes),
       * dispatch synchronously using cached safety state so a non-activating
       * popup cannot dismiss itself during an async host-config refresh;
       * callers still perform full safety checks before emitting (MEDIUM-3).
       */
      eager?: boolean;
    },
  ): Promise<DeskActResult> {
    const refuse = (
      code: NonNullable<DeskActResult["error"]>["code"],
      message: string,
    ): DeskActResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: { code, message },
    });
    if (!INSPECT_ACTIONS.has(action.type)) {
      return refuse(
        "UNSUPPORTED_ON_DESK",
        `${action.type} is not a look at the screen`,
      );
    }
    if (this.stopped)
      return refuse("DESK_OFFLINE", "the desk plugin is stopping");
    const timeout = AbortSignal.timeout(options.timeoutMs);
    const opSignal = options.signal
      ? AbortSignal.any([timeout, options.signal, this.epoch.signal])
      : AbortSignal.any([timeout, this.epoch.signal]);
    if (this.localKill) {
      return refuse("KILL_SWITCH", "the kill switch was pressed");
    }
    if (opSignal.aborted) {
      return refuse("TIMEOUT", "the inspect request was cancelled");
    }
    if (!options.eager) {
      const refreshed = await new Promise<boolean>((resolve) => {
        const onAbort = () => resolve(false);
        opSignal.addEventListener("abort", onAbort, { once: true });
        this.refreshSafety().then(
          () => {
            opSignal.removeEventListener("abort", onAbort);
            resolve(!opSignal.aborted);
          },
          () => {
            opSignal.removeEventListener("abort", onAbort);
            resolve(false);
          },
        );
      });
      if (this.killSwitchEngaged) {
        return refuse("KILL_SWITCH", "the kill switch was pressed");
      }
      if (!refreshed || opSignal.aborted) {
        return refuse("TIMEOUT", "the inspect request timed out");
      }
    } else if (this.killSwitchEngaged) {
      return refuse("KILL_SWITCH", "the kill switch was pressed");
    }
    if (!this.consent) {
      return refuse(
        "LOCAL_CONSENT_OFF",
        "remote control is off on this machine",
      );
    }
    if (
      action.type === "screenshot" &&
      this.isCaptureSuppressed(pluginName, deskId)
    ) {
      return {
        ok: false,
        provenance: "UNTRUSTED",
        error: {
          code: "DESK_UNAVAILABLE",
          message: "capture is suppressed during a secret step",
          detail: { reason: "secret_capture_suppressed" },
        },
      };
    }
    const captureEpochBefore =
      action.type === "screenshot"
        ? this.captureEpochOf(pluginName, deskId)
        : undefined;
    const backend = this.backendOf(pluginName);
    if (!backend || !backend.actions.includes(action.type)) {
      return refuse(
        "UNSUPPORTED_ON_DESK",
        `desk provider '${pluginName}' cannot ${action.type}`,
      );
    }
    const call = attachCallMeta(action, {
      callerSignal: opSignal,
      ...(options.appScope ? { appScope: options.appScope } : {}),
    });
    try {
      const result = await this.runCancellable(backend, call, {
        deskId,
        signal: timeout,
        paths: {},
      });
      if (
        captureEpochBefore !== undefined &&
        (this.isCaptureSuppressed(pluginName, deskId) ||
          this.captureEpochOf(pluginName, deskId) !== captureEpochBefore)
      ) {
        return {
          ok: false,
          provenance: "UNTRUSTED",
          error: {
            code: "DESK_UNAVAILABLE",
            message: "capture was suppressed during a secret step",
            detail: { reason: "secret_capture_suppressed" },
          },
        };
      }
      return { ...result, provenance: "UNTRUSTED" };
    } catch (err) {
      return refuse(
        "DESK_OFFLINE",
        err instanceof Error ? err.message : "the desk did not answer",
      );
    }
  }

  /**
   * Listen to the person's own input on every provider that reports it
   * (S-16567). Returns the function that stops listening.
   */
  watchUserInput(
    listener: (provider: string, input: DeskUserInput) => void,
  ): () => void {
    this.inputListeners.add(listener);
    this.syncInputSubscriptions();
    return () => {
      this.inputListeners.delete(listener);
      this.syncInputSubscriptions();
    };
  }

  /**
   * Subscribe to the providers that report input while anyone listens, and
   * drop the subscriptions of providers that went away or were reloaded.
   * Called again on every safety tick, so a provider that registers during
   * a session is picked up.
   */
  syncInputSubscriptions(): void {
    const wanted = new Map<string, DeskBackend & DeskSafetyHooks>();
    if (this.inputListeners.size > 0 && !this.stopped) {
      for (const { pluginName } of this.entries()) {
        const backend = this.backendOf(pluginName) as
          (DeskBackend & DeskSafetyHooks) | undefined;
        if (backend && typeof backend.onUserInput === "function") {
          wanted.set(pluginName, backend);
        }
      }
    }
    for (const [name, subscription] of this.inputSubscriptions) {
      if (wanted.get(name) === subscription.backend) continue;
      this.inputSubscriptions.delete(name);
      try {
        subscription.stop();
      } catch {
        // The provider is gone; nothing left to stop.
      }
    }
    for (const [name, backend] of wanted) {
      if (this.inputSubscriptions.has(name)) continue;
      try {
        const stop = backend.onUserInput!((input) => {
          for (const listener of this.inputListeners) {
            try {
              listener(name, input);
            } catch {
              // One listener's failure must not hide the input from another.
            }
          }
        });
        this.inputSubscriptions.set(name, { backend, stop });
      } catch (err) {
        this.options.logger?.warn(
          `desk provider ${name} could not watch for the person's input: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  }

  releaseKillSwitch(): void {
    this.localKill = false;
  }

  /**
   * Whether the person turned remote control on (`desk.remote-control`),
   * read fresh from the agent config. The own-machine safety layer checks it
   * before it records anything for a remote request (BOFF-18646).
   */
  async remoteControlOn(): Promise<boolean> {
    await this.refreshSafety();
    return this.consent;
  }

  /** Cached value of `desk.remote-control` from the most recent refresh (H5). */
  get remoteControlCached(): boolean {
    return this.consent;
  }

  get killSwitchEngaged(): boolean {
    return this.localKill || this.killed;
  }

  /** The `desk.kill-switch` config key alone, as of the last refresh. */
  get configKillSwitch(): boolean {
    return this.killed;
  }

  private backendOf(pluginName: string): DeskBackend | undefined {
    const value = this.registry?.getProviderByName?.<unknown>(
      DESK_PROVIDER_TYPE,
      pluginName,
    );
    return isDeskBackend(value) ? value : undefined;
  }

  private visionProvider(): DeskVisionProvider | undefined {
    const registry = this.registry;
    if (!registry) return undefined;
    // Resolve ONLY the canonical `desk-vision` plugin name when the registry
    // supports named lookups; never accept arbitrary unknown plugin names.
    if (typeof registry.getProviderByName === "function") {
      const named = registry.getProviderByName<unknown>(
        DESK_VISION_PROVIDER_TYPE,
        DESK_VISION_PLUGIN_NAME,
      );
      return isDeskVisionProvider(named) ? named : undefined;
    }
    const fallback = registry.getProvider?.<unknown>(DESK_VISION_PROVIDER_TYPE);
    return isDeskVisionProvider(fallback) ? fallback : undefined;
  }

  private hasTerminalProvider(): boolean {
    const registry = this.registry;
    if (!registry) return false;
    try {
      const candidate =
        typeof registry.getProviderByName === "function"
          ? registry.getProviderByName<unknown>(
              DESK_TERMINAL_PROVIDER_TYPE,
              DESK_TERMINAL_PLUGIN_NAME,
            )
          : registry.getProvider?.<unknown>(DESK_TERMINAL_PROVIDER_TYPE);
      return (
        typeof candidate === "object" &&
        candidate !== null &&
        typeof (candidate as { act?: unknown }).act === "function" &&
        typeof (candidate as { capabilities?: unknown }).capabilities ===
          "function"
      );
    } catch {
      return false;
    }
  }

  private recordFailedVisionWrap(
    raw: DeskBackend,
    vision: DeskVisionProvider,
  ): void {
    let failed = this.failedVisionWraps.get(raw);
    if (!failed) {
      failed = new WeakSet<DeskVisionProvider>();
      this.failedVisionWraps.set(raw, failed);
    }
    failed.add(vision);
  }

  /**
   * Read-only, bounded list of active provider plugin names: each valid
   * registered `desk` provider, `"desk-vision"` whenever the vision wrapper is
   * eligible and not known-broken for a registered provider, and
   * `"desk-terminal"` when registered. Never creates, replaces, or aborts
   * wrappers and never throws on a faulty registry or provider getter.
   */
  providerNames(): string[] {
    const names: string[] = [];
    const seen = new Set<string>();
    const add = (name: unknown): void => {
      if (
        typeof name !== "string" ||
        name.length > MAX_RAW_PROVIDER_NAME_LENGTH
      ) {
        return;
      }
      const trimmed = name.trim();
      if (
        !trimmed ||
        !PROVIDER_NAME_RE.test(trimmed) ||
        seen.has(trimmed) ||
        names.length >= MAX_PROVIDER_ENTRIES
      ) {
        return;
      }
      seen.add(trimmed);
      names.push(trimmed);
    };
    let vision: DeskVisionProvider | undefined;
    try {
      vision = this.visionProvider();
    } catch {
      vision = undefined;
    }
    let rawList: unknown;
    try {
      rawList = this.registry?.listProvidersForType?.(DESK_PROVIDER_TYPE);
    } catch {
      rawList = undefined;
    }
    const entries = Array.isArray(rawList) ? rawList : [];
    let visionActive = false;
    const limit = Math.min(entries.length, MAX_PROVIDER_ENTRIES);
    for (let i = 0; i < limit; i += 1) {
      let pluginName: unknown;
      try {
        const desc = Object.getOwnPropertyDescriptor(entries, i);
        const entry: unknown =
          desc !== undefined && "value" in desc ? desc.value : undefined;
        if (typeof entry === "string") {
          pluginName = entry;
        } else if (typeof entry === "object" && entry !== null) {
          pluginName = readOwnData(
            entry as Record<string, unknown>,
            "pluginName",
          );
        }
      } catch {
        continue;
      }
      if (
        typeof pluginName !== "string" ||
        pluginName.length > MAX_RAW_PROVIDER_NAME_LENGTH
      ) {
        continue;
      }
      let raw: DeskBackend | undefined;
      try {
        raw = this.backendOf(pluginName);
      } catch {
        continue;
      }
      if (!raw) continue;
      add(pluginName);
      if (vision && !visionActive) {
        try {
          if (
            supportsVisionCaptureCheck(raw) &&
            !this.failedVisionWraps.get(raw)?.has(vision)
          ) {
            visionActive = true;
          }
        } catch {
          // Ignore faulty provider property reads during read-only enumeration.
        }
      }
    }
    if (visionActive) add(DESK_VISION_PLUGIN_NAME);
    if (this.hasTerminalProvider()) add(DESK_TERMINAL_PLUGIN_NAME);
    return names;
  }

  /**
   * Optional provider-level permissions and health diagnostics for v3
   * `desk.health`. Always bounded by `signal`, deduplicated per provider with
   * caller-isolated cancellation, and never throws.
   */
  async providerDiagnostics(
    pluginName: string,
    signal: AbortSignal,
  ): Promise<DeskProviderHealthExtras> {
    if (signal.aborted) return {};
    const existing = this.inFlightDiagnostics.get(pluginName);
    let probe: Promise<DeskProviderHealthExtras>;
    if (existing) {
      probe = existing;
    } else {
      // Give the shared probe its own timeout + safety signal so one caller's
      // cancellation cannot deprive another live caller or launch duplicates.
      const sharedSignal = AbortSignal.any([
        AbortSignal.timeout(DIAGNOSTICS_PROBE_TIMEOUT_MS),
        this.epoch.signal,
      ]);
      probe = this.runProviderDiagnostics(pluginName, sharedSignal).catch(
        () => ({}),
      );
      this.inFlightDiagnostics.set(pluginName, probe);
      void probe.then(() => {
        if (this.inFlightDiagnostics.get(pluginName) === probe) {
          this.inFlightDiagnostics.delete(pluginName);
        }
      });
    }
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<DeskProviderHealthExtras>((resolve) => {
      if (signal.aborted) {
        resolve({});
        return;
      }
      onAbort = () => resolve({});
      signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      return await Promise.race([probe, aborted]);
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

  private async runProviderDiagnostics(
    pluginName: string,
    signal: AbortSignal,
  ): Promise<DeskProviderHealthExtras> {
    let source: (DeskBackend & DeskProviderDiagnosticsSource) | undefined;
    try {
      source = this.backendOf(pluginName) as
        (DeskBackend & DeskProviderDiagnosticsSource) | undefined;
    } catch {
      return {};
    }
    if (!source || signal.aborted) return {};
    const settled = async (run: () => Promise<unknown>): Promise<unknown> => {
      let onAbort: (() => void) | undefined;
      const aborted = new Promise<undefined>((resolve) => {
        if (signal.aborted) {
          resolve(undefined);
          return;
        }
        onAbort = () => resolve(undefined);
        signal.addEventListener("abort", onAbort, { once: true });
      });
      try {
        if (signal.aborted || !this.consent || this.killSwitchEngaged) {
          return undefined;
        }
        let call: Promise<unknown>;
        try {
          call = Promise.resolve(run()).catch(() => undefined);
        } catch {
          return undefined;
        }
        return await Promise.race([call, aborted]);
      } finally {
        if (onAbort) signal.removeEventListener("abort", onAbort);
      }
    };
    let permissionsFn: ((signal?: AbortSignal) => Promise<unknown>) | undefined;
    let healthFn: ((signal?: AbortSignal) => Promise<unknown>) | undefined;
    try {
      if (typeof source.permissions === "function") {
        permissionsFn = source.permissions;
      }
    } catch {
      permissionsFn = undefined;
    }
    try {
      if (typeof source.health === "function") {
        healthFn = source.health;
      }
    } catch {
      healthFn = undefined;
    }
    const [rawPermissions, rawHealth] = await Promise.all([
      permissionsFn
        ? settled(() => permissionsFn.call(source, signal))
        : Promise.resolve(undefined),
      healthFn
        ? settled(() => healthFn.call(source, signal))
        : Promise.resolve(undefined),
    ]);
    const healthRecord =
      typeof rawHealth === "object" &&
      rawHealth !== null &&
      !Array.isArray(rawHealth)
        ? (rawHealth as Record<string, unknown>)
        : undefined;
    const fromHealthPerms = sanitizePermissionMap(
      readOwnData(healthRecord, "permissions"),
    );
    const fromDirectPerms = sanitizePermissionMap(rawPermissions);
    const mergedPermissions = mergePermissionMaps(
      fromHealthPerms,
      fromDirectPerms,
    );
    const missingSet = new Set<string>(
      sanitizeMissingPermissions(
        readOwnData(healthRecord, "missingPermissions"),
      ),
    );
    if (mergedPermissions) {
      for (const [key, granted] of Object.entries(mergedPermissions)) {
        if (!granted && missingSet.size < MAX_MISSING_PERMISSIONS) {
          missingSet.add(key);
        }
      }
      // Reconcile contradictions fail-closed: a key reported missing cannot
      // also be advertised as granted.
      for (const key of missingSet) {
        if (Object.hasOwn(mergedPermissions, key)) {
          mergedPermissions[key] = false;
        }
      }
    }
    const screenSize = sanitizeScreenSize(
      readOwnData(healthRecord, "screenSize"),
    );
    return {
      ...(mergedPermissions ? { permissions: mergedPermissions } : {}),
      ...(missingSet.size > 0 ? { missingPermissions: [...missingSet] } : {}),
      ...(screenSize ? { screenSize } : {}),
    };
  }

  /**
   * The backend routed inside the desk guard: wrapped once per provider with
   * `@vibecontrols/vibe-plugin-desk-vision` when that plugin is installed and
   * loaded, else the raw provider unchanged.
   */
  private activeBackendOf(pluginName: string): DeskBackend | undefined {
    const raw = this.backendOf(pluginName);
    if (!raw) {
      this.dropWrappedBackend(pluginName);
      return undefined;
    }
    const vision = this.visionProvider();
    if (!vision) {
      this.dropWrappedBackend(pluginName);
      return raw;
    }
    // Keep v2-only providers without a masked-capture contract completely
    // unwrapped so Steward desks stay byte-identical even if desk-vision is
    // installed on the same machine.
    if (
      !supportsVisionCaptureCheck(raw) &&
      typeof raw.capabilities !== "function"
    ) {
      this.dropWrappedBackend(pluginName);
      return raw;
    }
    const cached = this.wrappedBackends.get(pluginName);
    if (cached && cached.raw === raw && cached.vision === vision) {
      return cached.wrapped;
    }
    this.dropWrappedBackend(pluginName);
    const controller = new AbortController();
    try {
      const wrapped = wrapWithVision(raw, vision, {
        topLevelScreenshots: this.topLevelScreenshots,
        wrapperSignal: controller.signal,
        leaseGeneration: (deskId) => this.leaseGenerationOf(pluginName, deskId),
        isWrapperCurrent: () => {
          const current =
            this.backendOf(pluginName) === raw &&
            this.visionProvider() === vision;
          if (!current) this.dropWrappedBackend(pluginName);
          return current;
        },
        recheckAdmission: async (ctx) => {
          await this.refreshSafety();
          if (this.killSwitchEngaged) return "the kill switch was pressed";
          if (!this.consent) return "remote control is off on this machine";
          const fn = (ctx as { [ADMIT_TAG]?: () => string | null })[ADMIT_TAG];
          return fn?.() ?? null;
        },
        ...(this.options.checkDecodedPixels
          ? { checkDecodedPixels: this.options.checkDecodedPixels }
          : {}),
      });
      if (!isDeskBackend(wrapped)) {
        controller.abort();
        this.recordFailedVisionWrap(raw, vision);
        this.options.logger?.warn(
          `desk-vision returned an invalid backend for '${pluginName}'; using raw provider`,
        );
        return raw;
      }
      this.failedVisionWraps.get(raw)?.delete(vision);
      this.wrappedBackends.set(pluginName, {
        raw,
        vision,
        wrapped,
        controller,
      });
      this.bumpWrapperGeneration(pluginName);
      return wrapped;
    } catch (err) {
      controller.abort();
      this.recordFailedVisionWrap(raw, vision);
      this.options.logger?.warn(
        `desk-vision could not wrap '${pluginName}': ${err instanceof Error ? err.message : String(err)}`,
      );
      return raw;
    }
  }

  /** Every registered desk provider, with what it can do. */
  listProviders(): DeskProviderInfo[] {
    return this.entries().map(({ pluginName, isDefault }) => {
      const raw = this.backendOf(pluginName);
      const active = this.activeBackendOf(pluginName);
      return raw && active
        ? {
            pluginName,
            isDefault,
            kind: active.kind,
            actions: [...active.actions],
            ...(typeof raw.capabilities === "function" || active !== raw
              ? { capabilities: this.capabilitiesOf(pluginName) ?? undefined }
              : {}),
          }
        : { pluginName, isDefault, actions: [] };
    });
  }

  /**
   * The provider a request goes to: the named one, else the configured
   * default, else the registry's elected default, else the only provider.
   */
  async resolveProviderName(requested?: string): Promise<string> {
    const entries = this.entries();
    const has = (name: string) => entries.some((e) => e.pluginName === name);
    const explicit = requested?.trim();
    if (explicit) {
      if (!has(explicit)) {
        throw new DeskManagerError(
          "NO_PROVIDER",
          `desk provider '${explicit}' is not registered`,
        );
      }
      return explicit;
    }
    const configured = (
      await this.host?.getConfig?.(DESK_CONFIG.defaultProvider)
    )?.trim();
    if (configured && has(configured)) return configured;
    const elected = entries.find((e) => e.isDefault);
    if (elected) return elected.pluginName;
    if (entries.length === 1) return entries[0]!.pluginName;
    throw new DeskManagerError(
      "NO_PROVIDER",
      entries.length === 0
        ? "no desk provider is installed"
        : "several desk providers are installed; name one or set desk.default-provider",
    );
  }

  private async refreshSafety(): Promise<void> {
    const readRaw = async (key: string): Promise<string | undefined> => {
      const value = (await this.host?.getConfig?.(key))?.trim();
      return value && value.length > 0 ? value : undefined;
    };
    const read = async (key: string) =>
      ((await readRaw(key)) ?? "").toLowerCase();
    this.consent = ON.has(await read(DESK_CONFIG.remoteControl));
    this.killed = ON.has(await read(DESK_CONFIG.killSwitch));
    this.shell = !OFF.has(await read(DESK_CONFIG.allowShell));
    const allowRaw = await readRaw(DESK_CONFIG.localVaultAllow);
    const vaultAgentAddr = await readRaw(DESK_CONFIG.localVaultAgentAddr);
    const cyberarkCliPath = await readRaw(
      DESK_CONFIG.localVaultCyberarkCliPath,
    );
    const conjurUrl = await readRaw(DESK_CONFIG.localVaultConjurUrl);
    const conjurAccount = await readRaw(DESK_CONFIG.localVaultConjurAccount);
    const conjurIdentityFile = await readRaw(
      DESK_CONFIG.localVaultConjurIdentityFile,
    );
    const conjurTokenFile = await readRaw(
      DESK_CONFIG.localVaultConjurTokenFile,
    );
    const conjurCaFile = await readRaw(DESK_CONFIG.localVaultConjurCaFile);
    const windowsTargetPrefix = await readRaw(
      DESK_CONFIG.localVaultWindowsPrefix,
    );
    const allowPrefixes = allowRaw
      ? parseLocalVaultAllowList(allowRaw).map((r) => {
          const parts = [`${r.kind}:${r.prefix}`];
          if (r.allowedOrigin !== undefined) {
            parts.push(`origin=${r.allowedOrigin}`);
          }
          if (r.allowedApp !== undefined) {
            parts.push(`app=${r.allowedApp}`);
          }
          return parts.join("|");
        })
      : undefined;
    const nextCfg: LocalVaultConfig = {
      ...(allowPrefixes !== undefined ? { allowPrefixes } : {}),
      ...(vaultAgentAddr !== undefined ? { vaultAgentAddr } : {}),
      ...(cyberarkCliPath !== undefined ? { cyberarkCliPath } : {}),
      ...(conjurUrl !== undefined ? { conjurUrl } : {}),
      ...(conjurAccount !== undefined ? { conjurAccount } : {}),
      ...(conjurIdentityFile !== undefined ? { conjurIdentityFile } : {}),
      ...(conjurTokenFile !== undefined ? { conjurTokenFile } : {}),
      ...(conjurCaFile !== undefined ? { conjurCaFile } : {}),
      ...(windowsTargetPrefix !== undefined ? { windowsTargetPrefix } : {}),
    };
    const fingerprint = JSON.stringify(nextCfg);
    if (fingerprint !== this.localVaultPolicyFingerprint) {
      this.localVaultPolicyFingerprint = fingerprint;
      this.localVaultPolicyRev += 1;
    }
    this.localVaultCfg = nextCfg;
  }

  /** Machine-owner local vault settings read from agent config (P5-09b). */
  localVaultConfig(): LocalVaultConfig {
    return this.localVaultCfg;
  }

  /** Monotonic revision of the machine-owner local vault policy (P5-06). */
  localVaultPolicyVersion(): number {
    return this.localVaultPolicyRev;
  }

  /** Refresh local vault settings from agent config (for live capability checks). */
  async refreshLocalVaultConfig(): Promise<LocalVaultConfig> {
    await this.refreshSafety();
    return this.localVaultCfg;
  }

  /** False when the person switched shell steps off for this machine. */
  get shellSetting(): boolean {
    return this.shell;
  }

  private guardFor(pluginName: string): DeskGuard {
    const existing = this.guards.get(pluginName);
    if (existing) return existing;
    const folder = this.folder;
    if (!folder)
      throw new DeskManagerError("NOT_READY", "desk manager is not started");

    const live = (): DeskBackend | undefined =>
      this.activeBackendOf(pluginName);
    const indirection: DeskBackend = {
      get kind() {
        return live()?.kind ?? pluginName;
      },
      get actions() {
        return live()?.actions ?? [];
      },
      // Undefined for a version 2 provider, which the guard then routes as one.
      get capabilities() {
        const backend = live();
        return typeof backend?.capabilities === "function"
          ? () => backend.capabilities!()
          : undefined;
      },
      act: (action, context): Promise<DeskBackendResult> => {
        const backend = live();
        if (!backend)
          return Promise.reject(
            new Error(`desk provider '${pluginName}' is gone`),
          );
        return this.runCancellable(backend, action, context);
      },
    };
    const guard = createDeskGuard(indirection, {
      workspaceFolder: folder,
      consentGranted: () => this.consent,
      killSwitchEngaged: () => this.killSwitchEngaged,
      subjectApproved: () => this.runTerms?.approved() ?? false,
      allowShell: () => this.runTerms?.allowShell ?? false,
      sessionCheck: () => {
        const error = this.runTerms?.refuse() ?? null;
        return error ? { usable: false, reason: error.code } : { usable: true };
      },
      capabilities: () => {
        if (!this.runTerms) throw new Error("no run is being decided");
        return this.runTerms.capabilities;
      },
    });
    this.guards.set(pluginName, guard);
    return guard;
  }

  /**
   * Run the backend with the kill switch and the caller's signal wired in.
   * Resolves as soon as either fires, even if the backend ignores its signal.
   */
  private runCancellable(
    backend: DeskBackend,
    action: DeskAction,
    context: Parameters<DeskBackend["act"]>[1],
  ): Promise<DeskBackendResult> {
    const meta = (action as TaggedDeskAction)[CALL_META_TAG];
    const cleanAction: TaggedDeskAction = { ...action };
    delete cleanAction[CALL_META_TAG];
    const epoch = meta?.epoch ?? this.epoch.signal;
    const caller = meta?.callerSignal;
    const fenceSignal = meta?.standaloneFenceSignal;
    const appScope = meta?.appScope;
    const expectedWindow = meta?.expectedWindow ?? context.expectedWindow;
    const admit = meta?.admit;
    const signals = [
      context.signal,
      epoch,
      ...(caller ? [caller] : []),
      ...(fenceSignal ? [fenceSignal] : []),
    ];
    const signal = AbortSignal.any(signals);
    if (epoch.aborted || this.killSwitchEngaged) {
      return Promise.resolve(killed());
    }
    const refusedBy = admit?.();
    if (refusedBy) {
      return Promise.resolve({
        ok: false,
        error: { code: "LOCAL_CONSENT_OFF", message: refusedBy },
      });
    }
    if (fenceSignal?.aborted) {
      return Promise.resolve({
        ok: false,
        error: {
          code: "STALE_FENCING_TOKEN",
          message: "fencing token was fenced out before the action ran",
        },
      });
    }
    // Cancelled before it got here (its session ended while the guard
    // checked it): the provider never sees it.
    if (caller?.aborted) {
      return Promise.resolve({
        ok: false,
        error: { code: "TIMEOUT", message: "the request was cancelled" },
      });
    }
    // The provider may have been reloaded since the safety layer checked
    // it: a scope must never reach a backend that would ignore it.
    if (
      appScope &&
      (backend as DeskBackend & DeskSafetyHooks).enforcesAppScope !== true
    ) {
      return Promise.resolve({
        ok: false,
        error: {
          code: "DESK_OFFLINE",
          message:
            "the desk provider changed and cannot hold the app allow list; try again",
        },
      });
    }
    // Pin the exact backend instance and synchronously re-verify atomic
    // `expectedWindow` enforcement right before dispatch (H5 / H6).
    if (meta?.pinnedBackend && backend !== meta.pinnedBackend) {
      return Promise.resolve({
        ok: false,
        error: {
          code: "DESK_OFFLINE",
          message:
            "the desk provider changed during secret typing; refusing action",
        },
      });
    }
    if (
      meta?.requireAtomicExpectedWindow === true &&
      (cleanAction.type !== "type" || cleanAction.expectedWindow === undefined)
    ) {
      return Promise.resolve({
        ok: false,
        error: {
          code: "UNSUPPORTED_ON_DESK",
          message:
            "atomic expectedWindow binding was missing on type action; refusing",
        },
      });
    }
    if (
      cleanAction.type === "type" &&
      (cleanAction.expectedWindow !== undefined ||
        meta?.requireAtomicExpectedWindow === true)
    ) {
      let liveCaps: DeskProviderCapabilities | undefined;
      try {
        liveCaps = backend.capabilities?.();
      } catch {
        liveCaps = undefined;
      }
      const desc = liveCaps
        ? Object.getOwnPropertyDescriptor(liveCaps, "enforcesExpectedWindow")
        : undefined;
      if (!desc || !("value" in desc) || desc.value !== true) {
        return Promise.resolve({
          ok: false,
          error: {
            code: "UNSUPPORTED_ON_DESK",
            message:
              "the desk provider changed and cannot enforce expectedWindow on type",
          },
        });
      }
    }
    let onAbort: (() => void) | undefined;
    const cancelled = new Promise<DeskBackendResult>((resolve) => {
      onAbort = () =>
        resolve(
          epoch.aborted
            ? killed()
            : fenceSignal?.aborted
              ? {
                  ok: false,
                  error: {
                    code: "STALE_FENCING_TOKEN",
                    message: "fencing token was fenced out during the action",
                  },
                }
              : {
                  ok: false,
                  error: {
                    code: "TIMEOUT",
                    message: "the request was cancelled",
                  },
                },
        );
      epoch.addEventListener("abort", onAbort, { once: true });
      caller?.addEventListener("abort", onAbort, { once: true });
      fenceSignal?.addEventListener("abort", onAbort, { once: true });
    });
    // A provider that does not know `appScope` ignores the extra field; the
    // safety layer only sends it to providers that declare support.
    const scoped: Parameters<DeskBackend["act"]>[1] &
      DeskAppScopedContext & { [ADMIT_TAG]?: () => string | null } = {
      ...context,
      signal,
      ...(appScope ? { appScope } : {}),
      ...(expectedWindow ? { expectedWindow } : {}),
      ...(admit ? { [ADMIT_TAG]: admit } : {}),
    };
    // Tagged with the scope, lease, and wrapper generation it ran under, so
    // the guard's stored copy (`withinScope`) cannot replay across them.
    const signature = scopeSignature(
      cleanAction,
      appScope,
      meta?.leaseGeneration ?? "",
      meta?.wrapperGeneration ?? 0,
    );
    if (cleanAction.type === "screenshot") {
      this.topLevelScreenshots.add(cleanAction);
    }
    const call = dispatch(backend, cleanAction, scoped);
    meta?.tracker?.(
      call.then(
        () => undefined,
        () => undefined,
      ),
    );
    return Promise.race([
      call
        // A provider that throws is answered here, as the guard would answer it,
        // so the stored failure (and its diagnostic text) carries the tag too.
        .catch((err: unknown): DeskBackendResult => ({
          ok: false,
          error: {
            code: "DESK_OFFLINE",
            message: err instanceof Error ? err.message : "desk backend failed",
          },
        }))
        .then((result) => ({ ...result, [SCOPE_TAG]: signature })),
      cancelled,
    ]).finally(() => {
      if (onAbort) {
        epoch.removeEventListener("abort", onAbort);
        caller?.removeEventListener("abort", onAbort);
        fenceSignal?.removeEventListener("abort", onAbort);
      }
    });
  }

  private preActRefusal(
    request: DeskActRequest,
    admit: (() => string | null) | undefined,
    signal: AbortSignal | undefined,
  ): DeskActResult | null {
    if (this.killSwitchEngaged) {
      return deskResultFor(
        {
          ok: false,
          provenance: "UNTRUSTED",
          error: { code: "KILL_SWITCH", message: "the kill switch is engaged" },
        },
        request.deskContractVersion,
      );
    }
    if (!this.consent) {
      return deskResultFor(
        {
          ok: false,
          provenance: "UNTRUSTED",
          error: {
            code: "LOCAL_CONSENT_OFF",
            message: "remote control is off on this machine",
          },
        },
        request.deskContractVersion,
      );
    }
    const refusedBy = admit?.();
    if (refusedBy) {
      return deskResultFor(
        {
          ok: false,
          provenance: "UNTRUSTED",
          error: { code: "LOCAL_CONSENT_OFF", message: refusedBy },
        },
        request.deskContractVersion,
      );
    }
    if (signal?.aborted) {
      return deskResultFor(
        {
          ok: false,
          provenance: "UNTRUSTED",
          error: { code: "TIMEOUT", message: "the request was cancelled" },
        },
        request.deskContractVersion,
      );
    }
    return null;
  }

  /** Run one action on a desk. Never throws for desk-level failures. */
  async act(
    request: DeskActRequest,
    provider?: string,
    options: {
      signal?: AbortSignal;
      appScope?: DeskAppScope;
      /** Called right before the provider runs; a message refuses the call. */
      admit?: () => string | null;
    } = {},
  ): Promise<DeskActResult> {
    if (this.stopped) {
      return {
        ok: false,
        provenance: "UNTRUSTED",
        error: { code: "DESK_OFFLINE", message: "the desk plugin is stopping" },
      };
    }
    // One action object per call: the per-call metadata below is attached to
    // it via a private symbol, so a caller that reuses an action object never
    // hands one call's scope, signal or admission to another (BOFF-18393), and
    // shallow clones inside `createDeskGuard` preserve the metadata.
    const callMeta: CallMeta = {
      // Taken before any await, so a kill pressed from here on aborts the call.
      epoch: this.epoch.signal,
      ...(options.signal ? { callerSignal: options.signal } : {}),
      ...(options.appScope ? { appScope: options.appScope } : {}),
      ...(options.admit ? { admit: options.admit } : {}),
    };
    const call: DeskActRequest = {
      ...request,
      action: attachCallMeta(request.action, callMeta),
    };
    const pluginName = await this.resolveProviderName(provider);
    await this.refreshSafety();
    // A single action never lands in the middle of a running script.
    if (this.observer?.acting(pluginName, request.deskId)) {
      this.host?.audit?.emit("desk.act", {
        provider: pluginName,
        deskId: request.deskId,
        action: request.action.type,
        ok: false,
        error: "DESK_UNAVAILABLE",
        reason: "script-running",
      });
      return deskResultFor(
        {
          ok: false,
          provenance: "UNTRUSTED",
          error: {
            code: "DESK_UNAVAILABLE",
            message: "a script is running on this desk",
          },
        },
        request.deskContractVersion,
      );
    }
    if (
      request.action.type === "screenshot" &&
      this.isCaptureSuppressed(pluginName, request.deskId)
    ) {
      this.host?.audit?.emit("desk.act", {
        provider: pluginName,
        deskId: request.deskId,
        action: request.action.type,
        ok: false,
        error: "DESK_UNAVAILABLE",
        reason: "secret_capture_suppressed",
      });
      return deskResultFor(
        {
          ok: false,
          provenance: "UNTRUSTED",
          error: {
            code: "DESK_UNAVAILABLE",
            message: "capture is suppressed during a secret step",
            detail: { reason: "secret_capture_suppressed" },
          },
        },
        request.deskContractVersion,
      );
    }

    // Check kill switch, remote control, admission, and cancellation BEFORE
    // advancing the fence so a refused or cancelled request can never fence
    // out or cancel live work.
    const preWaitRefusal = this.preActRefusal(
      request,
      options.admit,
      options.signal,
    );
    if (preWaitRefusal) {
      this.host?.audit?.emit("desk.act", {
        provider: pluginName,
        deskId: request.deskId,
        action: request.action.type,
        ok: false,
        error: preWaitRefusal.error?.code,
      });
      return preWaitRefusal;
    }

    const guard = this.guardFor(pluginName);
    const parsedToken = parseFencingToken(request.fencingToken);
    const preFlightFence = guard.fenceOf(request.deskId);
    if (
      parsedToken !== null &&
      preFlightFence !== null &&
      parsedToken > preFlightFence
    ) {
      // A strictly higher fencing token from an admitted caller advances the
      // lease immediately (before waiting on any older in-flight same-key
      // call): abort any older standalone action on this desk and partition
      // vision refs.
      guard.raiseFence(request.deskId, parsedToken);
      this.syncFenceAdvance(pluginName, request.deskId, preFlightFence);
    }

    // Deduplicate concurrent standalone calls sharing (provider, deskId,
    // idempotencyKey) so retries cannot execute twice while a slow vision
    // action is still in flight. Reserve the key synchronously right after the
    // wait loop with no intervening await so two callers can never race.
    const flightKey = request.idempotencyKey
      ? `${pluginName}\0${request.deskId}\0${request.idempotencyKey}`
      : null;
    while (flightKey && this.inFlightActs.has(flightKey)) {
      await this.inFlightActs.get(flightKey);
    }
    let doneFlight: (() => void) | undefined;
    if (flightKey) {
      this.inFlightActs.set(
        flightKey,
        new Promise<void>((resolve) => {
          doneFlight = resolve;
        }),
      );
    }

    let leaseGen: string;
    let wrapperGen: number;
    let guarded: DeskActResult;
    try {
      // Enforce current kill switch, remote control, admission, and
      // cancellation BEFORE guard.act so an idempotent replay can never return
      // cached observations (such as OCR text) after a stop or consent withdrawal.
      await this.refreshSafety();
      const early = this.preActRefusal(request, options.admit, options.signal);
      if (early) {
        this.host?.audit?.emit("desk.act", {
          provider: pluginName,
          deskId: request.deskId,
          action: request.action.type,
          ok: false,
          error: early.error?.code,
        });
        return early;
      }
      if (
        request.action.type === "screenshot" &&
        this.isCaptureSuppressed(pluginName, request.deskId)
      ) {
        this.host?.audit?.emit("desk.act", {
          provider: pluginName,
          deskId: request.deskId,
          action: request.action.type,
          ok: false,
          error: "DESK_UNAVAILABLE",
          reason: "secret_capture_suppressed",
        });
        return deskResultFor(
          {
            ok: false,
            provenance: "UNTRUSTED",
            error: {
              code: "DESK_UNAVAILABLE",
              message: "capture is suppressed during a secret step",
              detail: { reason: "secret_capture_suppressed" },
            },
          },
          request.deskContractVersion,
        );
      }
      const captureEpochBefore =
        request.action.type === "screenshot"
          ? this.captureEpochOf(pluginName, request.deskId)
          : undefined;

      const currentFence = guard.fenceOf(request.deskId);
      if (
        parsedToken !== null &&
        currentFence !== null &&
        parsedToken > currentFence
      ) {
        guard.raiseFence(request.deskId, parsedToken);
        this.syncFenceAdvance(pluginName, request.deskId, currentFence);
      }
      // Refresh active wrapper first so wrapperGen reflects any reload/unload.
      this.activeBackendOf(pluginName);
      leaseGen = this.leaseGenerationOf(pluginName, request.deskId);
      wrapperGen = this.wrapperGenerationOf(pluginName);
      callMeta.leaseGeneration = leaseGen;
      callMeta.wrapperGeneration = wrapperGen;
      callMeta.standaloneFenceSignal = this.deskFenceSignal(
        pluginName,
        request.deskId,
      );
      guarded = await guard.act(call);
      if (
        captureEpochBefore !== undefined &&
        (this.isCaptureSuppressed(pluginName, request.deskId) ||
          this.captureEpochOf(pluginName, request.deskId) !==
            captureEpochBefore)
      ) {
        this.host?.audit?.emit("desk.act", {
          provider: pluginName,
          deskId: request.deskId,
          action: request.action.type,
          ok: false,
          error: "DESK_UNAVAILABLE",
          reason: "secret_capture_suppressed",
        });
        return deskResultFor(
          {
            ok: false,
            provenance: "UNTRUSTED",
            error: {
              code: "DESK_UNAVAILABLE",
              message: "capture was suppressed during a secret step",
              detail: { reason: "secret_capture_suppressed" },
            },
          },
          request.deskContractVersion,
        );
      }
    } finally {
      if (flightKey) this.inFlightActs.delete(flightKey);
      doneFlight?.();
    }
    const inScope = this.withinScope(
      guarded,
      call.action,
      options.appScope,
      leaseGen,
      wrapperGen,
    );
    const result = inScope ?? scopeChanged();
    // Audit the decision, never the payload: no typed text, file content,
    // command or screenshot leaves through the audit log.
    this.host?.audit?.emit("desk.act", {
      provider: pluginName,
      deskId: request.deskId,
      action: request.action.type,
      ok: result.ok,
      ...(result.error ? { error: result.error.code } : {}),
      ...(inScope ? {} : { reason: "app-scope-changed" }),
    });
    return result;
  }

  /**
   * The guard's answer for a request under `appScope`, without the scope tag
   * (BOFF-18393). The guard replays a stored result for a repeated
   * idempotency key, after its fencing checks and without asking the
   * provider; that result can hold content (a screenshot, a snapshot) from
   * apps the current scope does not allow. A result the provider made under
   * another scope is refused instead of replayed. The tag lives on the stored
   * result itself, so the two are checked and evicted together. Null when
   * the result was made under another scope.
   */
  private withinScope(
    result: DeskActResult,
    action: DeskAction,
    appScope: DeskAppScope | undefined,
    leaseGeneration: string,
    wrapperGeneration: number,
  ): DeskActResult | null {
    const tagged = result as DeskActResult & { [SCOPE_TAG]?: string };
    const made = tagged[SCOPE_TAG];
    if (made === undefined) return result;
    if (
      made !==
      scopeSignature(action, appScope, leaseGeneration, wrapperGeneration)
    ) {
      return null;
    }
    const plain: DeskActResult & { [SCOPE_TAG]?: string } = { ...tagged };
    delete plain[SCOPE_TAG];
    return plain;
  }

  /**
   * The highest fencing token the provider has seen for a desk, or null
   * before its first action. The live-view stream uses it to notice that the
   * lease it was opened for has been fenced out.
   */
  async fenceOf(deskId: string, provider?: string): Promise<bigint | null> {
    const pluginName = await this.resolveProviderName(provider);
    return this.guardFor(pluginName).fenceOf(deskId);
  }

  /**
   * One screen frame for the live-view stream (BOFF-16552).
   *
   * The same safety rules as an action apply (remote control on, kill switch
   * off, a token that is not below the desk's fence), but a frame is not an
   * action: it neither raises the fence (watching never moves the lease) nor
   * takes an idempotency slot (frames would push the Steward's own entries
   * out), and it is not audited one by one (the stream audits a summary when
   * it closes). The image itself is never audited or logged.
   *
   * `fencingToken` null is the bridge stream's view (S-16552a): the server
   * bound the viewer to a live lease before it asked for the stream, and a
   * frame raises nothing, so no token is checked against the fence.
   */
  async capture(
    deskId: string,
    fencingToken: string | null,
    options: { provider?: string; timeoutMs: number; appScope?: DeskAppScope },
  ): Promise<DeskActResult> {
    const refuse = (
      code: NonNullable<DeskActResult["error"]>["code"],
      message: string,
    ): DeskActResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: { code, message },
    });
    if (this.stopped)
      return refuse("DESK_OFFLINE", "the desk plugin is stopping");
    const pluginName = await this.resolveProviderName(options.provider);
    await this.refreshSafety();
    if (this.killSwitchEngaged) {
      return refuse("KILL_SWITCH", "the kill switch was pressed");
    }
    if (!this.consent) {
      return refuse(
        "LOCAL_CONSENT_OFF",
        "remote control is off on this machine",
      );
    }
    const fence = this.guardFor(pluginName).fenceOf(deskId);
    if (
      fencingToken !== null &&
      fence !== null &&
      BigInt(fencingToken) < fence
    ) {
      return refuse(
        "STALE_FENCING_TOKEN",
        `fencing token ${fencingToken} is below the desk's fence`,
      );
    }
    if (this.isCaptureSuppressed(pluginName, deskId)) {
      return {
        ok: false,
        provenance: "UNTRUSTED",
        error: {
          code: "DESK_UNAVAILABLE",
          message: "capture is suppressed during a secret step",
          detail: { reason: "secret_capture_suppressed" },
        },
      };
    }
    const captureEpochBefore = this.captureEpochOf(pluginName, deskId);
    const backend = this.backendOf(pluginName);
    if (!backend || !backend.actions.includes("screenshot")) {
      return refuse(
        "DESK_OFFLINE",
        `desk provider '${pluginName}' cannot take screenshots`,
      );
    }
    const timeout = AbortSignal.timeout(options.timeoutMs);
    // Registered as the caller's signal so a backend that ignores its signal
    // is still answered TIMEOUT when the frame budget runs out.
    const action = attachCallMeta(
      { type: "screenshot" },
      {
        callerSignal: timeout,
        // The bridge view of an own machine shows only the session's apps.
        ...(options.appScope ? { appScope: options.appScope } : {}),
      },
    );
    try {
      const result = await this.runCancellable(backend, action, {
        deskId,
        signal: timeout,
        paths: {},
      });
      if (
        this.isCaptureSuppressed(pluginName, deskId) ||
        this.captureEpochOf(pluginName, deskId) !== captureEpochBefore
      ) {
        return {
          ok: false,
          provenance: "UNTRUSTED",
          error: {
            code: "DESK_UNAVAILABLE",
            message: "capture was suppressed during a secret step",
            detail: { reason: "secret_capture_suppressed" },
          },
        };
      }
      // The fence may have moved while the screenshot was taken (a takeover):
      // the image may then show what happened after this lease ended.
      const after = this.guardFor(pluginName).fenceOf(deskId);
      if (
        fencingToken !== null &&
        after !== null &&
        BigInt(fencingToken) < after
      ) {
        return refuse(
          "STALE_FENCING_TOKEN",
          `fencing token ${fencingToken} was fenced out during the capture`,
        );
      }
      return version2Result(result);
    } catch (err) {
      return refuse(
        "DESK_OFFLINE",
        err instanceof Error ? err.message : "the screenshot failed",
      );
    }
  }

  /**
   * One input action from a takeover on the live-view stream (BOFF-16552).
   *
   * The safety rules of an action apply (remote control on, kill switch off,
   * a token that is not below the desk's fence, an action the provider
   * supports, a timeout), and the token becomes the desk's fence, so a
   * takeover fences the Steward out exactly as an action would. Two things
   * differ from `act`, on purpose:
   *
   * - It is not audited one by one. A `desk.act` event per keystroke would
   *   record the count and timing of everything the person typed, a password
   *   included. The stream audits a summary (with an input count) when it
   *   closes.
   * - It takes no idempotency slot. Stream input is never retried, and one
   *   slot per keystroke would push the Steward's own entries out.
   *
   * Only pointer, scroll and keyboard actions are accepted: they touch no
   * file, so the workspace-folder confinement of `act` does not apply.
   */
  async input(
    deskId: string,
    fencingToken: string,
    action: DeskAction,
    options: {
      provider?: string;
      timeoutMs: number;
      signal?: AbortSignal;
      appScope?: DeskAppScope;
      /** Checked synchronously after async preflight and right before dispatch. */
      admit?: () => string | null;
      /**
       * Pick generation captured at socket/bridge ingress before queueing:
       * a number binds the click strictly to that pick (and still swallows it
       * if that pick already settled); `"none"` marks an ordinary click that
       * arrived before any pick was armed and must not be claimed by a later
       * pick (M9 / Finding #4).
       */
      armedPickId?: number | "none" | null;
    },
  ): Promise<DeskActResult> {
    const refuse = (
      code: NonNullable<DeskActResult["error"]>["code"],
      message: string,
    ): DeskActResult => ({
      ok: false,
      provenance: "UNTRUSTED",
      error: { code, message },
    });
    if (!STREAM_INPUT_ACTIONS.has(action.type)) {
      return refuse(
        "DESK_OFFLINE",
        `${action.type} is not a live-view input action`,
      );
    }
    if (this.stopped)
      return refuse("DESK_OFFLINE", "the desk plugin is stopping");
    if (options.signal?.aborted) {
      return refuse("TIMEOUT", "the input request was cancelled");
    }
    // Capture any armed pick generation at receipt (or preserve one already
    // captured at WebSocket/bridge ingress before queueing, M9 / Finding #4).
    const skipPickIntercept = options.armedPickId === "none";
    const preCapturedPickId =
      typeof options.armedPickId === "number" ? options.armedPickId : null;
    const armedPickIds = new Map<DeskInputTap, number | null>();
    if (!skipPickIntercept) {
      for (const tap of this.inputTaps) {
        try {
          const id =
            preCapturedPickId ??
            tap.capturePickId?.(options.provider, action, deskId);
          if (id !== undefined && id !== null) armedPickIds.set(tap, id);
        } catch {
          // Ignore tap failure at capture time.
        }
      }
    }
    const pluginName = await this.resolveProviderName(options.provider);
    await this.refreshSafety();
    if (options.signal?.aborted) {
      return refuse("TIMEOUT", "the input request was cancelled");
    }
    if (this.killSwitchEngaged) {
      return refuse("KILL_SWITCH", "the kill switch was pressed");
    }
    if (!this.consent) {
      return refuse(
        "LOCAL_CONSENT_OFF",
        "remote control is off on this machine",
      );
    }
    const refusedBy = options.admit?.();
    if (refusedBy) {
      return refuse("LOCAL_CONSENT_OFF", refusedBy);
    }
    const guard = this.guardFor(pluginName);
    const fence = guard.fenceOf(deskId);
    if (fence !== null && BigInt(fencingToken) < fence) {
      return refuse(
        "STALE_FENCING_TOKEN",
        `fencing token ${fencingToken} is below the desk's fence`,
      );
    }
    const backend = this.backendOf(pluginName);
    if (!backend || !backend.actions.includes(action.type)) {
      return refuse(
        "DESK_OFFLINE",
        `desk provider '${pluginName}' cannot ${action.type}`,
      );
    }
    // The takeover's token is the desk's fence from now on.
    const beforeFence = guard.fenceOf(deskId);
    guard.raiseFence(deskId, fencingToken);
    this.syncFenceAdvance(pluginName, deskId, beforeFence);
    this.observer?.fenceRaised(pluginName, deskId, "takeover");
    // The person and the robot never drive the screen at the same time
    // (contract section 10): input waits until the script has paused.
    if (this.observer?.acting(pluginName, deskId)) {
      return refuse("DESK_UNAVAILABLE", "the robot is pausing; try again");
    }
    // The picker takes the click the person aimed at an element (P2-04b):
    // it is answered as done and never reaches the app. Ordinary clicks marked
    // `"none"` at ingress are never claimed by a later-armed pick, while clicks
    // stamped with a numeric pick id at ingress are still swallowed even if the
    // original pick settled and unregistered its tap while queued (Finding #4).
    if (!skipPickIntercept) {
      const interceptCandidates = new Set<DeskInputTap>([
        ...this.inputTaps,
        ...armedPickIds.keys(),
      ]);
      for (const tap of interceptCandidates) {
        let taken = false;
        try {
          taken =
            tap.intercept?.(
              pluginName,
              action,
              deskId,
              armedPickIds.get(tap) ?? preCapturedPickId,
            ) === true;
        } catch {
          // A picker that fails lets the input through, as if it were not there.
        }
        if (taken) return { ok: true, provenance: "UNTRUSTED" };
      }
      if (
        preCapturedPickId !== null &&
        action.type === "click" &&
        action.target.by === "point"
      ) {
        return { ok: true, provenance: "UNTRUSTED" };
      }
    }
    const timeout = AbortSignal.timeout(options.timeoutMs);
    const caller = options.signal
      ? AbortSignal.any([timeout, options.signal])
      : timeout;
    // Registered as the caller's signal so a backend that ignores its signal
    // is still answered when the stream ends or the input times out.
    const call = attachCallMeta(action, {
      callerSignal: caller,
      ...(options.appScope ? { appScope: options.appScope } : {}),
      ...(options.admit ? { admit: options.admit } : {}),
    });
    // Snapshot taps active at admission time so a recording started while this
    // action was already in flight never receives its late completion (H4).
    const admittedTaps = [...this.inputTaps];
    const onAppliedCallbacks: Array<() => void> = [];
    for (const tap of admittedTaps) {
      try {
        const cb = tap.beforeApply?.(pluginName, action, deskId);
        if (typeof cb === "function") {
          onAppliedCallbacks.push(cb);
        } else if (typeof tap.applied === "function") {
          const legacyApplied = tap.applied.bind(tap);
          onAppliedCallbacks.push(() =>
            legacyApplied(pluginName, action, deskId),
          );
        }
      } catch {
        // A recorder's failure never fails the person's input.
      }
    }
    try {
      const result = await this.runCancellable(backend, call, {
        deskId,
        signal: caller,
        paths: {},
      });
      if (result.ok) {
        for (const cb of onAppliedCallbacks) {
          try {
            cb();
          } catch {
            // A recorder's failure never fails the person's input.
          }
        }
      }
      return version2Result(result);
    } catch (err) {
      return refuse(
        "DESK_OFFLINE",
        err instanceof Error ? err.message : "the input failed",
      );
    }
  }

  /**
   * A person took over the desk, or the lease moved: every fencing token
   * below `token` is now stale on that provider.
   */
  async raiseFence(
    deskId: string,
    token: bigint | string,
    provider?: string,
  ): Promise<void> {
    const pluginName = await this.resolveProviderName(provider);
    const guard = this.guardFor(pluginName);
    const beforeFence = guard.fenceOf(deskId);
    guard.raiseFence(deskId, token);
    this.syncFenceAdvance(pluginName, deskId, beforeFence);
    this.observer?.fenceRaised(pluginName, deskId, "takeover");
    this.host?.audit?.emit("desk.fence", {
      provider: pluginName,
      deskId,
      token: String(token),
    });
  }

  /**
   * The desk's fence on a provider already resolved, read at once (no
   * await), so nothing can move it between this read and what the caller
   * does next. Null before the desk's first action.
   */
  fenceNow(pluginName: string, deskId: string): bigint | null {
    return this.guardFor(pluginName).fenceOf(deskId);
  }

  /**
   * Raise a desk's fence on a provider already resolved, at once (no await),
   * so no action of the fenced-out lease can slip in between. Used when the
   * person at the machine takes control (S-16567).
   */
  fenceOut(pluginName: string, deskId: string, token: bigint): void {
    const guard = this.guardFor(pluginName);
    const beforeFence = guard.fenceOf(deskId);
    guard.raiseFence(deskId, token);
    this.syncFenceAdvance(pluginName, deskId, beforeFence);
    this.observer?.fenceRaised(pluginName, deskId, "user_input");
    this.host?.audit?.emit("desk.fence", {
      provider: pluginName,
      deskId,
      token: String(token),
      reason: "preempted",
    });
  }

  /** Record an audit event. Callers pass ids, types and counts, never payloads. */
  audit(event: string, payload: Record<string, unknown>): void {
    this.host?.audit?.emit(event, payload);
  }

  /** Current safety state and active providers, for `GET /health` and `vibe status`. */
  async health(): Promise<DeskManagerHealth> {
    await this.refreshSafety();
    let deskCount = 0;
    try {
      const raw = this.registry?.listProvidersForType?.(DESK_PROVIDER_TYPE);
      deskCount = Array.isArray(raw) ? raw.length : 0;
    } catch {
      // Keep deskCount = 0 on registry failure.
    }
    let providerNames: string[] = [];
    try {
      providerNames = this.providerNames();
    } catch {
      // Keep providerNames = [] on enumeration failure.
    }
    return {
      ready: Boolean(this.folder) && !this.stopped,
      remoteControl: this.consent,
      killSwitch: this.killSwitchEngaged,
      providers: deskCount,
      providerNames,
      providerCount: providerNames.length,
    };
  }
}

function readOwnData(
  obj: Record<string, unknown> | undefined,
  key: string,
): unknown {
  if (!obj) return undefined;
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc !== undefined && "value" in desc ? desc.value : undefined;
}

function mergePermissionMaps(
  base: Record<string, boolean> | undefined,
  override: Record<string, boolean> | undefined,
): Record<string, boolean> | undefined {
  if (!base && !override) return undefined;
  const out: Record<string, boolean> = {};
  let count = 0;
  for (const source of [base, override]) {
    if (!source) continue;
    for (const [key, value] of Object.entries(source)) {
      if (Object.hasOwn(out, key)) {
        // Fail closed: if either source reports a permission false, keep false.
        out[key] = out[key]! && value;
      } else if (count < MAX_PERMISSION_KEYS) {
        count += 1;
        out[key] = value;
      }
    }
  }
  return count > 0 ? out : undefined;
}

export function sanitizeMissingPermissions(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  const scanLimit = Math.min(raw.length, MAX_SCAN_MISSING_PERMISSIONS);
  for (let i = 0; i < scanLimit; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(raw, i);
    const entry: unknown =
      desc !== undefined && "value" in desc ? desc.value : undefined;
    if (
      typeof entry !== "string" ||
      entry.length > MAX_RAW_PERMISSION_NAME_LENGTH
    ) {
      continue;
    }
    const trimmed = entry.trim();
    if (!trimmed || !PERMISSION_NAME_RE.test(trimmed) || seen.has(trimmed)) {
      continue;
    }
    seen.add(trimmed);
    out.push(trimmed);
    if (out.length >= MAX_MISSING_PERMISSIONS) break;
  }
  return out;
}

function sanitizePermissionMap(
  raw: unknown,
): Record<string, boolean> | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  const entries: Array<[string, boolean]> = [];
  let scanned = 0;
  for (const key in obj) {
    scanned += 1;
    if (scanned > MAX_SCAN_PERMISSION_KEYS) break;
    if (!Object.prototype.hasOwnProperty.call(obj, key)) continue;
    if (!PERMISSION_KEY_RE.test(key) || DISALLOWED_PERMISSION_KEYS.has(key)) {
      continue;
    }
    const value = readOwnData(obj, key);
    if (typeof value !== "boolean") continue;
    entries.push([key, value]);
    if (entries.length >= MAX_PERMISSION_KEYS) break;
  }
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

export function sanitizeScreenSize(raw: unknown): DeskScreenSize | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return undefined;
  }
  const candidate = raw as Record<string, unknown>;
  const width = readOwnData(candidate, "width");
  const height = readOwnData(candidate, "height");
  if (
    typeof width !== "number" ||
    typeof height !== "number" ||
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0 ||
    width > MAX_SCREEN_DIMENSION ||
    height > MAX_SCREEN_DIMENSION
  ) {
    return undefined;
  }
  const scale = readOwnData(candidate, "scale");
  const validScale =
    typeof scale === "number" &&
    Number.isFinite(scale) &&
    scale > 0 &&
    scale <= MAX_SCREEN_SCALE
      ? scale
      : undefined;
  return validScale !== undefined
    ? { width, height, scale: validScale }
    : { width, height };
}

function parseFencingToken(value: bigint | string): bigint | null {
  if (typeof value === "bigint") return value >= 0n ? value : null;
  if (!/^\d{1,30}$/.test(value)) return null;
  return BigInt(value);
}

function killed(): DeskBackendResult {
  return {
    ok: false,
    error: { code: "KILL_SWITCH", message: "the kill switch was pressed" },
  };
}

/**
 * A provider's result as a version 2 caller must see it (desk contract v3
 * section 11, BOFF-18568): no v3 error code and no `error.detail`. The guard
 * does this per request for an action; the live view's frames and input do
 * not pass the guard.
 */
function version2Result(result: DeskBackendResult): DeskActResult {
  return deskResultFor({ ...result, provenance: "UNTRUSTED" }, undefined);
}
