/**
 * Own-machine safety for BotManor Stewards (BOFF-16567): local consent, the
 * "Steward in control" session and indicator, the kill switch and the app
 * allow list.
 *
 * Every desk action that arrives over the BotManor command channel passes
 * through {@link DeskSafety.authorize} before the desk guard sees it:
 *
 *   1. kill switch      engaged -> KILL_SWITCH
 *   2. local consent    the Steward must be approved for its current grant;
 *                       otherwise the request is recorded as pending for the
 *                       person to approve, and refused LOCAL_CONSENT_OFF
 *   3. one Steward      while one Steward is in control, another is refused
 *   4. system shortcuts on a desktop desk, a `key` action whose combination
 *                       the OS or window manager handles (Super/Win chords,
 *                       Ctrl+Alt, Alt+Tab, Cmd+Space …) is refused and
 *                       audited (BOFF-18641, see shortcuts.ts)
 *   5. app allow list   on a desktop desk, the action's target app and the
 *                       app in front must be approved for this Steward;
 *                       otherwise refused LOCAL_CONSENT_OFF and audited.
 *                       The provider then receives the approved apps as the
 *                       action's app scope (BOFF-18156) and holds the list
 *                       for the app that receives the input (a point, ref
 *                       or window target), for the app in front right
 *                       before each keystroke, and for what a snapshot or
 *                       screenshot shows. A provider that cannot hold a
 *                       scope runs only the actions whose input goes to the
 *                       app in front.
 *
 * The first accepted action starts a session: the "Steward in control"
 * indicator appears (on every provider that draws one, in `vibe desk status`
 * and `GET /api/desk/session`) and `desk.session` `started` goes to the
 * server. The session ends when the kill switch is pressed, the Steward's
 * consent is withdrawn, the plugin stops, or after {@link SAFETY_LIMITS.idleMs}
 * without an action; `desk.session` `ended` tells the server, which ends the
 * lease.
 *
 * The kill switch can be pressed from another process (`vibe desk kill`
 * writes the consent file), so the daemon re-reads that file every
 * {@link SAFETY_LIMITS.pollMs}; pressing it aborts every action in flight at
 * once, well within the one second the ticket allows.
 *
 * Pause on input (S-16567, plan decision OD-8): while a session is active
 * and the person's setting for its holder kind is on (`vibe desk
 * pause-on-input`), the meta listens to the providers' `onUserInput` hook.
 * The person's own mouse or keyboard input then aborts the session's own
 * actions in flight (answered `LEASE_PREEMPTED`; the live-view streams and
 * other callers are not touched), raises the fence of every desk the
 * session acted on above its lease token, remembers the preempted lease
 * tokens so the same lease is refused on any desk, and ends the session
 * with reason `preempted`, which the server reads as "the person took
 * control". A new lease from the server, after the person hands the machine
 * back, carries a new, higher token and starts a new session.
 *
 * FluidGrids subjects (P2-04c, desk contract v3 section 8): a workflow at one
 * version, or FluidGrids automation in general, passes the same checks. It
 * differs from a Steward in these ways:
 *
 *   - without an approval it is refused CONSENT_REQUIRED; a machine enrolled
 *     as a workspace robot (`vibe desk robot on`) needs none for a workflow;
 *   - `shell` and `write_file` both need the person's `--allow-shell`,
 *     otherwise SHELL_NOT_ALLOWED (threat review DR5b);
 *   - while someone else is in control it is refused DESK_UNAVAILABLE, but a
 *     newer lease on the same desk takes over from another FluidGrids session
 *     (nothing tells the desk that a run finished);
 *   - its session has holder kind `workflow`, so it pauses on the person's
 *     input unless they turned that off.
 *
 * One holder is in control at a time, Steward or FluidGrids.
 *
 * A script that runs on this machine (P2-04a, `run.ts`) sends each of its
 * actions through the same checks ({@link DeskSafety.runInJob}), version 3
 * actions included, and keeps its session from going idle while it runs.
 */
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import type {
  DeskAction,
  DeskActRequest,
  DeskActResult,
  DeskBackend,
  DeskErrorCode,
  DeskRunContext,
  DeskRunStep,
  DeskTarget,
} from "@vibecontrols/plugin-sdk/desk";
import { isCommandInterpreterApp } from "@burdenoff/ui-engine/script";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import {
  type Approval,
  approvalRevision,
  ConsentError,
  type ConsentState,
  ConsentStore,
  HOLDER_KINDS,
  type HolderKind,
  type LastRelease,
  type StewardRef,
  printable,
} from "./consent.js";
import {
  subjectKey,
  subjectLabel,
  type SubjectApproval,
  type SubjectKind,
  type SubjectRef,
} from "./subjects.js";
import {
  type DeskAppInfo,
  type DeskAppScope,
  type DeskIndicatorState,
  type DeskManager,
  DeskManagerError,
  type DeskUserInput,
  notOnAllowList,
} from "./manager.js";
import type { DesktopWindowBinding } from "./secret.js";
import {
  firstSystemShortcut,
  printableCombo,
  shortcutPlatform,
} from "./shortcuts.js";
import { intersectApps, normalizeApps } from "./subjects.js";

export const SAFETY_LIMITS = {
  /** How often the daemon re-reads the kill switch and consent file. */
  pollMs: 100,
  /** A session with no action for this long ends. */
  idleMs: 5 * 60_000,
  /** Longest wait for a provider to report the app in front. */
  activeAppTimeoutMs: 2_000,
} as const;

/**
 * Desk kinds the app allow list does not apply to. The managed browser desk
 * is one app the person installed for the Steward; its own URL policy
 * decides where it may go.
 */
const APP_SCOPE_EXEMPT_KINDS: ReadonlySet<string> = new Set(["browser"]);

/** Actions confined to the workspace folder instead of an app. */
const FOLDER_ACTIONS: ReadonlySet<DeskAction["type"]> = new Set([
  "shell",
  "read_file",
  "write_file",
]);

/**
 * On a provider that cannot hold an app scope, whether the input of
 * `action` goes only to the app in front, which the meta checked. A point,
 * ref or window target sends input to whatever window lies there, an
 * untargeted scroll to the window under the pointer, and a snapshot or
 * screenshot reads every app on screen, so those are refused (BOFF-18156).
 */
export function frontAppOnly(action: DeskAction): boolean {
  switch (action.type) {
    case "focus_window":
    case "key":
      return true;
    case "type":
      return action.target === undefined;
    default:
      return false;
  }
}

/**
 * Version 3 actions that work whatever app is in front: they name an app of
 * the allow list, or only look at what the provider's app scope shows. Like
 * `focus_window`, they are how a script gets from one approved app to the
 * next. Only a provider that holds the app scope runs them.
 */
const SCOPED_ANYWHERE: ReadonlySet<DeskAction["type"]> = new Set([
  "open_app",
  "close_app",
  "window_state",
  "list_windows",
  "find",
  "get",
]);

const scopedAnywhere = (action: DeskAction) =>
  SCOPED_ANYWHERE.has(action.type) ||
  (action.type === "snapshot" && Object.keys(action).length > 1);

/**
 * Opening an app with arguments, or a terminal or script host, can run any
 * command, so it needs the same permission as `shell` (threat review DR5b).
 */
const opensShell = (action: DeskAction) =>
  action.type === "open_app" &&
  ((action.args?.length ?? 0) > 0 || isCommandInterpreterApp(action.app));

/** What a caller is told when the app in front is not approved. */
const frontAppRefused = (holder: DeskHolder) =>
  `the app in front is not on this ${holder.noun}'s allow list; focus an approved app first`;
/** What a caller is told when its target lies in an app it may not use. */
const targetAppRefused = (holder: DeskHolder) =>
  `the target is in an app that is not on this ${holder.noun}'s allow list`;

/** `app '<name>' is not on the allow list`, as a provider refuses it. */
const PROVIDER_REFUSAL = /^app '([\s\S]{1,1024})' is not on the allow list/;
/** Longest app name an audit event carries. */
const MAX_AUDIT_APP = 256;
/** Longest key combination an audit event or refusal carries. */
const MAX_AUDIT_COMBO = 64;

export type SessionEndReason =
  | "kill_switch"
  | "consent_revoked"
  | "idle"
  | "stopped"
  | "preempted"
  /** FluidGrids only: another workflow, or version, got a newer lease. */
  | "superseded"
  /** A workflow or local script ended and released control immediately. */
  | "script_ended";

/**
 * `desk.session` as the server receives it. A Steward session has exactly the
 * first five fields. A FluidGrids session sets `stewardId` to its subject key
 * (`workflow:<key>`): BotManor reads an event without a `stewardId` as "every
 * Steward on this machine", and skips one whose id is not a Steward's.
 */
export interface DeskSessionEvent {
  event: "started" | "ended";
  stewardId: string;
  stewardName: string;
  at: string;
  reason?: SessionEndReason;
  holderKind?: "workflow";
  subjectKind?: SubjectKind;
  subjectRef?: string;
  subjectVersion?: string;
}

/** Desk contract v3 codes, sent only to FluidGrids subjects (always v3 callers). */
type SubjectErrorCode =
  "CONSENT_REQUIRED" | "DESK_UNAVAILABLE" | "SHELL_NOT_ALLOWED";

/** The answer of the `desk` / `remote` service to one action. */
export type DeskRemoteResult = Omit<DeskActResult, "error"> & {
  error?: {
    code: DeskErrorCode | SubjectErrorCode;
    message: string;
    detail?: Record<string, unknown>;
  };
};

/** Who a remote request acts for: a Steward, or a FluidGrids subject. */
export type DeskRequester = StewardRef | SubjectRef;

const isSubject = (requester: DeskRequester): requester is SubjectRef =>
  "kind" in requester;

/** One requester as the session, the log and the audit trail name it. */
interface DeskHolder {
  /** Unique across Stewards and FluidGrids subjects. */
  key: string;
  kind: HolderKind;
  /** `stewardId` on the wire. */
  id: string;
  /** "Steward" or "workflow", for messages. */
  noun: string;
  audit: Record<string, string>;
}

function holderOf(requester: DeskRequester): DeskHolder {
  if (!isSubject(requester)) {
    return {
      key: `steward:${requester.id}`,
      kind: "steward",
      id: requester.id,
      noun: "Steward",
      audit: { stewardId: requester.id },
    };
  }
  const key = subjectKey(requester.kind, requester.ref);
  return {
    key,
    kind: "workflow",
    id: key,
    noun: "workflow",
    audit: {
      subjectKind: requester.kind,
      subjectRef: requester.ref,
      ...(requester.version !== undefined
        ? { subjectVersion: requester.version }
        : {}),
    },
  };
}

/** Whether both act for one holder; another workflow version is another one. */
function sameHolder(a: DeskRequester, b: DeskRequester): boolean {
  return (
    holderOf(a).key === holderOf(b).key &&
    (isSubject(a) ? a.version : null) === (isSubject(b) ? b.version : null)
  );
}

/** "Steward Ada", "FluidGrids workflow Invoices" or "FluidGrids automation". */
function labelOf(requester: DeskRequester, name = requester.name): string {
  return isSubject(requester)
    ? subjectLabel(requester.kind, name)
    : `Steward ${name}`;
}

/** What the person allowed this requester, whichever map it came from. */
interface Permit {
  /** The name the person approved. */
  name: string;
  /** Null: every app (a workspace robot enrolled that way). */
  apps: string[] | null;
  shell: boolean;
  revision: string;
}

type PermitVerdict =
  { ok: true; permit: Permit } | { ok: false; reason: string };

/** The agent's bridge, as registered under `agent` / `bridge` (B4.6 agent side). */
interface BridgeEvents {
  publishEvent(event: {
    topic: string;
    payload: Record<string, unknown>;
  }): void;
}

export const DESK_SESSION_TOPIC = "desk.session";

type Refusal = {
  ok: false;
  code: DeskErrorCode | SubjectErrorCode;
  message: string;
};

export function refusal(
  code: DeskErrorCode | SubjectErrorCode,
  message: string,
): DeskRemoteResult {
  return { ok: false, provenance: "UNTRUSTED", error: { code, message } };
}

/** App names a desk action targets explicitly. */
export function targetApps(action: DeskAction): string[] {
  const apps: string[] = [];
  const add = (target: DeskTarget | undefined) => {
    if (target?.by === "window") apps.push(target.app);
  };
  switch (action.type) {
    case "focus_window":
    case "open_app":
    case "close_app":
    case "window_state":
      apps.push(action.app);
      break;
    case "list_windows":
      if (action.app !== undefined) apps.push(action.app);
      break;
    case "click":
    case "secret_fill":
      add(action.target);
      break;
    case "type":
    case "scroll":
      add(action.target);
      break;
    default:
      break;
  }
  return apps;
}

/** Is `app` on the approved list? Matches the name or the platform id. */
export function appAllowed(
  approval: Pick<Approval, "apps">,
  app: string | DeskAppInfo,
): boolean {
  const names =
    typeof app === "string"
      ? [app]
      : [app.name, ...(app.bundleId ? [app.bundleId] : [])];
  return names.some((n) => approval.apps.includes(n.trim().toLowerCase()));
}

const describeApp = (app: string | DeskAppInfo) =>
  typeof app === "string"
    ? app
    : app.bundleId
      ? `${app.name} (${app.bundleId})`
      : app.name;

/** A desk a session acted on, and the highest lease token it used there. */
interface SessionLease {
  provider: string;
  fencingToken: bigint;
}

interface ActiveSession {
  /** Counts sessions in this process: a new session never reuses a number. */
  seq: number;
  stewardId: string;
  stewardName: string;
  since: string;
  lastActionAt: number;
  /** The approval the session runs under; a new approval ends the session. */
  revision: string;
  requester: DeskRequester;
  holder: DeskHolder;
  /** By desk id. */
  leases: Map<string, SessionLease>;
  /** Scripts currently running under this session: it does not go idle while > 0. */
  runningScripts: number;
  /**
   * Aborts the session's own actions in flight when the session ends: the
   * person took control, withdrew consent, pressed the kill switch, or the
   * plugin stopped. The abort reason is the {@link SessionEndReason}.
   */
  stop: AbortController;
}

/** Preempted lease tokens remembered per holder (oldest dropped first). */
const MAX_PREEMPTED_TOKENS = 32;

/**
 * The approval a bridge live view was opened under (S-16552a, BOFF-19310).
 * Callers see only the holder kind; {@link DeskSafety.liveViewConsentHolds}
 * recognises the objects this class handed out and nothing else.
 */
export interface LiveViewConsent {
  readonly holderKind: HolderKind;
}

/** What a live view of the session in control may show, and under which approval. */
export interface DeskLiveViewTerms {
  key: string;
  apps: readonly string[] | null;
  consent: LiveViewConsent;
}

/** A kill switch pressed in this process and not yet in the consent file. */
interface UnpersistedKill {
  source: string;
  at: string;
  /** The last release on record when it was pressed; null: not known. */
  before: LastRelease | null;
}

/** A running takeover that wants to hear of the person's own input. */
interface TakeoverWatcher {
  holderKind: HolderKind;
  onInput: () => void;
}

export interface DeskSafetyOptions {
  store: ConsentStore;
  /**
   * Where the daemon records who is in control, for `vibe desk status` (a
   * separate process). Omitted: not recorded.
   */
  sessionFile?: string;
  manager: DeskManager;
  logger?: BoundLogger;
  now?: () => number;
  pollMs?: number;
  idleMs?: number;
}

export class DeskSafety {
  private host: HostServices | undefined;
  private session: ActiveSession | null = null;
  private sessionSeq = 0;
  private poller: ReturnType<typeof setInterval> | null = null;
  private polling = false;
  private configKill = false;
  // A kill switch pressed in this process whose file write failed.
  private unpersistedKill: UnpersistedKill | null = null;
  private stopInputWatch: (() => void) | null = null;
  // Lease tokens of sessions the person took over, by holder (S-16567).
  private readonly preempted = new Map<string, Set<string>>();
  // The pause-on-input settings last seen, to audit changes made by the CLI.
  private lastPause: Record<HolderKind, boolean> | null = null;
  // The robot enrolment last seen (by its time), to audit `vibe desk robot`.
  private lastRobot: { enrolledAt: string | null } | null = null;
  private readonly listeners = new Set<(event: DeskSessionEvent) => void>();
  private readonly tickListeners = new Set<() => void>();
  // The approvals behind the live-view terms handed out (BOFF-19310).
  private readonly viewConsents = new WeakMap<
    LiveViewConsent,
    { requester: DeskRequester; revision: string; apps: string[] | null }
  >();
  // Takeover streams that outlive their session listen to the person's input.
  private readonly takeovers = new Set<TakeoverWatcher>();
  private readonly now: () => number;

  constructor(private readonly options: DeskSafetyOptions) {
    this.now = options.now ?? Date.now;
  }

  get store(): ConsentStore {
    return this.options.store;
  }

  /** Start watching the kill switch and consent file. */
  start(host: HostServices): void {
    this.host = host;
    // A kill switch pressed while the daemon was down still holds.
    if (this.options.store.read().killSwitch) {
      this.options.manager.engageKillSwitch();
    }
    this.stopPolling();
    this.poller = setInterval(() => {
      void this.poll();
    }, this.options.pollMs ?? SAFETY_LIMITS.pollMs);
    (this.poller as { unref?: () => void }).unref?.();
  }

  stop(): void {
    this.stopPolling();
    this.endSession("stopped");
  }

  private stopPolling(): void {
    if (this.poller) clearInterval(this.poller);
    this.poller = null;
  }

  /** Run `listener` on every watcher tick. Its failure never stops the watch. */
  onTick(listener: () => void): void {
    this.tickListeners.add(listener);
  }

  onSessionEvent(listener: (event: DeskSessionEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * What a live view over the bridge may show of the session in control
   * (S-16552a): a key that changes with every new session, and the apps its
   * approval allows (null: every app, a robot enrolled for all apps), and
   * the approval itself, which a stream checks again on every frame and
   * every input (BOFF-19310). Null when nobody is in control or the approval
   * no longer holds.
   */
  liveView(): DeskLiveViewTerms | null {
    this.expireIdle();
    const session = this.session;
    if (!session) return null;
    const verdict = this.permitOf(session.requester);
    if (!verdict.ok || verdict.permit.revision !== session.revision) {
      return null;
    }
    const consent: LiveViewConsent = { holderKind: session.holder.kind };
    const effectiveApps =
      verdict.permit.apps === null ? null : [...verdict.permit.apps];
    this.viewConsents.set(consent, {
      requester: session.requester,
      revision: session.revision,
      apps: effectiveApps,
    });
    return {
      key: `session-${session.seq}`,
      apps: effectiveApps,
      consent,
    };
  }

  /**
   * Whether the approval a live view was opened under still holds: not
   * withdrawn (`vibe desk consent revoke`, `revokeSubject`, a kill switch
   * that withdrew it) and not replaced by a new approval. This holds also
   * after the session went idle, so a takeover that outlives its session
   * still ends when the person withdraws the approval (BOFF-19310). An
   * object this class did not hand out never holds.
   */
  liveViewConsentHolds(consent: LiveViewConsent): boolean {
    const known = this.viewConsents.get(consent);
    if (!known) return false;
    const verdict = this.permitOf(known.requester);
    if (!verdict.ok || verdict.permit.revision !== known.revision) {
      return false;
    }
    return JSON.stringify(verdict.permit.apps) === JSON.stringify(known.apps);
  }

  /**
   * Hear of the person's own input while a takeover outlives its session
   * (BOFF-19310). While a session is in control, its own pause-on-input
   * handling applies (and ends every stream with the session). Without one,
   * `onInput` runs on the person's input when pause on input is on for
   * `holderKind`, the kind of the session the view was opened for. Returns
   * the function that stops listening.
   */
  watchTakeover(holderKind: HolderKind, onInput: () => void): () => void {
    const watcher: TakeoverWatcher = { holderKind, onInput };
    this.takeovers.add(watcher);
    this.syncInputWatch();
    return () => {
      if (this.takeovers.delete(watcher)) this.syncInputWatch();
    };
  }

  /** The Steward or FluidGrids subject in control now, or null. */
  current(): DeskIndicatorState | null {
    this.expireIdle();
    if (!this.session) return null;
    const { stewardId, stewardName, since, holder } = this.session;
    return {
      stewardId,
      stewardName,
      since,
      ...(holder.kind === "workflow" ? { holderKind: holder.kind } : {}),
    };
  }

  /** "Steward Ada" or "FluidGrids workflow Invoices", for the log. */
  private sessionLabel(session: ActiveSession): string {
    return session.holder.kind === "workflow"
      ? session.stewardName
      : `Steward ${session.stewardName}`;
  }

  /** What the person allows this requester right now. */
  private permitOf(requester: DeskRequester): PermitVerdict {
    if (isSubject(requester)) return this.options.store.checkSubject(requester);
    const verdict = this.options.store.check(requester);
    if (!verdict.ok) return verdict;
    const { approval } = verdict;
    return {
      ok: true,
      permit: {
        name: approval.name,
        apps: approval.apps,
        shell: approval.shell === true,
        revision: approvalRevision(approval),
      },
    };
  }

  /** The revision of the approval a session runs under; null once withdrawn. */
  private currentRevision(
    state: ConsentState,
    session: ActiveSession,
  ): string | null {
    if (isSubject(session.requester)) {
      const verdict = this.options.store.checkSubject(session.requester);
      return verdict.ok ? verdict.permit.revision : null;
    }
    return Object.hasOwn(state.stewards, session.stewardId)
      ? approvalRevision(state.stewards[session.stewardId]!)
      : null;
  }

  /** Whether the approval a session runs under still holds. */
  private inForce(session: ActiveSession): boolean {
    return (
      this.currentRevision(this.options.store.read(), session) ===
      session.revision
    );
  }

  /** One tick of the watcher. Exposed for tests. */
  async poll(): Promise<void> {
    // The kill switch and consent file are read on every tick, even while
    // the previous tick still waits for the agent config below: a slow
    // config read must not delay a `vibe desk kill` (BOFF-16567).
    try {
      this.persistKill();
      this.applyFileState(this.options.store.read());
      for (const listener of this.tickListeners) listener();
    } catch (err) {
      this.options.logger?.warn(
        `desk safety check failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (this.polling) return;
    this.polling = true;
    try {
      const state = this.options.store.read();
      // `vibe config --set desk.kill-switch=on` is the older switch; it must
      // stop actions in flight too, not only refuse new ones.
      await this.options.manager.health();
      const configKill =
        this.options.manager.configKillSwitch && !state.killSwitch;
      if (configKill && !this.configKill) this.trip("config");
      this.configKill = configKill;
      this.expireIdle();
      this.auditPauseChanges("cli");
      this.auditRobotChange();
      this.syncInputWatch();
    } catch (err) {
      this.options.logger?.warn(
        `desk safety check failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      this.polling = false;
    }
  }

  private applyFileState(state: ConsentState): void {
    const manager = this.options.manager;
    if (state.killSwitch && !manager.killSwitchEngaged) {
      this.trip(state.killSwitch.source);
    } else if (
      !state.killSwitch &&
      manager.killSwitchEngaged &&
      !this.configKill &&
      this.unpersistedKill === null
    ) {
      manager.releaseKillSwitch();
    }
    if (
      this.session &&
      this.currentRevision(state, this.session) !== this.session.revision
    ) {
      this.endSession(state.killSwitch ? "kill_switch" : "consent_revoked");
    }
  }

  /** Abort everything now and end the session. */
  private trip(source: string): void {
    this.options.manager.engageKillSwitch();
    this.options.logger?.warn(`desk kill switch pressed (${source})`);
    this.host?.audit?.emit("desk.kill_switch", { source });
    this.endSession("kill_switch");
  }

  /**
   * Press the kill switch from this process (HTTP route, a provider's stop
   * hotkey). Everything stops in memory first; the consent file is written
   * after, and if that write fails (a full disk) the switch still holds and
   * the write is retried on every tick (BOFF-18646).
   */
  kill(source: string): void {
    const kill: UnpersistedKill = {
      source,
      at: new Date(this.now()).toISOString(),
      before: null,
    };
    this.unpersistedKill = kill;
    this.trip(source);
    kill.before = this.lastRelease();
    this.persistKill();
  }

  /** The last release on record, or null when the file cannot be read. */
  private lastRelease(): LastRelease | null {
    try {
      return { resumedAt: this.options.store.read().resumedAt };
    } catch {
      return null;
    }
  }

  /** Write a kill switch pressed in memory to the consent file. */
  private persistKill(): void {
    const kill = this.unpersistedKill;
    if (kill === null) return;
    try {
      const outcome = this.options.store.settleKill(
        kill.source,
        kill.at,
        kill.before,
      );
      this.unpersistedKill = null;
      // The person released the switch (the CLI) after this kill: it is
      // over; the approvals it would have withdrawn are withdrawn.
      if (outcome === "released") this.options.manager.releaseKillSwitch();
    } catch (err) {
      this.options.logger?.warn(
        `the kill switch holds, but could not be written to the consent file: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  /** Release the kill switch. Stewards need a fresh approval afterwards. */
  resume(): void {
    // A kill held only in memory never withdrew the approvals on disk; the
    // release withdraws them in the same write.
    this.options.store.releaseKillSwitch(this.unpersistedKill !== null);
    this.unpersistedKill = null;
    this.configKill = false;
    this.options.manager.releaseKillSwitch();
    this.host?.audit?.emit("desk.kill_switch.released", {});
  }

  /** Whether the person's own input pauses a session, per holder kind. */
  pauseOnInput(): Record<HolderKind, boolean> {
    return this.options.store.pauseOnInput();
  }

  /**
   * Record the person's choice. Only for callers that proved they are the
   * person at the machine (the CLI, or the local-only HTTP route); the
   * bridge's `remote` service never calls this.
   */
  setPauseOnInput(kind: HolderKind, on: boolean): Record<HolderKind, boolean> {
    this.auditPauseChanges("cli");
    this.options.store.setPauseOnInput(kind, on);
    const settings = this.auditPauseChanges("api");
    this.syncInputWatch();
    return settings;
  }

  /**
   * Audit every pause-on-input change since the last look: the HTTP route's
   * own changes (`api`), and those the CLI wrote to the consent file from
   * another process (`cli`), noticed on the next tick. The first look only
   * records the current settings.
   */
  private auditPauseChanges(
    source: "api" | "cli",
  ): Record<HolderKind, boolean> {
    const now = this.options.store.pauseOnInput();
    const before = this.lastPause;
    this.lastPause = now;
    if (!before) return now;
    for (const kind of HOLDER_KINDS) {
      if (before[kind] === now[kind]) continue;
      this.host?.audit?.emit("desk.settings.changed", {
        setting: "pause-on-input",
        holderKind: kind,
        on: now[kind],
        source,
      });
      this.options.logger?.info(
        `pause on input for ${kind} sessions is now ${now[kind] ? "on" : "off"} (${source})`,
      );
    }
    return now;
  }

  /**
   * Listen to the person's input exactly while a session is active whose
   * holder kind pauses on input, or, with no session, while a takeover of
   * such a kind outlives its session (BOFF-19310).
   */
  private syncInputWatch(): void {
    const session = this.session;
    const pause = this.options.store.pauseOnInput();
    const wanted =
      session !== null
        ? pause[session.holder.kind]
        : [...this.takeovers].some((t) => pause[t.holderKind]);
    if (wanted && !this.stopInputWatch) {
      this.stopInputWatch = this.options.manager.watchUserInput(
        (provider, input) => this.onUserInput(provider, input),
      );
    } else if (!wanted && this.stopInputWatch) {
      const stop = this.stopInputWatch;
      this.stopInputWatch = null;
      stop();
    } else if (wanted) {
      this.options.manager.syncInputSubscriptions();
    }
  }

  /** A provider saw the person's own input. Exposed for tests. */
  onUserInput(provider: string, input: DeskUserInput): void {
    const session = this.session;
    if (!session) {
      this.preemptTakeovers(provider, input);
      return;
    }
    if (!this.options.store.pauseOnInput()[session.holder.kind]) return;
    const manager = this.options.manager;
    session.stop.abort("preempted");
    const tokens = this.preempted.get(session.holder.key) ?? new Set<string>();
    for (const lease of session.leases.values()) {
      tokens.add(String(lease.fencingToken));
    }
    while (tokens.size > MAX_PREEMPTED_TOKENS) {
      const oldest = tokens.values().next().value;
      if (oldest === undefined) break;
      tokens.delete(oldest);
    }
    this.preempted.set(session.holder.key, tokens);
    for (const [deskId, lease] of session.leases) {
      try {
        manager.fenceOut(lease.provider, deskId, lease.fencingToken + 1n);
      } catch (err) {
        this.options.logger?.warn(
          `could not fence out the paused session on desk ${deskId}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    this.options.logger?.warn(
      `the person at this machine took control (${input.kind} input on ${provider}); ${this.sessionLabel(session)} is paused`,
    );
    this.host?.audit?.emit("desk.session.preempted", {
      ...session.holder.audit,
      holderKind: session.holder.kind,
      provider,
      input: input.kind,
    });
    this.endSession("preempted");
  }

  /**
   * The person's own input with no session in control: end the takeovers
   * whose holder kind pauses on input (BOFF-19310).
   */
  private preemptTakeovers(provider: string, input: DeskUserInput): void {
    const pause = this.options.store.pauseOnInput();
    const hit = [...this.takeovers].filter((t) => pause[t.holderKind]);
    if (hit.length === 0) return;
    this.options.logger?.warn(
      `the person at this machine took control (${input.kind} input on ${provider}); the live view takeover ends`,
    );
    for (const takeover of hit) {
      try {
        takeover.onInput();
      } catch {
        // One takeover's failure must not keep the others running.
      }
    }
  }

  approve(
    stewardId: string,
    apps?: readonly string[],
    options: { request?: string; allowShell?: boolean } = {},
  ): Approval {
    const approval = this.options.store.approve(stewardId, apps, options);
    this.host?.audit?.emit("desk.consent.granted", {
      stewardId,
      grantId: approval.grantId,
      grantVersion: approval.grantVersion,
      apps: approval.apps,
      shell: approval.shell === true,
    });
    return approval;
  }

  revoke(stewardId: string): boolean {
    const revoked = this.options.store.revoke(stewardId);
    if (revoked) {
      this.host?.audit?.emit("desk.consent.revoked", { stewardId });
      if (this.session?.holder.key === `steward:${stewardId}`)
        this.endSession("consent_revoked");
    }
    return revoked;
  }

  /**
   * The person approves a FluidGrids subject's pending request. Only for the
   * local-only HTTP route (the CLI writes the consent file itself); the
   * bridge's `remote` service never calls this (DR17).
   */
  approveSubject(
    kind: SubjectKind,
    ref: string,
    options: {
      request: string;
      apps?: readonly string[];
      allowShell?: boolean;
    },
  ): SubjectApproval {
    const approval = this.options.store.approveSubject(kind, ref, options);
    this.host?.audit?.emit("desk.consent.granted", {
      subjectKind: kind,
      subjectRef: ref,
      ...(approval.subjectVersion !== undefined
        ? { subjectVersion: approval.subjectVersion }
        : {}),
      ...(approval.grantId !== undefined
        ? { grantId: approval.grantId, grantVersion: approval.grantVersion }
        : {}),
      apps: approval.apps,
      shell: approval.shell === true,
    });
    return approval;
  }

  /** Withdraw a FluidGrids subject's approval; its session ends at once. */
  revokeSubject(kind: SubjectKind, ref: string): boolean {
    const revoked = this.options.store.revokeSubject(kind, ref);
    if (revoked) {
      this.host?.audit?.emit("desk.consent.revoked", {
        subjectKind: kind,
        subjectRef: ref,
      });
      // A workspace robot's session runs under the enrolment, not under this
      // approval, so ask what is in force now.
      const session = this.session;
      if (
        session?.holder.key === subjectKey(kind, ref) &&
        !this.inForce(session)
      ) {
        this.endSession("consent_revoked");
      }
    }
    return revoked;
  }

  private expireIdle(): void {
    const idleMs = this.options.idleMs ?? SAFETY_LIMITS.idleMs;
    if (!this.session || this.session.runningScripts > 0) return;
    if (this.now() - this.session.lastActionAt >= idleMs) {
      this.endSession("idle");
    }
  }

  /** Audit `vibe desk robot on|off`, which the CLI writes to the file. */
  private auditRobotChange(): void {
    const { robot } = this.options.store.read();
    const enrolledAt = robot?.enrolledAt ?? null;
    const before = this.lastRobot;
    this.lastRobot = { enrolledAt };
    if (!before || before.enrolledAt === enrolledAt) return;
    this.host?.audit?.emit("desk.robot.changed", {
      on: robot !== undefined,
      ...(robot
        ? {
            pool: robot.pool,
            apps: robot.apps ?? "all",
            shell: robot.shell === true,
          }
        : {}),
      source: "cli",
    });
  }

  private startOrTouch(
    requester: DeskRequester,
    approved: { name: string; revision: string },
    lease: { deskId: string; provider: string; fencingToken: bigint },
  ): ActiveSession {
    this.expireIdle();
    // Only a FluidGrids session yields to another holder (busyRefusal).
    if (this.session && !sameHolder(this.session.requester, requester)) {
      this.endSession(
        this.inForce(this.session) ? "superseded" : "consent_revoked",
      );
    }
    // A new approval (revoked and approved again between polls) starts a
    // new session, with the name and permissions the person approved now.
    if (this.session && this.session.revision !== approved.revision) {
      this.endSession("consent_revoked");
    }
    // If the effective app intersection changed (e.g. a later request narrowed
    // `subject.apps` under the same approval revision), end the old session so
    // any live view opened under the broader scope is invalidated (BOFF-19880).
    if (this.session) {
      const prevPermit = this.permitOf(this.session.requester);
      const nextPermit = this.permitOf(requester);
      const prevApps = prevPermit.ok
        ? JSON.stringify(prevPermit.permit.apps)
        : null;
      const nextApps = nextPermit.ok
        ? JSON.stringify(nextPermit.permit.apps)
        : null;
      if (prevApps !== nextApps) {
        this.endSession("consent_revoked");
      }
    }
    if (this.session) {
      this.session.lastActionAt = this.now();
      this.recordLease(this.session, lease);
      return this.session;
    }
    const holder = holderOf(requester);
    this.sessionSeq += 1;
    const session: ActiveSession = {
      seq: this.sessionSeq,
      stewardId: holder.id,
      // A provider that does not know `holderKind` still names FluidGrids.
      stewardName: isSubject(requester)
        ? labelOf(requester, approved.name)
        : approved.name,
      since: new Date(this.now()).toISOString(),
      lastActionAt: this.now(),
      revision: approved.revision,
      requester,
      holder,
      leases: new Map(),
      runningScripts: 0,
      stop: new AbortController(),
    };
    this.session = session;
    this.recordLease(session, lease);
    this.syncInputWatch();
    const state = this.current();
    this.options.manager.showIndicator(state);
    this.writeSessionFile(state);
    this.options.logger?.info(
      `${this.sessionLabel(session)} is in control of this machine`,
    );
    this.host?.audit?.emit("desk.session.started", { ...holder.audit });
    this.publish({
      event: "started",
      ...this.sessionFields(session),
      at: new Date(this.now()).toISOString(),
    });
    return session;
  }

  /** Who a `desk.session` event is about (see {@link DeskSessionEvent}). */
  private sessionFields(
    session: ActiveSession,
  ): Omit<DeskSessionEvent, "event" | "at" | "reason"> {
    const { stewardId, stewardName, requester } = session;
    return {
      stewardId,
      stewardName,
      ...(isSubject(requester)
        ? {
            holderKind: "workflow" as const,
            subjectKind: requester.kind,
            subjectRef: requester.ref,
            ...(requester.version !== undefined
              ? { subjectVersion: requester.version }
              : {}),
          }
        : {}),
    };
  }

  private recordLease(
    session: ActiveSession,
    lease: { deskId: string; provider: string; fencingToken: bigint },
  ): void {
    const known = session.leases.get(lease.deskId);
    if (
      !known ||
      known.provider !== lease.provider ||
      lease.fencingToken > known.fencingToken
    ) {
      session.leases.set(lease.deskId, {
        provider: lease.provider,
        fencingToken: lease.fencingToken,
      });
    }
  }

  private endSession(reason: SessionEndReason): void {
    const session = this.session;
    if (!session) return;
    this.session = null;
    session.stop.abort(reason);
    this.syncInputWatch();
    this.options.manager.showIndicator(null);
    this.writeSessionFile(null);
    this.options.logger?.info(
      `${this.sessionLabel(session)} is no longer in control (${reason})`,
    );
    this.host?.audit?.emit("desk.session.ended", {
      ...session.holder.audit,
      reason,
    });
    this.publish({
      event: "ended",
      ...this.sessionFields(session),
      at: new Date(this.now()).toISOString(),
      reason,
    });
  }

  private writeSessionFile(state: DeskIndicatorState | null): void {
    const file = this.options.sessionFile;
    if (!file) return;
    try {
      writeSessionState(file, state);
    } catch (err) {
      this.options.logger?.warn(
        `could not record the desk session: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  private publish(event: DeskSessionEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // A listener's failure must not stop the kill switch.
      }
    }
    // Looked up per event: the agent registers the bridge after plugins load.
    const bridge = this.host?.serviceRegistry?.getService?.<BridgeEvents>(
      "agent",
      "bridge",
    );
    if (typeof bridge?.publishEvent !== "function") return;
    try {
      bridge.publishEvent({
        topic: DESK_SESSION_TOPIC,
        payload: { ...event },
      });
    } catch (err) {
      this.options.logger?.warn(
        `could not tell the server about the desk session: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  /** Record a request for the person to approve, and say so once. */
  private askForConsent(requester: DeskRequester, reason: string): void {
    // Disjoint app intersection is a runtime scope refusal on an already
    // approved subject, not a new consent request to queue for approval.
    if (reason === "APPS_NOT_APPROVED") return;
    if (!this.recordPending(requester)) return;
    this.options.logger?.warn(
      `${printable(labelOf(requester))} asks to use this machine; check the request with 'vibe desk status' and approve it there`,
    );
    this.host?.audit?.emit("desk.consent.requested", {
      ...holderOf(requester).audit,
      ...(requester.grantId !== undefined
        ? {
            grantId: requester.grantId,
            grantVersion: requester.grantVersion,
          }
        : {}),
      reason,
    });
  }

  /** The refusal for a requester the person has not approved. */
  private consentRefusal(requester: DeskRequester, reason: string): Refusal {
    const who = labelOf(requester);
    if (isSubject(requester)) {
      return {
        ok: false,
        code: "CONSENT_REQUIRED",
        message:
          reason === "VERSION_CHANGED"
            ? `${who} has a new version; the person at this machine must approve it`
            : reason === "GRANT_CHANGED"
              ? `the grant for ${who} changed; the person at this machine must approve it again`
              : reason === "APPS_NOT_APPROVED"
                ? `none of the apps requested by ${who} are on the approved list`
                : `the person at this machine has not approved ${who}`,
      };
    }
    return {
      ok: false,
      code: "LOCAL_CONSENT_OFF",
      message:
        reason === "GRANT_CHANGED"
          ? `the grant for ${who} changed; the person at this machine must approve it again`
          : `the person at this machine has not approved ${who}`,
    };
  }

  /** The refusal while another holder is in control; null when none is. */
  private busyRefusal(
    requester: DeskRequester,
    lease: { deskId: string; fencingToken: bigint } | undefined,
  ): Refusal | null {
    this.expireIdle();
    const session = this.session;
    if (!session || sameHolder(session.requester, requester)) return null;
    if (isSubject(session.requester) && isSubject(requester)) {
      const held = lease && session.leases.get(lease.deskId);
      const newer = held && lease.fencingToken > held.fencingToken;
      if (newer || !this.inForce(session)) return null;
    }
    const other =
      session.holder.kind === "workflow"
        ? session.stewardName
        : isSubject(requester)
          ? `Steward ${session.stewardName}`
          : `another Steward (${session.stewardName})`;
    return {
      ok: false,
      code: isSubject(requester) ? "DESK_UNAVAILABLE" : "LOCAL_CONSENT_OFF",
      message: `${other} is in control of this machine`,
    };
  }

  /**
   * Shell needs the person's own yes (`--allow-shell`, BOFF-18646). For a
   * FluidGrids subject so does writing a file (DR5b).
   */
  private shellRefusal(
    requester: DeskRequester,
    permit: Permit,
    action: DeskAction,
  ): Refusal | null {
    if (permit.shell) return null;
    if (isSubject(requester)) {
      return action.type === "shell" ||
        action.type === "write_file" ||
        opensShell(action)
        ? {
            ok: false,
            code: "SHELL_NOT_ALLOWED",
            message:
              "the person at this machine has not allowed this workflow to run shell commands or write files",
          }
        : null;
    }
    return action.type === "shell" || opensShell(action)
      ? {
          ok: false,
          code: "LOCAL_CONSENT_OFF",
          message:
            "the person at this machine has not allowed this Steward to run shell commands",
        }
      : null;
  }

  /**
   * Checks 1 to 5 above. {@link run} starts or keeps the session once the
   * request's token also passes the desk's fence.
   */
  async authorize(
    requester: DeskRequester,
    provider: string | undefined,
    action: DeskAction,
    signal: AbortSignal,
    lease?: { deskId: string; fencingToken: bigint },
  ): Promise<
    | {
        ok: true;
        provider: string;
        /** The name the person approved, shown while this holder is in control. */
        approvedName: string;
        /** The approval that allowed it; a replaced approval differs. */
        revision: string;
        appScope?: DeskAppScope;
      }
    | Refusal
  > {
    const manager = this.options.manager;
    const holder = holderOf(requester);
    const who = labelOf(requester);
    const fileState = this.options.store.read();
    if (fileState.killSwitch || manager.killSwitchEngaged) {
      return {
        ok: false,
        code: "KILL_SWITCH",
        message: "the kill switch is engaged",
      };
    }

    // The person's master switch comes before anything a remote request may
    // record, log or show (BOFF-18646).
    if (!(await manager.remoteControlOn())) {
      return {
        ok: false,
        code: "LOCAL_CONSENT_OFF",
        message: "remote control is off on this machine",
      };
    }

    const consent = this.permitOf(requester);
    if (!consent.ok) {
      this.askForConsent(requester, consent.reason);
      return this.consentRefusal(requester, consent.reason);
    }
    const { permit } = consent;

    const busy = this.busyRefusal(requester, lease);
    if (busy) return busy;

    let name: string;
    try {
      name = await manager.resolveProviderName(provider);
    } catch (err) {
      if (err instanceof DeskManagerError) {
        return { ok: false, code: "DESK_OFFLINE", message: err.message };
      }
      throw err;
    }

    const shell = this.shellRefusal(requester, permit, action);
    if (shell) {
      this.options.logger?.warn(
        `desk action refused for ${who}: ${action.type === "shell" ? "shell commands are" : `${action.type} is`} not allowed`,
      );
      this.host?.audit?.emit("desk.shell.refused", {
        ...holder.audit,
        provider: name,
      });
      return shell;
    }

    const shortcut = this.checkShortcut(name, action, holder);
    if (shortcut) {
      this.options.logger?.warn(
        `desk action refused for ${who}: ${shortcut.message}`,
      );
      this.host?.audit?.emit("desk.key.refused", {
        ...holder.audit,
        provider: name,
        action: action.type,
        combo: shortcut.combo,
      });
      return {
        ok: false,
        code: "LOCAL_CONSENT_OFF",
        message: shortcut.message,
      };
    }

    const apps = await this.checkApps(
      permit.apps,
      name,
      action,
      signal,
      holder,
    );
    if (!apps.ok && apps.outdated) {
      // Not a consent or app refusal: the provider plugin needs an update
      // before it may run this action on a person's own machine.
      this.options.logger?.warn(
        `desk action refused for ${who}: ${apps.message}`,
      );
      this.host?.audit?.emit("desk.provider.outdated", {
        ...holder.audit,
        provider: name,
        action: action.type,
      });
      return { ok: false, code: "DESK_OFFLINE", message: apps.message };
    }
    if (!apps.ok) {
      this.options.logger?.warn(
        `desk action refused for ${who}: ${apps.message}`,
      );
      this.host?.audit?.emit("desk.app.refused", {
        ...holder.audit,
        provider: name,
        action: action.type,
        app: apps.app,
      });
      // The name of an app the person has in front stays on this machine
      // (log and audit); the caller learns only that it is not approved.
      return {
        ok: false,
        code: "LOCAL_CONSENT_OFF",
        message: apps.callerMessage ?? apps.message,
      };
    }

    return {
      ok: true,
      provider: name,
      approvedName: printable(permit.name),
      revision: permit.revision,
      ...(apps.scope ? { appScope: apps.scope } : {}),
    };
  }

  /**
   * The recorder and the picker (P2-04b): may this requester watch the
   * screen and the input on it now? The checks of {@link authorize} that do
   * not depend on an action, in its order: kill switch, remote control,
   * consent (an unapproved requester is recorded as waiting), another holder
   * in control. Watching starts no session and moves no fence.
   */
  async permitWatch(
    requester: DeskRequester,
    provider: string | undefined,
    lease?: { deskId: string; fencingToken: bigint },
  ): Promise<
    | {
        ok: true;
        provider: string;
        revision: string;
        /** Null: every app. */
        apps: string[] | null;
        appScope?: DeskAppScope;
        /** Ids for the audit trail: never a name. */
        audit: Record<string, string>;
      }
    | Refusal
  > {
    const manager = this.options.manager;
    if (this.options.store.read().killSwitch || manager.killSwitchEngaged) {
      return {
        ok: false,
        code: "KILL_SWITCH",
        message: "the kill switch is engaged",
      };
    }
    if (!(await manager.remoteControlOn())) {
      return {
        ok: false,
        code: "LOCAL_CONSENT_OFF",
        message: "remote control is off on this machine",
      };
    }
    const consent = this.permitOf(requester);
    if (!consent.ok) {
      this.askForConsent(requester, consent.reason);
      return this.consentRefusal(requester, consent.reason);
    }
    const busy = this.busyRefusal(requester, lease);
    if (busy) return busy;
    let name: string;
    try {
      name = await manager.resolveProviderName(provider);
    } catch (err) {
      if (err instanceof DeskManagerError) {
        return { ok: false, code: "DESK_OFFLINE", message: err.message };
      }
      throw err;
    }
    const { permit } = consent;
    const exempt = this.appScopeExempt(name);
    const scoped = !exempt && permit.apps !== null;
    // Watching reads labels and pixels anywhere on the screen, so a desk
    // that cannot keep them to the approved apps is not watched at all, as
    // the live view does with such a desk.
    if (scoped && !manager.enforcesAppScope(name)) {
      const kind = manager.kindOf(name) ?? name;
      return {
        ok: false,
        code: "DESK_OFFLINE",
        message: `the ${kind} desk cannot keep the recorder and the picker to the approved apps; update the provider plugin`,
      };
    }
    return {
      ok: true,
      provider: name,
      revision: permit.revision,
      apps: exempt ? null : permit.apps,
      ...(scoped && permit.apps !== null
        ? { appScope: { apps: [...permit.apps] } }
        : {}),
      audit: { ...holderOf(requester).audit },
    };
  }

  /**
   * Synchronous check for whether a watch begun under `revision` may still
   * proceed right now (kill switch, remote control master switch, consent
   * revision, busy). Does not re-read async host config; pair with
   * {@link watchEnded} for full async refresh checks.
   */
  watchEndedSync(
    requester: DeskRequester,
    revision: string,
  ): "kill_switch" | "remote_control_off" | "consent_revoked" | "busy" | null {
    const manager = this.options.manager;
    try {
      if (this.options.store.read().killSwitch || manager.killSwitchEngaged) {
        return "kill_switch";
      }
      if (!manager.remoteControlCached) {
        return "remote_control_off";
      }
      const verdict = this.permitOf(requester);
      if (!verdict.ok || verdict.permit.revision !== revision) {
        return "consent_revoked";
      }
      if (this.busyRefusal(requester, undefined)) return "busy";
      return null;
    } catch {
      return "kill_switch";
    }
  }

  /**
   * Why a watch begun under `revision` must end now, or null while it may go
   * on: the kill switch, remote control turned off, the approval withdrawn or
   * replaced, or another holder in control of the machine.
   */
  async watchEnded(
    requester: DeskRequester,
    revision: string,
  ): Promise<
    "kill_switch" | "remote_control_off" | "consent_revoked" | "busy" | null
  > {
    const syncReason = this.watchEndedSync(requester, revision);
    if (syncReason) return syncReason;
    if (!(await this.options.manager.remoteControlOn())) {
      return "remote_control_off";
    }
    return null;
  }

  /**
   * Whether the app in front may be watched under `apps` (null: every app).
   * A desk whose kind holds no app scope (the managed browser) shows only
   * its own app; a desk that cannot tell which app is in front shows none.
   */
  async appVisible(
    apps: string[] | null,
    provider: string,
    signal: AbortSignal,
  ): Promise<boolean> {
    if (apps === null) return true;
    let active: DeskAppInfo | null | undefined;
    try {
      active = await this.options.manager.activeApp(
        provider,
        AbortSignal.any([
          signal,
          AbortSignal.timeout(SAFETY_LIMITS.activeAppTimeoutMs),
        ]),
      );
    } catch {
      return false;
    }
    return active ? appAllowed({ apps }, active) : false;
  }

  /** Whether a provider's kind holds no app scope (the managed browser). */
  private appScopeExempt(provider: string): boolean {
    const kind = this.options.manager.kindOf(provider);
    return kind !== undefined && APP_SCOPE_EXEMPT_KINDS.has(kind);
  }

  /** The app scope for a provider that holds one, else none. */
  private scopeFor(
    approval: Pick<Approval, "apps">,
    provider: string,
  ): { ok: true; scope?: DeskAppScope } {
    return this.options.manager.enforcesAppScope(provider)
      ? { ok: true, scope: { apps: [...approval.apps] } }
      : { ok: true };
  }

  /**
   * A `key` action whose combination the operating system or window manager
   * handles before the app in front (BOFF-18641): it could open or switch to
   * an app outside the allow list, so it is refused on every desktop desk.
   */
  /**
   * Record a request for the person to see. The daemon fails fast on a
   * held consent-file lock; the request is then recorded on its next try.
   */
  private recordPending(requester: DeskRequester): boolean {
    try {
      return isSubject(requester)
        ? this.options.store.recordPendingSubject(requester)
        : this.options.store.recordPending(requester);
    } catch (err) {
      if (!(err instanceof ConsentError)) throw err;
      this.options.logger?.warn(
        `could not record the request of ${printable(labelOf(requester))}: ${err.message}`,
      );
      return false;
    }
  }

  private checkShortcut(
    provider: string,
    action: DeskAction,
    holder: DeskHolder,
  ): { combo: string; message: string } | null {
    if (action.type !== "key") return null;
    const kind = this.options.manager.kindOf(provider);
    if (kind !== undefined && APP_SCOPE_EXEMPT_KINDS.has(kind)) return null;
    const hit = firstSystemShortcut(action.keys, shortcutPlatform(kind));
    if (!hit) return null;
    const combo = printableCombo(hit.combo).slice(0, MAX_AUDIT_COMBO);
    return {
      combo,
      message: `key combination '${combo}' is ${hit.reason} that the system handles, not the app in front; a ${holder.noun} may not press it`,
    };
  }

  private async checkApps(
    apps: string[] | null,
    provider: string,
    action: DeskAction,
    signal: AbortSignal,
    holder: DeskHolder,
  ): Promise<
    | { ok: true; scope?: DeskAppScope }
    | {
        ok: false;
        message: string;
        app: string;
        outdated?: true;
        /** What the caller is told, when it must not see `message`. */
        callerMessage?: string;
      }
  > {
    const kind = this.options.manager.kindOf(provider);
    if (kind !== undefined && APP_SCOPE_EXEMPT_KINDS.has(kind))
      return { ok: true };
    if (FOLDER_ACTIONS.has(action.type)) return { ok: true };
    // A workspace robot the person enrolled for every app: nothing to hold.
    if (apps === null) return { ok: true };
    const approval = { apps };

    for (const app of targetApps(action)) {
      if (!appAllowed(approval, app)) {
        return {
          ok: false,
          app,
          message: notOnAllowList(app),
        };
      }
    }
    // Focusing an allowed app is how a Steward gets out of a disallowed one.
    if (
      action.type === "focus_window" ||
      (scopedAnywhere(action) &&
        this.options.manager.enforcesAppScope(provider))
    )
      return this.scopeFor(approval, provider);

    const timeout = AbortSignal.timeout(SAFETY_LIMITS.activeAppTimeoutMs);
    let active: DeskAppInfo | null | undefined;
    try {
      active = await this.options.manager.activeApp(
        provider,
        AbortSignal.any([signal, timeout]),
      );
    } catch (err) {
      return {
        ok: false,
        app: "unknown",
        message: `could not tell which app is in front: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (active === undefined) {
      return {
        ok: false,
        app: "unknown",
        message: `the ${kind ?? provider} desk cannot report the app in front, so the app allow list cannot be enforced`,
      };
    }
    if (active === null) {
      return {
        ok: false,
        app: "none",
        message: "no app is in front; focus an allowed app first",
      };
    }
    if (!appAllowed(approval, active)) {
      return {
        ok: false,
        app: describeApp(active),
        message: notOnAllowList(describeApp(active)),
        callerMessage: frontAppRefused(holder),
      };
    }
    if (
      !this.options.manager.enforcesAppScope(provider) &&
      !frontAppOnly(action)
    ) {
      return {
        ok: false,
        app: "unknown",
        outdated: true,
        message: `the ${kind ?? provider} desk cannot keep ${action.type} to the approved apps; update the provider plugin`,
      };
    }
    return this.scopeFor(approval, provider);
  }

  /** Run an authorized request through the manager (the desk guard). */
  async run(
    requester: DeskRequester,
    provider: string | undefined,
    request: DeskActRequest,
    signal: AbortSignal,
  ): Promise<DeskRemoteResult> {
    return this.perform(requester, provider, request, signal, (name, options) =>
      this.options.manager.act(request, name, options),
    );
  }

  /**
   * One action of a script running on this machine (P2-04a), through the
   * same checks as {@link run}. `track` hears when the provider's own call
   * ends, which can be after a stopped action was answered.
   */
  async runInJob(
    requester: DeskRequester,
    provider: string,
    job: DeskRunContext,
    action: DeskAction,
    step: DeskRunStep,
    signal: AbortSignal,
    track: (ended: Promise<void>) => void,
    extra?: {
      /** Checked synchronously right before backend dispatch (e.g. secret expiry). */
      extraAdmit?: () => string | null;
      /** Narrow the provider `appScope` to these apps (never widens). */
      narrowApps?: readonly string[];
      /** Desktop window binding forwarded to providers that enforce it at input time. */
      expectedWindow?: DesktopWindowBinding;
      /** Exact backend instance pinned before window verification (H5). */
      pinnedBackend?: DeskBackend;
      /** Exact wrapper generation pinned before window verification (H5). */
      pinnedWrapperGeneration?: number;
      /** True when the verified backend must enforce atomic expectedWindow on type (H5). */
      requireAtomicExpectedWindow?: boolean;
      /** Scrubber applied to any provider refusal text before logging. */
      scrubText?: (text: string) => string;
    },
  ): Promise<DeskRemoteResult> {
    const request = {
      deskId: job.request.deskId,
      fencingToken: job.fencingToken(),
      action,
    };
    const result = await this.perform(
      requester,
      provider,
      request,
      signal,
      (name, options) => {
        let appScope = options.appScope;
        if (extra?.narrowApps && extra.narrowApps.length > 0) {
          if (!this.options.manager.enforcesAppScope(name)) {
            const kind = this.options.manager.kindOf(name) ?? name;
            return Promise.resolve({
              ok: false,
              provenance: "UNTRUSTED",
              error: {
                code: "DESK_OFFLINE",
                message: `the ${kind} desk cannot enforce narrowed app scope; refusing action`,
              },
            });
          }
          const narrow = normalizeApps(extra.narrowApps);
          if (appScope) {
            const intersected = intersectApps(appScope.apps, narrow);
            if (intersected.length === 0) {
              return Promise.resolve({
                ok: false,
                provenance: "UNTRUSTED",
                error: {
                  code: "LOCAL_CONSENT_OFF",
                  message: "no approved app matches the narrowed app scope",
                },
              });
            }
            appScope = { apps: intersected };
          } else {
            appScope = { apps: narrow };
          }
        }
        return this.options.manager.actInRun(name, job, action, step, {
          ...options,
          ...(appScope ? { appScope } : {}),
          ...(extra?.expectedWindow
            ? { expectedWindow: extra.expectedWindow }
            : {}),
          ...(extra?.pinnedBackend
            ? { pinnedBackend: extra.pinnedBackend }
            : {}),
          ...(extra?.pinnedWrapperGeneration !== undefined
            ? { pinnedWrapperGeneration: extra.pinnedWrapperGeneration }
            : {}),
          ...(extra?.requireAtomicExpectedWindow !== undefined
            ? {
                requireAtomicExpectedWindow: extra.requireAtomicExpectedWindow,
              }
            : {}),
          admit: () => options.admit() ?? extra?.extraAdmit?.() ?? null,
          track,
        });
      },
      extra?.scrubText,
    );
    if (action.type !== "list_windows" || !result.windows) return result;
    // A window title of an app outside the list stays on this machine.
    const verdict = this.permitOf(requester);
    const apps = verdict.ok ? verdict.permit.apps : [];
    return apps === null || this.options.manager.kindOf(provider) === "browser"
      ? result
      : {
          ...result,
          windows: result.windows.filter((w) =>
            appAllowed(
              { apps },
              {
                name: w.app,
                ...(w.processName ? { bundleId: w.processName } : {}),
              },
            ),
          ),
        };
  }

  /**
   * Whether the person allows this requester to run a script now; if not,
   * the request is recorded as waiting, as {@link authorize} does.
   */
  permitRun(
    requester: DeskRequester,
  ): { ok: true; shell: boolean } | { ok: false; message: string } {
    const verdict = this.permitOf(requester);
    if (verdict.ok) return { ok: true, shell: verdict.permit.shell };
    this.askForConsent(requester, verdict.reason);
    return {
      ok: false,
      message: this.consentRefusal(requester, verdict.reason).message,
    };
  }

  /** Why another holder keeps a script from starting; null when none does. */
  scriptBlockedBy(
    requester: DeskRequester,
    lease: { deskId: string; fencingToken: bigint },
  ): string | null {
    return this.busyRefusal(requester, lease)?.message ?? null;
  }

  /**
   * A script starts, or gets the desk back after a pause: its holder is in
   * control until the returned function is called. With `leave` that ends
   * the session too (once no other script is running); without it the session
   * stays until it is idle, so an interactive holder can follow up. False when
   * the approval was withdrawn meanwhile.
   */
  beginScript(
    requester: DeskRequester,
    lease: { deskId: string; provider: string; fencingToken: bigint },
  ): ((leave?: boolean) => void) | false {
    const verdict = this.permitOf(requester);
    if (!verdict.ok) return false;
    const acquired = this.startOrTouch(
      requester,
      {
        name: printable(verdict.permit.name),
        revision: verdict.permit.revision,
      },
      lease,
    );
    acquired.runningScripts += 1;
    let released = false;
    return (leave = false) => {
      if (released) return;
      released = true;
      acquired.runningScripts = Math.max(0, acquired.runningScripts - 1);
      if (this.session !== acquired) {
        return;
      }
      // The idle time counts from the script's end, not its last action.
      this.session.lastActionAt = this.now();
      if (leave && acquired.runningScripts === 0) {
        this.endSession("script_ended");
      }
    };
  }

  private async perform(
    requester: DeskRequester,
    provider: string | undefined,
    request: Pick<DeskActRequest, "deskId" | "fencingToken" | "action">,
    signal: AbortSignal,
    dispatch: (
      provider: string,
      options: {
        signal: AbortSignal;
        appScope?: DeskAppScope;
        admit: () => string | null;
      },
    ) => Promise<DeskActResult>,
    scrubText?: (text: string) => string,
  ): Promise<DeskRemoteResult> {
    const holder = holderOf(requester);
    const token = BigInt(request.fencingToken);
    const lease = { deskId: request.deskId, fencingToken: token };
    const verdict = await this.authorize(
      requester,
      provider,
      request.action,
      signal,
      lease,
    );
    if (!verdict.ok) return refusal(verdict.code, verdict.message);
    // A lease that was fenced out (the person took control, a takeover, a
    // newer lease) must not bring the session and its indicator back; the
    // guard would refuse the action anyway.
    // The checks below and startOrTouch run without an await in between, so
    // the person's input cannot land between the check and the session.
    if (this.preempted.get(holder.key)?.has(String(token))) {
      return refusal(
        "LEASE_PREEMPTED",
        "the person at this machine took control from this lease; it needs a new lease",
      );
    }
    let fence: bigint | null;
    try {
      fence = this.options.manager.fenceNow(verdict.provider, request.deskId);
    } catch (err) {
      if (err instanceof DeskManagerError) {
        return refusal("DESK_OFFLINE", err.message);
      }
      throw err;
    }
    if (fence !== null && token < fence) {
      return refusal(
        "STALE_FENCING_TOKEN",
        `fencing token ${request.fencingToken} is below the desk's fence`,
      );
    }
    // authorize awaited the provider; look again at what may have changed
    // meanwhile: the kill switch, this holder's approval, and who is in
    // control (BOFF-18646).
    if (this.options.manager.killSwitchEngaged) {
      return refusal("KILL_SWITCH", "the kill switch is engaged");
    }
    const still = this.permitOf(requester);
    if (!still.ok || still.permit.revision !== verdict.revision) {
      return refusal(
        isSubject(requester) ? "CONSENT_REQUIRED" : "LOCAL_CONSENT_OFF",
        `the person at this machine changed or withdrew the approval of ${labelOf(requester)}; try again`,
      );
    }
    const busy = this.busyRefusal(requester, lease);
    if (busy) return refusal(busy.code, busy.message);
    if (signal.aborted) {
      return refusal("TIMEOUT", "the desk action was cancelled");
    }
    const stop = this.startOrTouch(
      requester,
      { name: verdict.approvedName, revision: verdict.revision },
      { ...lease, provider: verdict.provider },
    ).stop.signal;
    let consentLost = false;
    const result = await dispatch(verdict.provider, {
      signal: AbortSignal.any([signal, stop]),
      ...(verdict.appScope ? { appScope: verdict.appScope } : {}),
      // The guard still awaits config and the workspace folder: right before
      // the provider runs, the approval must still be the one that allowed it.
      admit: () => {
        const now = this.permitOf(requester);
        consentLost = !now.ok || now.permit.revision !== verdict.revision;
        return !consentLost
          ? null
          : `the person at this machine changed or withdrew the approval of ${labelOf(requester, verdict.approvedName)}; try again`;
      },
    });
    if (stop.aborted && !result.ok) {
      return sessionEndedRefusal(stop.reason, holder);
    }
    if (consentLost && isSubject(requester) && result.error) {
      return refusal("CONSENT_REQUIRED", result.error.message);
    }
    if (result.error?.code === "KILL_SWITCH") this.endSession("kill_switch");
    const refused =
      verdict.appScope && result.error?.code === "LOCAL_CONSENT_OFF"
        ? PROVIDER_REFUSAL.exec(result.error.message)
        : null;
    if (refused && result.error) {
      // The provider refused: the input would have reached an app outside
      // the list. Logged like the meta's own refusals. Other LOCAL_CONSENT_OFF
      // answers (the guard's remote-control switch) are not app refusals.
      const cleanMessage = scrubText
        ? scrubText(result.error.message)
        : result.error.message;
      const app = (scrubText ? scrubText(refused[1]!) : refused[1]!).slice(
        0,
        MAX_AUDIT_APP,
      );
      this.options.logger?.warn(
        `desk action refused for ${labelOf(requester)}: ${cleanMessage}`,
      );
      this.host?.audit?.emit("desk.app.refused", {
        ...holder.audit,
        provider: verdict.provider,
        action: request.action.type,
        app,
        by: "provider",
      });
      return {
        ...result,
        error: { ...result.error, message: targetAppRefused(holder) },
      };
    }
    return result;
  }
}

/** The answer to an action stopped because its session ended. */
function sessionEndedRefusal(
  reason: unknown,
  holder: DeskHolder,
): DeskRemoteResult {
  switch (reason) {
    case "preempted":
      return refusal(
        "LEASE_PREEMPTED",
        "the person at this machine took control",
      );
    case "kill_switch":
      return refusal("KILL_SWITCH", "the kill switch is engaged");
    case "superseded":
      return refusal("LEASE_PREEMPTED", "a newer lease took over this desk");
    case "stopped":
      return refusal("DESK_OFFLINE", "the desk plugin is stopping");
    default:
      return refusal(
        holder.kind === "workflow" ? "CONSENT_REQUIRED" : "LOCAL_CONSENT_OFF",
        `the person at this machine ended this ${holder.noun}'s session`,
      );
  }
}

export const SESSION_FILE = "desk-session.json";

/** Record who is in control (null: nobody). Atomic, mode 0600. */
export function writeSessionState(
  file: string,
  state: DeskIndicatorState | null,
): void {
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ inControl: state })}\n`, {
    mode: 0o600,
  });
  renameSync(tmp, file);
}

/** Read what {@link writeSessionState} recorded. */
export function readSessionState(file: string): DeskIndicatorState | null {
  if (!existsSync(file)) return null;
  try {
    const raw = JSON.parse(readFileSync(file, "utf8")) as {
      inControl?: Partial<DeskIndicatorState> | null;
    };
    const s = raw.inControl;
    return s &&
      typeof s.stewardId === "string" &&
      typeof s.stewardName === "string" &&
      typeof s.since === "string"
      ? {
          stewardId: s.stewardId,
          stewardName: s.stewardName,
          since: s.since,
          ...(s.holderKind === "workflow" ? { holderKind: s.holderKind } : {}),
        }
      : null;
  } catch {
    return null;
  }
}
