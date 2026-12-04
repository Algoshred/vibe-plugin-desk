/**
 * Local consent for own-machine desks (BOFF-16567).
 *
 * The person at the machine decides which BotManor Stewards may use it, under
 * which grant, and in which apps. Their decisions live in one file in the
 * profile's data directory, `desk-consent.json` (mode 0600):
 *
 *   {
 *     "version": 1,
 *     "stewards": { "<stewardId>": { name, grantId, grantVersion, apps[], approvedAt } },
 *     "pending":  { "<stewardId>": { name, grantId, grantVersion, apps[], requestedAt } },
 *     "killSwitch": { "engaged": true, "at": "<iso>", "source": "cli" },
 *     "pauseOnInput": { "steward": false, "workflow": true }
 *   }
 *
 * Consent is tied to the grant: a Steward whose grant id or version changed
 * needs a new approval. Only the person grants consent: through `vibe desk`
 * on the machine, which writes this file, or the agent's own authenticated
 * HTTP API. Nothing that arrives over the BotManor command channel can write
 * an approval; a request from an unapproved Steward only records itself as
 * pending, so the person can see who asked.
 *
 * `pauseOnInput` holds the person's own choice, per holder kind, of whether
 * their own mouse or keyboard input pauses an automation session
 * (S-16567). A kind the person never set takes its default
 * ({@link PAUSE_ON_INPUT_DEFAULTS}). Like approvals, it is written only on
 * the machine: by `vibe desk pause-on-input`, or by the agent's HTTP API
 * from a loopback peer with no proxy or tunnel headers. The bridge cannot
 * change it.
 *
 * The daemon and the CLI are separate processes. Every write takes a lock
 * file next to the consent file, re-reads the file and replaces it
 * atomically (write to a temp file, then rename), so a request recorded by
 * the daemon can never write over a kill switch or a revoke the CLI wrote a
 * moment earlier (BOFF-18646). Readers cache by modification time.
 *
 * An approval binds to the request the person reviewed: `vibe desk status`
 * shows each pending request with a digest of what it asks for
 * ({@link requestDigest}), and `approve --request <digest>` refuses when the
 * request changed since. Shell commands need their own approval
 * (`--allow-shell`): an approval for apps does not let a Steward run
 * commands on the machine.
 */
import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";

export const CONSENT_FILE = "desk-consent.json";

export interface StewardRef {
  id: string;
  name: string;
  grantId: string;
  grantVersion: string;
  /** Apps the Steward asks to use; the person may approve fewer. */
  apps: string[];
}

export interface Approval {
  name: string;
  grantId: string;
  grantVersion: string;
  /** Lower-cased app names or platform ids the Steward may act in. */
  apps: string[];
  approvedAt: string;
  /** Unique per approval: a new approval of the same grant differs. */
  revision?: string;
  /** The person also allowed shell commands (off unless approved). */
  shell?: true;
}

export interface PendingRequest {
  name: string;
  grantId: string;
  grantVersion: string;
  apps: string[];
  requestedAt: string;
}

export interface KillSwitchState {
  engaged: true;
  at: string;
  source: string;
}

/**
 * Who holds an automation session on this machine: a BotManor Steward, or a
 * FluidGrids workflow run (robot). Only Steward sessions exist until the
 * FluidGrids desk run lands (P2-04a).
 */
export type HolderKind = "steward" | "workflow";

export const HOLDER_KINDS: readonly HolderKind[] = ["steward", "workflow"];

/**
 * Whether the person's own input pauses a session, when they never chose
 * (plan decision OD-8). FluidGrids sessions pause. Steward sessions keep
 * their behaviour until a Stewards owner agrees to change it (gate HG-7b).
 */
export const PAUSE_ON_INPUT_DEFAULTS: Readonly<Record<HolderKind, boolean>> = {
  steward: false,
  workflow: true,
};

export function isHolderKind(value: unknown): value is HolderKind {
  return value === "steward" || value === "workflow";
}

export interface ConsentState {
  version: 1;
  stewards: Record<string, Approval>;
  pending: Record<string, PendingRequest>;
  killSwitch?: KillSwitchState;
  /** When the person last released the kill switch (ISO time). */
  resumedAt?: string;
  /** Only the kinds the person set; see {@link PAUSE_ON_INPUT_DEFAULTS}. */
  pauseOnInput?: Partial<Record<HolderKind, boolean>>;
}

export type ConsentVerdict =
  | { ok: true; approval: Approval }
  | { ok: false; reason: "NOT_APPROVED" | "GRANT_CHANGED" };

const MAX_PENDING = 32;
const MAX_APPS = 64;
const MAX_FIELD = 256;

/** How long a CLI writer waits for the lock before it gives up. */
export const LOCK_WAIT_MS = 2_000;
/**
 * How long the daemon waits: it must not block its event loop (stop
 * requests, action timeouts), so it fails fast and the caller retries or
 * answers busy.
 */
export const DAEMON_LOCK_WAIT_MS = 50;
/** A lock older than this was left by a process that died mid-write. */
const LOCK_STALE_MS = 10_000;

/**
 * Whether code point `c` is a control character (C0, DEL, C1) or a Unicode
 * format character that reorders or hides text (zero-width marks, bidi
 * overrides and isolates, line and paragraph separators, BOM). A
 * Steward-supplied name or app holding one could forge what the person
 * reads in a terminal (BOFF-18646).
 */
function unsafeCodePoint(c: number): boolean {
  return (
    c < 0x20 ||
    (c >= 0x7f && c <= 0x9f) ||
    (c >= 0x200b && c <= 0x200f) ||
    (c >= 0x2028 && c <= 0x202e) ||
    (c >= 0x2060 && c <= 0x2069) ||
    c === 0xfeff
  );
}

/** Whether `value` holds a character that can forge terminal output. */
export function hasUnsafeText(value: string): boolean {
  for (const ch of value) {
    if (unsafeCodePoint(ch.codePointAt(0) ?? 0)) return true;
  }
  return false;
}

/** `value` with every such character shown as `?`, for printing. */
export function printable(value: string): string {
  return [...value]
    .map((ch) => (unsafeCodePoint(ch.codePointAt(0) ?? 0) ? "?" : ch))
    .join("");
}

/**
 * The Steward id pattern the bridge accepts, also the ids the CLI prints in
 * a ready-to-paste command. `__proto__` is never an id.
 */
export function isStewardId(id: string): boolean {
  return /^[A-Za-z0-9._:-]{1,256}$/.test(id) && id !== "__proto__";
}

/** An own entry only: a Steward id such as `constructor` is never inherited. */
function own<T>(map: Record<string, T>, id: string): T | undefined {
  return Object.hasOwn(map, id) ? map[id] : undefined;
}

/** Create `path` with `content` if it does not exist yet; false when it does. */
function tryCreate(path: string, content = ""): boolean {
  try {
    const fd = openSync(path, "wx", 0o600);
    try {
      writeFileSync(fd, content);
    } finally {
      closeSync(fd);
    }
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw err;
  }
}

/** Whether a lock file exists and is older than {@link LOCK_STALE_MS}. */
function isStale(path: string): boolean {
  try {
    return Date.now() - statSync(path).mtimeMs > LOCK_STALE_MS;
  } catch {
    return false;
  }
}

/** Block this thread for `ms` (the CLI and the daemon write synchronously). */
function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
const empty = (): ConsentState => ({ version: 1, stewards: {}, pending: {} });

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const isText = (v: unknown): v is string =>
  typeof v === "string" && v.length > 0 && v.length <= MAX_FIELD;

/**
 * A digest of what a pending request asks for: Steward id and name, grant,
 * and apps. `vibe desk status` prints it and `approve --request` checks it,
 * so a request that changed after the person looked is not approved.
 */
export function requestDigest(
  stewardId: string,
  request: Pick<PendingRequest, "name" | "grantId" | "grantVersion" | "apps">,
): string {
  return createHash("sha256")
    .update(
      JSON.stringify([
        stewardId,
        request.name,
        request.grantId,
        request.grantVersion,
        request.apps,
      ]),
    )
    .digest("hex")
    .slice(0, 16);
}

/** What tells one approval from the next (older files have no revision). */
export function approvalRevision(approval: Approval): string {
  return approval.revision ?? `at:${approval.approvedAt}`;
}

/** Lower-cased, trimmed, deduplicated, bounded. */
export function normalizeApps(apps: readonly string[]): string[] {
  const out = new Set<string>();
  for (const app of apps) {
    const v = app.trim().toLowerCase();
    if (v && v.length <= MAX_FIELD) out.add(v);
    if (out.size >= MAX_APPS) break;
  }
  return [...out].sort();
}

function parseApps(v: unknown): string[] | null {
  if (!Array.isArray(v) || !v.every((a) => typeof a === "string")) return null;
  return normalizeApps(v);
}

function parseApproval(v: unknown): Approval | null {
  if (!isRecord(v)) return null;
  const apps = parseApps(v["apps"]);
  if (
    !isText(v["name"]) ||
    !isText(v["grantId"]) ||
    !isText(v["grantVersion"]) ||
    !isText(v["approvedAt"]) ||
    !apps
  ) {
    return null;
  }
  return {
    name: v["name"],
    grantId: v["grantId"],
    grantVersion: v["grantVersion"],
    apps,
    approvedAt: v["approvedAt"],
    ...(isText(v["revision"]) ? { revision: v["revision"] } : {}),
    ...(v["shell"] === true ? { shell: true as const } : {}),
  };
}

function parsePending(v: unknown): PendingRequest | null {
  if (!isRecord(v)) return null;
  const apps = parseApps(v["apps"]);
  if (
    !isText(v["name"]) ||
    !isText(v["grantId"]) ||
    !isText(v["grantVersion"]) ||
    !isText(v["requestedAt"]) ||
    !apps
  ) {
    return null;
  }
  return {
    name: v["name"],
    grantId: v["grantId"],
    grantVersion: v["grantVersion"],
    apps,
    requestedAt: v["requestedAt"],
  };
}

/**
 * Parse the file. Entries that do not parse are dropped; a file that is not
 * a consent file at all reads as "nothing approved and the kill switch
 * engaged", so a damaged file fails closed.
 */
export function parseConsentState(text: string): ConsentState {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    raw = null;
  }
  if (!isRecord(raw) || raw["version"] !== 1) {
    return {
      ...empty(),
      killSwitch: {
        engaged: true,
        at: new Date(0).toISOString(),
        source: "unreadable consent file",
      },
    };
  }
  const state = empty();
  if (isRecord(raw["stewards"])) {
    for (const [id, value] of Object.entries(raw["stewards"])) {
      const approval = parseApproval(value);
      if (approval && isText(id) && id !== "__proto__") {
        state.stewards[id] = approval;
      }
    }
  }
  if (isRecord(raw["pending"])) {
    for (const [id, value] of Object.entries(raw["pending"])) {
      const pending = parsePending(value);
      if (pending && isText(id) && id !== "__proto__") {
        state.pending[id] = pending;
      }
    }
  }
  const kill = raw["killSwitch"];
  if (isRecord(kill) && kill["engaged"] === true) {
    state.killSwitch = {
      engaged: true,
      at: isText(kill["at"]) ? kill["at"] : new Date(0).toISOString(),
      source: isText(kill["source"]) ? kill["source"] : "unknown",
    };
  }
  if (isText(raw["resumedAt"])) state.resumedAt = raw["resumedAt"];
  const pause = raw["pauseOnInput"];
  if (isRecord(pause)) {
    const chosen: Partial<Record<HolderKind, boolean>> = {};
    for (const kind of HOLDER_KINDS) {
      const value = pause[kind];
      if (typeof value === "boolean") chosen[kind] = value;
    }
    if (Object.keys(chosen).length > 0) state.pauseOnInput = chosen;
  }
  return state;
}

/** The setting in force for each holder kind: the person's choice, else the default. */
export function pauseOnInputOf(
  state: Pick<ConsentState, "pauseOnInput">,
): Record<HolderKind, boolean> {
  return {
    steward: state.pauseOnInput?.steward ?? PAUSE_ON_INPUT_DEFAULTS.steward,
    workflow: state.pauseOnInput?.workflow ?? PAUSE_ON_INPUT_DEFAULTS.workflow,
  };
}

export class ConsentStore {
  readonly path: string;
  private cache: { mtimeMs: number; size: number; state: ConsentState } | null =
    null;

  constructor(
    dataDir: string,
    private readonly now: () => Date = () => new Date(),
    /** {@link LOCK_WAIT_MS} for the CLI, {@link DAEMON_LOCK_WAIT_MS} in the daemon. */
    private readonly lockWaitMs: number = LOCK_WAIT_MS,
  ) {
    this.path = join(dataDir, CONSENT_FILE);
  }

  /** The current decisions. Cheap: re-reads only when the file changed. */
  read(): ConsentState {
    if (!existsSync(this.path)) {
      this.cache = null;
      return empty();
    }
    const stat = statSync(this.path);
    if (
      this.cache &&
      this.cache.mtimeMs === stat.mtimeMs &&
      this.cache.size === stat.size
    ) {
      return this.cache.state;
    }
    const state = parseConsentState(readFileSync(this.path, "utf8"));
    this.cache = { mtimeMs: stat.mtimeMs, size: stat.size, state };
    return state;
  }

  /** The lock file that serialises writers across processes. */
  get lockPath(): string {
    return `${this.path}.lock`;
  }

  /**
   * Take the writers' lock, waiting up to the store's lock wait. A lock
   * older than {@link LOCK_STALE_MS} is left from a writer that died and is
   * taken over (see {@link breakStaleLock}). Throws ConsentError when
   * another writer holds it the whole time.
   */
  private lock(): string {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const deadline = Date.now() + this.lockWaitMs;
    const token = randomUUID();
    for (;;) {
      if (tryCreate(this.lockPath, token)) return token;
      if (this.breakStaleLock()) continue;
      if (Date.now() >= deadline) {
        throw new ConsentError(
          "another process is changing the desk consent file; try again",
          "busy",
        );
      }
      pause(10);
    }
  }

  /**
   * Remove the writers' lock if it is stale. Two writers may see the same
   * stale lock; only the one holding the breaker lock looks again and
   * removes it, so a lock another writer just took is never removed. A
   * breaker left by a writer that died is stale after the same time.
   * Returns true when the caller should try to take the lock again at once.
   */
  private breakStaleLock(): boolean {
    const breaker = `${this.lockPath}.break`;
    if (!isStale(this.lockPath)) return !existsSync(this.lockPath);
    if (!tryCreate(breaker)) {
      if (isStale(breaker)) rmSync(breaker, { force: true });
      return false;
    }
    try {
      if (isStale(this.lockPath)) rmSync(this.lockPath, { force: true });
    } finally {
      rmSync(breaker, { force: true });
    }
    return true;
  }

  /** Whether the writers' lock still holds `token` (no one took it over). */
  private holds(token: string): boolean {
    try {
      return readFileSync(this.lockPath, "utf8") === token;
    } catch {
      return false;
    }
  }

  private update(change: (state: ConsentState) => void): ConsentState {
    const token = this.lock();
    const tmp = `${this.path}.${process.pid}.${randomUUID()}.tmp`;
    try {
      // Re-read from disk, not the cache: the other process may have written.
      this.cache = null;
      const state = structuredClone(this.read());
      change(state);
      writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, {
        mode: 0o600,
      });
      if (process.platform !== "win32") chmodSync(tmp, 0o600);
      // A writer stalled past the stale limit lost the lock to another one:
      // it must not write over what that writer decided.
      if (!this.holds(token)) {
        throw new ConsentError(
          "another process took over the desk consent file; try again",
          "busy",
        );
      }
      renameSync(tmp, this.path);
      return state;
    } finally {
      this.cache = null;
      rmSync(tmp, { force: true });
      if (this.holds(token)) rmSync(this.lockPath, { force: true });
    }
  }

  /** Is this Steward approved for its current grant? */
  check(
    steward: Pick<StewardRef, "id" | "grantId" | "grantVersion">,
  ): ConsentVerdict {
    const approval = own(this.read().stewards, steward.id);
    if (!approval) return { ok: false, reason: "NOT_APPROVED" };
    if (
      approval.grantId !== steward.grantId ||
      approval.grantVersion !== steward.grantVersion
    ) {
      return { ok: false, reason: "GRANT_CHANGED" };
    }
    return { ok: true, approval };
  }

  /**
   * Record that an unapproved Steward asked. Written only when something
   * changed, so a Steward retrying does not rewrite the file every time.
   * Returns true when the request is new.
   */
  recordPending(steward: StewardRef): boolean {
    const current = own(this.read().pending, steward.id);
    const apps = normalizeApps(steward.apps);
    if (
      current &&
      current.grantId === steward.grantId &&
      current.grantVersion === steward.grantVersion &&
      current.name === steward.name &&
      current.apps.join("\n") === apps.join("\n")
    ) {
      return false;
    }
    this.update((state) => {
      state.pending[steward.id] = {
        name: steward.name,
        grantId: steward.grantId,
        grantVersion: steward.grantVersion,
        apps,
        requestedAt: this.now().toISOString(),
      };
      const ids = Object.keys(state.pending);
      // Oldest requests go first when a misbehaving server floods the list.
      ids
        .sort((a, b) =>
          state.pending[a]!.requestedAt.localeCompare(
            state.pending[b]!.requestedAt,
          ),
        )
        .slice(0, Math.max(0, ids.length - MAX_PENDING))
        .forEach((id) => delete state.pending[id]);
    });
    return true;
  }

  /**
   * The person approves the Steward's pending request (its grant as it was
   * requested), for `apps` (default: the apps it asked for).
   *
   * `request` is the digest the person saw ({@link requestDigest}); when
   * given, the approval is refused if the request changed since. The check
   * and the write happen under the writers' lock, so a request recorded in
   * between cannot slip in. `allowShell` also lets the Steward run shell
   * commands in the workspace folder.
   */
  approve(
    stewardId: string,
    apps?: readonly string[],
    options: { request?: string; allowShell?: boolean } = {},
  ): Approval {
    const approvals: Approval[] = [];
    this.update((state) => {
      const pending = own(state.pending, stewardId);
      if (!pending) {
        throw new ConsentError(
          `no pending request from Steward '${stewardId}'; it must ask first`,
        );
      }
      if (
        options.request !== undefined &&
        options.request.trim().toLowerCase() !==
          requestDigest(stewardId, pending)
      ) {
        throw new ConsentError(
          `the request from Steward '${stewardId}' changed after you looked at it; run 'vibe desk status' and check it again`,
          "changed",
        );
      }
      const approval: Approval = {
        name: pending.name,
        grantId: pending.grantId,
        grantVersion: pending.grantVersion,
        apps: normalizeApps(apps ?? pending.apps),
        approvedAt: this.now().toISOString(),
        revision: randomUUID(),
        ...(options.allowShell ? { shell: true as const } : {}),
      };
      approvals.push(approval);
      state.stewards[stewardId] = approval;
      delete state.pending[stewardId];
    });
    return approvals[0]!;
  }

  /** Withdraw a Steward's consent (and drop its pending request). */
  revoke(stewardId: string): boolean {
    const state = this.read();
    if (
      own(state.stewards, stewardId) === undefined &&
      own(state.pending, stewardId) === undefined
    ) {
      return false;
    }
    this.update((s) => {
      delete s.stewards[stewardId];
      delete s.pending[stewardId];
    });
    return true;
  }

  /**
   * Press the kill switch. Every approval is withdrawn as well: after a kill,
   * each Steward needs a fresh approval.
   */
  engageKillSwitch(source: string): void {
    this.update((state) => {
      state.killSwitch = {
        engaged: true,
        at: this.now().toISOString(),
        source,
      };
      state.stewards = {};
    });
  }

  /**
   * Release the kill switch. With `withdrawApprovals` (a kill that was held
   * only in memory, its file write having failed), every approval is
   * withdrawn in the same write, as the kill itself would have done.
   */
  /**
   * Settle a kill switch the daemon held only in memory since `at`, in one
   * locked write: already on disk, nothing to do; released by the person
   * after `at`, withdraw the approvals the kill would have withdrawn; else
   * write the kill now.
   */
  settleKill(source: string, at: string): "on-disk" | "released" | "engaged" {
    let outcome: "on-disk" | "released" | "engaged" = "engaged";
    this.update((state) => {
      if (state.killSwitch) {
        outcome = "on-disk";
      } else if (state.resumedAt !== undefined && state.resumedAt >= at) {
        outcome = "released";
        state.stewards = {};
      } else {
        state.killSwitch = { engaged: true, at, source };
        state.stewards = {};
      }
    });
    return outcome;
  }

  releaseKillSwitch(withdrawApprovals = false): void {
    this.update((state) => {
      delete state.killSwitch;
      state.resumedAt = this.now().toISOString();
      if (withdrawApprovals) state.stewards = {};
    });
  }

  /** Whether the person's input pauses a session, per holder kind. */
  pauseOnInput(): Record<HolderKind, boolean> {
    return pauseOnInputOf(this.read());
  }

  /** Record the person's choice for one holder kind. */
  setPauseOnInput(kind: HolderKind, on: boolean): Record<HolderKind, boolean> {
    return pauseOnInputOf(
      this.update((state) => {
        state.pauseOnInput = { ...state.pauseOnInput, [kind]: on };
      }),
    );
  }
}

/**
 * A consent operation the person asked for could not be done: `missing` (no
 * such request), `changed` (the request changed after they looked) or `busy`
 * (another process holds the writers' lock).
 */
export class ConsentError extends Error {
  constructor(
    message: string,
    readonly kind: "missing" | "changed" | "busy" = "missing",
  ) {
    super(message);
    this.name = "ConsentError";
  }
}
