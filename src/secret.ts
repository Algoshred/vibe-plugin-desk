/**
 * Job-scoped `desk-secret` resolver, desktop window binding verification,
 * buffer zeroing, and secret scrubbing (RPA plan package P2-17c, BOFF-19880;
 * desk contract v3 section 7.4; threat review DR4).
 *
 * Security invariants:
 * - A secret value never enters a job payload, checkpoint, event, log, error
 *   message, or screenshot mask metadata.
 * - One-time references (`desk.secret.redeem { jobId, ref, stepId }`) are
 *   job-scoped, step-bound, single-use, and redeemed ONLY after `step_started`
 *   for that step has been flushed on the live bridge connection.
 * - Desktop `expectedOrigin` / `expectedWindow` bindings
 *   (`{ app, windowTitle?, processName }`) are verified against the live
 *   focused/target window across Windows, macOS, and Linux before typing any
 *   secret character; any mismatch or unverifiable window fails closed without
 *   typing.
 * - Secret bytes are kept in a mutable `Uint8Array` and zeroed (`fill(0)`)
 *   immediately in `finally` blocks after use or on abort/disposal.
 */
import type {
  DeskBounds,
  DeskJobEvent,
  DeskMatch,
  DeskTarget,
  DeskWindow,
} from "@vibecontrols/plugin-sdk/desk";

import type { DeskAppInfo } from "./manager.js";
import type {
  DeskSecretRedeemResponse,
  JobBridge,
  JobEvents,
} from "./run-events.js";
import {
  type LocalVaultDestination,
  type LocalVaultErrorCode,
  type LocalVaultFailureReason,
  type LocalVaultResolver,
  type MachineVaultRef,
  parseMachineVaultRef,
} from "./secrets/local-vault.js";

/** Provider type compatible with `vibe-plugin-desk-browser` secret lookup. */
export const DESK_SECRET_PROVIDER_TYPE = "desk-secret";

/** Redaction sentinel placed wherever a secret value or reference is scrubbed. */
export const SECRET_REDACTED = "[REDACTED]";

/** Maximum decoded secret byte length accepted on redeem (16 KiB). */
export const MAX_SECRET_BYTES = 16 * 1024;

/** Maximum character length for a window binding field. */
export const MAX_BINDING_CHARS = 1_024;

/** Maximum remembered secret/ref patterns per job before fail-closed redaction. */
const MAX_SCRUB_PATTERNS = 4_096;

/** Minimum length for opaque secret reference redaction patterns. */
const MIN_REF_PATTERN_LENGTH = 3;

const PATH_SEP = /[/\\]/;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/** Desktop platform families for window-binding normalization. */
export type DesktopOs = "windows" | "macos" | "linux";

/** Desktop window binding checked before typing a secret (contract section 7.4). */
export interface DesktopWindowBinding {
  app: string;
  processName: string;
  windowTitle?: string;
}

/**
 * Provider interface shared with `vibe-plugin-desk-browser` under the
 * `desk-secret` provider type. Returning `null` refuses the fill.
 */
export interface DeskSecretResolver {
  resolve(
    secretRef: string,
    request: { origin: string; deskId: string; stepId?: string },
  ): Promise<string | null>;
}

/** Snapshot of live desktop window/app state gathered before typing a secret. */
export interface LiveDesktopState {
  /** Result of `list_windows`; undefined when the provider does not support it. */
  windows?: readonly DeskWindow[];
  /** True when `list_windows` was supported but failed or returned an error. */
  listWindowsFailed?: boolean;
  /** Result of `activeApp`; undefined when the provider does not support it. */
  activeApp?: DeskAppInfo | null;
  /** True when `activeApp` was supported but failed or threw. */
  activeAppFailed?: boolean;
}

/** Provenance of a resolved `ref` target observed from `find` or `snapshot`. */
export interface RefProvenance {
  match: DeskMatch;
  sourceTarget?: DeskTarget;
  sourceWindow?: DeskWindow;
}

export type WindowBindingFailureReason =
  | "invalid_window_binding"
  | "window_inspection_failed"
  | "unverifiable_window"
  | "unverifiable_process"
  | "unverifiable_window_title"
  | "no_focused_window"
  | "ambiguous_focused_window"
  | "window_minimized"
  | "app_mismatch"
  | "active_app_mismatch"
  | "process_mismatch"
  | "window_title_mismatch"
  | "target_mismatch"
  | "unverifiable_target";

export type WindowBindingVerdict =
  | {
      ok: true;
      matchedWindow: {
        app: string;
        processName: string;
        title?: string;
        bounds?: DeskBounds;
      };
    }
  | {
      ok: false;
      code: "ORIGIN_MISMATCH";
      reason: WindowBindingFailureReason;
      message: string;
    };

export type SecretRedeemFailureReason =
  | "resolver_closed"
  | "no_bridge"
  | "fenced"
  | "aborted"
  | "step_mismatch"
  | "ref_mismatch"
  | "already_redeemed"
  | "step_started_not_emitted"
  | "step_started_not_flushed"
  | "connection_changed"
  | "expired"
  | "empty_secret"
  | "secret_too_large"
  | "invalid_window_binding"
  | "redeem_refused"
  | "redeem_failed";

export type SecretRedeemResult =
  | {
      ok: true;
      /** Mutable UTF-8 secret bytes. Caller MUST call `zero()` in `finally`. */
      bytes: Uint8Array;
      /** Desktop window binding supplied by the server, if present. */
      expectedWindow?: DesktopWindowBinding;
      /** Server-supplied expiry timestamp (epoch ms), if present. */
      expiresAtMs?: number;
      /** Immediately zeroes `bytes` and releases the handle. */
      zero: () => void;
    }
  | {
      ok: false;
      code: "SECRET_UNAVAILABLE";
      reason: SecretRedeemFailureReason;
      message: string;
    };

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

/** Overwrite every byte of a mutable buffer with zeros. */
export function zeroBuffer(buffer: Uint8Array | null | undefined): void {
  if (!buffer) return;
  buffer.fill(0);
}

/** Allocate a fresh mutable UTF-8 byte buffer holding the secret value. */
export function encodeSecretBytes(value: string | Uint8Array): Uint8Array {
  if (value instanceof Uint8Array) {
    return new Uint8Array(value);
  }
  return encoder.encode(value);
}

/**
 * Execute `fn` with a mutable secret byte buffer and guarantee the buffer is
 * zeroed in `finally` regardless of whether `fn` resolves or throws.
 */
export async function withSecretBytes<T>(
  bytes: Uint8Array,
  fn: (bytes: Uint8Array) => Promise<T> | T,
): Promise<T> {
  try {
    return await fn(bytes);
  } finally {
    zeroBuffer(bytes);
  }
}

/** Infer the desktop OS family from a desk provider kind or host platform. */
export function desktopOsOf(providerKind: string | undefined): DesktopOs {
  const kind = providerKind?.trim().toLowerCase();
  if (kind === "windows" || kind === "win32") return "windows";
  if (kind === "macos" || kind === "darwin") return "macos";
  if (kind === "x11" || kind === "linux") return "linux";
  if (process.platform === "win32") return "windows";
  if (process.platform === "darwin") return "macos";
  return "linux";
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

const ALLOWED_BINDING_KEYS = new Set(["app", "processName", "windowTitle"]);

function validateBindingObject(
  raw: Record<string, unknown>,
):
  | { ok: true; value: DesktopWindowBinding }
  | { ok: false; reason: "invalid_window_binding"; message: string } {
  const fail = (message: string) => ({
    ok: false as const,
    reason: "invalid_window_binding" as const,
    message,
  });
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_BINDING_KEYS.has(key)) {
      return fail(`desktop window binding has unexpected field '${key}'`);
    }
  }
  const appRaw = raw["app"];
  if (typeof appRaw !== "string") {
    return fail("desktop window binding requires a non-empty app");
  }
  const app = appRaw.trim();
  if (
    app.length === 0 ||
    app.length > MAX_BINDING_CHARS ||
    hasControlChars(app)
  ) {
    return fail("desktop window binding app is empty or invalid");
  }
  const processRaw = raw["processName"];
  if (typeof processRaw !== "string") {
    return fail("desktop window binding requires a non-empty processName");
  }
  const processName = processRaw.trim();
  if (
    processName.length === 0 ||
    processName.length > MAX_BINDING_CHARS ||
    hasControlChars(processName) ||
    PATH_SEP.test(processName)
  ) {
    return fail("desktop window binding processName is empty or invalid");
  }
  const titleRaw = raw["windowTitle"];
  if (titleRaw !== undefined) {
    if (
      typeof titleRaw !== "string" ||
      titleRaw.trim().length === 0 ||
      titleRaw.length > MAX_BINDING_CHARS ||
      hasControlChars(titleRaw)
    ) {
      return fail("desktop window binding windowTitle is empty or invalid");
    }
    return {
      ok: true,
      value: { app, processName, windowTitle: titleRaw },
    };
  }
  return { ok: true, value: { app, processName } };
}

/**
 * Parse a desktop window binding `{ app, windowTitle?, processName }` from:
 * - a plain object (e.g. `expectedWindow` from `desk.secret.redeem`),
 * - a JSON string encoding `{ app, windowTitle?, processName }`, or
 * - a `desktop://` URI (`desktop://window?app=...&processName=...&windowTitle=...`).
 *
 * Fails closed on any malformed, missing, or non-desktop origin value.
 */
export function parseDesktopWindowBinding(
  input: unknown,
):
  | { ok: true; value: DesktopWindowBinding }
  | { ok: false; reason: "invalid_window_binding"; message: string } {
  const fail = (message: string) => ({
    ok: false as const,
    reason: "invalid_window_binding" as const,
    message,
  });
  if (isPlainRecord(input)) {
    return validateBindingObject(input);
  }
  if (typeof input !== "string") {
    return fail("desktop window binding must be an object or string");
  }
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return fail("desktop window binding is empty");
  }
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return fail("desktop window binding JSON is malformed");
    }
    if (!isPlainRecord(parsed)) {
      return fail("desktop window binding JSON must be an object");
    }
    return validateBindingObject(parsed);
  }
  if (trimmed.toLowerCase().startsWith("desktop://")) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      return fail("desktop window binding URI is malformed");
    }
    if (url.protocol !== "desktop:") {
      return fail("desktop window binding URI must use desktop://");
    }
    const appParam = url.searchParams.get("app");
    let hostApp = "";
    if (url.hostname && url.hostname.toLowerCase() !== "window") {
      try {
        hostApp = decodeURIComponent(url.hostname);
      } catch {
        return fail("desktop window binding URI host is malformed");
      }
    }
    const app = appParam ?? hostApp;
    const processName = url.searchParams.get("processName") ?? "";
    const obj: Record<string, unknown> = { app, processName };
    if (url.searchParams.has("windowTitle")) {
      obj["windowTitle"] = url.searchParams.get("windowTitle") ?? "";
    }
    return validateBindingObject(obj);
  }
  return fail(
    "desktop expectedOrigin must be a desktop window binding { app, windowTitle?, processName }",
  );
}

/** Serialize a desktop window binding as an RFC-valid `desktop://` URI. */
export function formatDesktopWindowBindingUri(
  binding: DesktopWindowBinding,
): string {
  const params = new URLSearchParams();
  params.set("app", binding.app);
  params.set("processName", binding.processName);
  if (binding.windowTitle !== undefined) {
    params.set("windowTitle", binding.windowTitle);
  }
  return `desktop://window?${params.toString()}`;
}

function stripLivePath(value: string, os: DesktopOs): string {
  const trimmed = value.trim();
  if (os === "windows") {
    const idx = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
    return idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
  }
  const idx = trimmed.lastIndexOf("/");
  return idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
}

function normalizeOsIdentifier(
  value: string,
  os: DesktopOs,
  fromLiveOs: boolean,
): string {
  const base = fromLiveOs ? stripLivePath(value, os) : value.trim();
  const lower = base.toLowerCase();
  if (os === "windows") {
    return lower.endsWith(".exe") ? lower.slice(0, -4) : lower;
  }
  if (os === "macos") {
    return lower.endsWith(".app") ? lower.slice(0, -4) : lower;
  }
  return lower;
}

function matchesOsIdentifier(
  expected: string,
  actual: string | undefined,
  os: DesktopOs,
): boolean {
  if (actual === undefined) return false;
  const a = normalizeOsIdentifier(expected, os, false);
  const b = normalizeOsIdentifier(actual, os, true);
  return a.length > 0 && b.length > 0 && a === b;
}

function boundsContained(inner: DeskBounds, outer: DeskBounds): boolean {
  if (outer.w <= 0 || outer.h <= 0) return false;
  if (inner.w < 0 || inner.h < 0) return false;
  return (
    inner.x >= outer.x &&
    inner.y >= outer.y &&
    inner.x + inner.w <= outer.x + outer.w &&
    inner.y + inner.h <= outer.y + outer.h
  );
}

/**
 * Combine and intersect multiple desktop window bindings (for example, a
 * script-level `expectedOrigin` and a server-supplied `redeemed.expectedWindow`).
 * Never drops stricter constraints such as `windowTitle` from any binding, and
 * fails closed if two bindings contradict each other.
 */
export function mergeDesktopWindowBindings(
  bindings: readonly DesktopWindowBinding[],
  os: DesktopOs,
):
  | { ok: true; value: DesktopWindowBinding }
  | {
      ok: false;
      code: "ORIGIN_MISMATCH";
      reason: WindowBindingFailureReason;
      message: string;
    } {
  if (bindings.length === 0) {
    return {
      ok: false,
      code: "ORIGIN_MISMATCH",
      reason: "invalid_window_binding",
      message: "desktop secret_fill requires an expected window binding",
    };
  }
  let merged: DesktopWindowBinding = { ...bindings[0]! };
  for (let i = 1; i < bindings.length; i += 1) {
    const next = bindings[i]!;
    if (!matchesOsIdentifier(merged.processName, next.processName, os)) {
      return {
        ok: false,
        code: "ORIGIN_MISMATCH",
        reason: "process_mismatch",
        message:
          "desktop window bindings disagree on processName; refusing secret_fill",
      };
    }
    if (
      merged.windowTitle !== undefined &&
      next.windowTitle !== undefined &&
      merged.windowTitle !== next.windowTitle
    ) {
      return {
        ok: false,
        code: "ORIGIN_MISMATCH",
        reason: "window_title_mismatch",
        message:
          "desktop window bindings disagree on windowTitle; refusing secret_fill",
      };
    }
    const windowTitle = next.windowTitle ?? merged.windowTitle;
    // Prefer the later binding's canonical app/processName (e.g. server-authoritative
    // `redeemed.expectedWindow`) while preserving any `windowTitle` from either.
    merged = {
      app: next.app,
      processName: next.processName,
      ...(windowTitle !== undefined ? { windowTitle } : {}),
    };
  }
  return { ok: true, value: merged };
}

function checkTargetConsistency(
  binding: DesktopWindowBinding,
  target: DeskTarget | undefined,
  os: DesktopOs,
): WindowBindingVerdict | null {
  if (!target) return null;
  const fail = (message: string): WindowBindingVerdict => ({
    ok: false,
    code: "ORIGIN_MISMATCH",
    reason: "target_mismatch",
    message,
  });
  if (target.by === "point") {
    return fail(
      "secret_fill does not accept an unbound screen point target on desktop",
    );
  }
  if (target.by === "window") {
    if (!matchesOsIdentifier(binding.app, target.app, os)) {
      return fail(
        "secret_fill window target app does not match expected window binding",
      );
    }
    if (
      binding.windowTitle !== undefined &&
      target.title !== undefined &&
      target.title !== binding.windowTitle
    ) {
      return fail(
        "secret_fill window target title does not match expected window binding",
      );
    }
  } else if (target.by === "selector") {
    if (
      target.app !== undefined &&
      !matchesOsIdentifier(binding.app, target.app, os)
    ) {
      return fail(
        "secret_fill selector app does not match expected window binding",
      );
    }
    if (
      target.window?.processName !== undefined &&
      !matchesOsIdentifier(binding.processName, target.window.processName, os)
    ) {
      return fail(
        "secret_fill selector processName does not match expected window binding",
      );
    }
    if (target.window?.titleMatch === "wildcard") {
      return fail("secret_fill does not accept wildcard window title matching");
    }
    if (
      binding.windowTitle !== undefined &&
      target.window?.title !== undefined &&
      target.window.title !== binding.windowTitle
    ) {
      return fail(
        "secret_fill selector window title does not match expected window binding",
      );
    }
  }
  return null;
}

function checkRefProvenance(
  binding: DesktopWindowBinding,
  provenance: RefProvenance,
  focusedBounds: DeskBounds | undefined,
  os: DesktopOs,
  activeApp?: DeskAppInfo | null,
): WindowBindingVerdict | null {
  const fail = (
    reason: WindowBindingFailureReason,
    message: string,
  ): WindowBindingVerdict => ({
    ok: false,
    code: "ORIGIN_MISMATCH",
    reason,
    message,
  });
  const sourceTargetProblem = checkTargetConsistency(
    binding,
    provenance.sourceTarget,
    os,
  );
  if (sourceTargetProblem) return sourceTargetProblem;
  const selectorProblem = checkTargetConsistency(
    binding,
    provenance.match.selector,
    os,
  );
  if (selectorProblem) return selectorProblem;
  const sw = provenance.sourceWindow;
  if (!sw) {
    return fail(
      "unverifiable_target",
      "cannot verify which window owned the target ref; refusing secret_fill",
    );
  }
  const swAppMatchesDirect = matchesOsIdentifier(binding.app, sw.app, os);
  const swAppMatchesViaActive =
    activeApp !== undefined &&
    activeApp !== null &&
    (matchesOsIdentifier(sw.app, activeApp.name, os) ||
      matchesOsIdentifier(sw.app, activeApp.bundleId, os)) &&
    (matchesOsIdentifier(binding.app, activeApp.name, os) ||
      matchesOsIdentifier(binding.app, activeApp.bundleId, os));
  if (!swAppMatchesDirect && !swAppMatchesViaActive) {
    return fail(
      "target_mismatch",
      "resolved element belongs to a different application than the window binding",
    );
  }
  if (sw.processName === undefined || sw.processName.trim().length === 0) {
    return fail(
      "unverifiable_process",
      "could not verify the resolved element's source window processName; refusing secret_fill",
    );
  }
  if (!matchesOsIdentifier(binding.processName, sw.processName, os)) {
    return fail(
      "target_mismatch",
      "resolved element belongs to a different process than the window binding",
    );
  }
  if (binding.windowTitle !== undefined) {
    if (typeof sw.title !== "string" || sw.title.length === 0) {
      return fail(
        "unverifiable_window_title",
        "could not verify the resolved element's source window title; refusing secret_fill",
      );
    }
    if (sw.title !== binding.windowTitle) {
      return fail(
        "target_mismatch",
        "resolved element belongs to a different window title than the window binding",
      );
    }
  }
  if (!focusedBounds || focusedBounds.w <= 0 || focusedBounds.h <= 0) {
    return fail(
      "unverifiable_target",
      "cannot verify that the resolved element lies inside the focused window bounds; refusing secret_fill",
    );
  }
  if (!boundsContained(provenance.match.bounds, focusedBounds)) {
    return fail(
      "target_mismatch",
      "resolved element bounds lie outside the verified focused window",
    );
  }
  return null;
}

/**
 * Verify a desktop window binding `{ app, windowTitle?, processName }` against
 * the live focused/target window across Windows, macOS, and Linux.
 *
 * Fails closed (`ORIGIN_MISMATCH`) on any mismatch, ambiguity, minimized state,
 * or unverifiable window/process/title/target.
 */
export function verifyDesktopWindowBinding(
  binding: DesktopWindowBinding,
  live: LiveDesktopState,
  options: {
    os: DesktopOs;
    target?: DeskTarget;
    refProvenance?: RefProvenance | null;
  },
): WindowBindingVerdict {
  const { os, target, refProvenance } = options;
  const fail = (
    reason: WindowBindingFailureReason,
    message: string,
  ): WindowBindingVerdict => ({
    ok: false,
    code: "ORIGIN_MISMATCH",
    reason,
    message,
  });

  const targetProblem = checkTargetConsistency(binding, target, os);
  if (targetProblem) return targetProblem;
  if (target?.by === "ref" && !refProvenance) {
    return fail(
      "unverifiable_target",
      "cannot verify which window owns the target ref; refusing secret_fill",
    );
  }

  if (live.listWindowsFailed || live.activeAppFailed) {
    return fail(
      "window_inspection_failed",
      "could not verify the focused desktop window before typing a secret",
    );
  }

  // When `activeApp` is reported, it must agree with the expected app and
  // confirm a window is currently in front.
  if (live.activeApp !== undefined) {
    if (live.activeApp === null) {
      return fail(
        "no_focused_window",
        "no desktop application is focused; refusing secret_fill",
      );
    }
    const activeMatchesApp =
      matchesOsIdentifier(binding.app, live.activeApp.name, os) ||
      matchesOsIdentifier(binding.app, live.activeApp.bundleId, os);
    if (!activeMatchesApp) {
      return fail(
        "active_app_mismatch",
        "the focused desktop application does not match the secret's expected app",
      );
    }
  }

  if (live.windows !== undefined) {
    const focused = live.windows.filter((w) => w.focused === true);
    if (focused.length === 0) {
      return fail(
        "no_focused_window",
        "no focused desktop window matched; refusing secret_fill",
      );
    }
    if (focused.length > 1) {
      return fail(
        "ambiguous_focused_window",
        "multiple desktop windows reported focus; refusing secret_fill",
      );
    }
    const win = focused[0]!;
    if (win.state === "minimized") {
      return fail(
        "window_minimized",
        "the focused desktop window is minimized; refusing secret_fill",
      );
    }

    const winAppMatchesDirect = matchesOsIdentifier(binding.app, win.app, os);
    const winAppMatchesViaActive =
      live.activeApp !== undefined &&
      live.activeApp !== null &&
      (matchesOsIdentifier(win.app, live.activeApp.name, os) ||
        matchesOsIdentifier(win.app, live.activeApp.bundleId, os)) &&
      (matchesOsIdentifier(binding.app, live.activeApp.name, os) ||
        matchesOsIdentifier(binding.app, live.activeApp.bundleId, os));
    if (!winAppMatchesDirect && !winAppMatchesViaActive) {
      return fail(
        "app_mismatch",
        "the focused window's application does not match the secret's expected app",
      );
    }

    const observedProcess =
      win.processName !== undefined && win.processName.trim().length > 0
        ? win.processName
        : live.activeApp?.bundleId !== undefined &&
            live.activeApp.bundleId.trim().length > 0
          ? live.activeApp.bundleId
          : undefined;
    if (observedProcess === undefined) {
      return fail(
        "unverifiable_process",
        "could not verify the focused window's processName; refusing secret_fill",
      );
    }
    if (!matchesOsIdentifier(binding.processName, observedProcess, os)) {
      return fail(
        "process_mismatch",
        "the focused window's processName does not match the secret's expected processName",
      );
    }

    if (binding.windowTitle !== undefined) {
      if (typeof win.title !== "string" || win.title.length === 0) {
        return fail(
          "unverifiable_window_title",
          "could not verify the focused window's title; refusing secret_fill",
        );
      }
      if (win.title !== binding.windowTitle) {
        return fail(
          "window_title_mismatch",
          "the focused window's title does not match the secret's expected windowTitle",
        );
      }
    }

    if (refProvenance) {
      const refProblem = checkRefProvenance(
        binding,
        refProvenance,
        win.bounds,
        os,
        live.activeApp,
      );
      if (refProblem) return refProblem;
    }

    return {
      ok: true,
      matchedWindow: {
        app: win.app,
        processName: observedProcess,
        ...(win.title ? { title: win.title } : {}),
        bounds: win.bounds,
      },
    };
  }

  // Provider does not implement `list_windows`: fall back to `activeApp` ONLY
  // when `windowTitle` is not required and `bundleId` verifies `processName`.
  if (live.activeApp === undefined) {
    return fail(
      "unverifiable_window",
      "this desk cannot inspect the focused window; refusing secret_fill",
    );
  }
  if (binding.windowTitle !== undefined) {
    return fail(
      "unverifiable_window_title",
      "this desk cannot verify windowTitle without list_windows; refusing secret_fill",
    );
  }
  const active = live.activeApp;
  if (!active || !active.bundleId || active.bundleId.trim().length === 0) {
    return fail(
      "unverifiable_process",
      "could not verify processName from the focused application; refusing secret_fill",
    );
  }
  if (!matchesOsIdentifier(binding.processName, active.bundleId, os)) {
    return fail(
      "process_mismatch",
      "the focused application's process does not match the secret's expected processName",
    );
  }
  if (refProvenance) {
    const refProblem = checkRefProvenance(
      binding,
      refProvenance,
      undefined,
      os,
      active,
    );
    if (refProblem) return refProblem;
  }
  return {
    ok: true,
    matchedWindow: {
      app: active.name,
      processName: active.bundleId,
    },
  };
}

/**
 * Job-scoped scrubber that removes every resolved secret value (and common
 * encodings of it) plus every one-time secret reference from emitted events,
 * logs, errors, and screenshot mask metadata.
 */
export class SecretScrubber {
  private readonly patterns: string[] = [];
  private overflowed = false;

  /** Register a resolved secret value (as text or UTF-8 bytes) for scrubbing. */
  registerSecret(secret: string | Uint8Array): void {
    const raw = typeof secret === "string" ? secret : decoder.decode(secret);
    if (raw.length === 0) return;
    // Register every non-empty secret (including 1–2 char values) so no typed
    // secret can ever escape redaction.
    this.addPattern(raw, 1);
    const trimmed = raw.trim();
    if (trimmed !== raw && trimmed.length > 0) this.addPattern(trimmed, 1);
    const jsonEscaped = JSON.stringify(raw).slice(1, -1);
    if (jsonEscaped !== raw && jsonEscaped.length > 0) {
      this.addPattern(jsonEscaped, 1);
    }
    try {
      const uriEncoded = encodeURIComponent(raw);
      if (uriEncoded !== raw && uriEncoded.length > 0) {
        this.addPattern(uriEncoded, 1);
      }
    } catch {
      // Unpaired surrogates: raw value is still registered.
    }
    const base64 = Buffer.from(raw, "utf8").toString("base64");
    if (base64 !== raw && base64.length > 0) this.addPattern(base64, 1);
  }

  /** Register a one-time secret reference so it never leaks into logs or errors. */
  registerRef(ref: string): void {
    const trimmed = ref.trim();
    if (trimmed.length >= MIN_REF_PATTERN_LENGTH) {
      this.addPattern(trimmed, MIN_REF_PATTERN_LENGTH);
    }
  }

  private addPattern(pattern: string, minLength: number): void {
    if (pattern.length < minLength) return;
    if (this.patterns.includes(pattern)) return;
    if (this.patterns.length >= MAX_SCRUB_PATTERNS) {
      // Never evict an earlier secret: fail closed by redacting all text for
      // the rest of this job when coverage capacity is exceeded.
      this.overflowed = true;
      return;
    }
    this.patterns.push(pattern);
    // Longest first so a longer secret containing a shorter substring is
    // replaced whole instead of leaving fragments behind.
    this.patterns.sort((a, b) => b.length - a.length);
  }

  /** Replace every registered secret/ref occurrence in `text`. */
  scrubText(text: string): string {
    if (text.length === 0) return text;
    if (this.overflowed) return SECRET_REDACTED;
    if (this.patterns.length === 0) return text;
    let out = text;
    for (const pattern of this.patterns) {
      if (out.includes(pattern)) {
        out = out.split(pattern).join(SECRET_REDACTED);
      }
    }
    return out;
  }

  /** Recursively scrub every string value and object key inside an arbitrary payload. */
  scrubUnknown<T>(value: T): T {
    if (!this.overflowed && this.patterns.length === 0) return value;
    return this.walk(value, new WeakSet(), 0) as T;
  }

  private walk(value: unknown, seen: WeakSet<object>, depth: number): unknown {
    if (depth > 32) return SECRET_REDACTED;
    if (typeof value === "string") return this.scrubText(value);
    if (
      value === null ||
      value === undefined ||
      typeof value !== "object" ||
      value instanceof Uint8Array
    ) {
      return value;
    }
    if (value instanceof Error) {
      return this.scrubText(value.message);
    }
    if (seen.has(value)) return SECRET_REDACTED;
    seen.add(value);
    if (Array.isArray(value)) {
      return value.map((item) => this.walk(item, seen, depth + 1));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const cleanKey = this.scrubText(k);
      out[cleanKey] = this.walk(v, seen, depth + 1);
    }
    return out;
  }

  /** Scrub every content field of a `DeskJobEvent` before it leaves the desk. */
  scrubEvent(event: DeskJobEvent): DeskJobEvent {
    if (!this.overflowed && this.patterns.length === 0) return event;
    switch (event.kind) {
      case "log":
        return {
          ...event,
          message: this.scrubText(event.message),
          ...(event.stepId !== undefined
            ? { stepId: this.scrubText(event.stepId) }
            : {}),
        };
      case "step_warning":
        return {
          ...event,
          message: this.scrubText(event.message),
        };
      case "step_succeeded":
        return {
          ...event,
          ...(event.resolvedBy !== undefined
            ? { resolvedBy: this.scrubText(event.resolvedBy) }
            : {}),
        };
      case "step_failed":
        return {
          ...event,
          error: {
            code: event.error.code,
            message: this.scrubText(event.error.message),
            ...(event.error.detail !== undefined
              ? {
                  detail: this.scrubUnknown(event.error.detail),
                }
              : {}),
          },
        };
      case "checkpoint":
        return {
          ...event,
          vars: this.scrubUnknown(event.vars),
        };
      case "finished":
        return {
          ...event,
          ...(event.outputs !== undefined
            ? { outputs: this.scrubUnknown(event.outputs) }
            : {}),
          ...(event.failedStep !== undefined
            ? { failedStep: this.scrubText(event.failedStep) }
            : {}),
          ...(event.error !== undefined
            ? {
                error: {
                  code: event.error.code,
                  message: this.scrubText(event.error.message),
                  ...(event.error.detail !== undefined
                    ? { detail: this.scrubUnknown(event.error.detail) }
                    : {}),
                },
              }
            : {}),
        };
      case "screenshot":
        return {
          ...event,
          stepId: this.scrubText(event.stepId),
        };
      default:
        return event;
    }
  }

  /** Scrub screenshot mask metadata (labels, titles, mask regions, notes). */
  scrubMaskMetadata<T extends Record<string, unknown>>(metadata: T): T {
    return this.scrubUnknown(metadata);
  }

  /** Drop all remembered secret patterns when the job ends. */
  clear(): void {
    this.patterns.length = 0;
    this.overflowed = false;
  }
}

/** Step-bound ON_MACHINE vault reference authorized on a `desk.run` job (P5-09b). */
export interface AuthorizedOnMachineVaultRef {
  stepId: string;
  reference: MachineVaultRef;
  expectedWindow?: DesktopWindowBinding;
}

export type LocalSecretResolveFailureReason =
  | LocalVaultFailureReason
  | "resolver_closed"
  | "fenced"
  | "expired"
  | "step_mismatch"
  | "ref_mismatch"
  | "no_local_vault";

export type LocalSecretResolveResult =
  | {
      ok: true;
      /** Mutable UTF-8 secret bytes. Caller MUST call `zero()` in `finally`. */
      bytes: Uint8Array;
      /** Desktop window binding supplied with the step authorization, if present. */
      expectedWindow?: DesktopWindowBinding;
      /** Immediately zeroes `bytes` and releases the handle. */
      zero: () => void;
    }
  | {
      ok: false;
      code: LocalVaultErrorCode;
      reason: LocalSecretResolveFailureReason;
      message: string;
    };

export type SecretFillResolutionRequest =
  | {
      retrieval: "CONTROL_PLANE";
      ref: string;
      stepId: string;
      signal?: AbortSignal;
      stepDeadlineMs?: number;
      expectedAttempt?: () => boolean;
    }
  | {
      retrieval: "ON_MACHINE";
      reference: MachineVaultRef;
      stepId: string;
      expectedWindow?: DesktopWindowBinding;
      destination?: LocalVaultDestination;
      signal?: AbortSignal;
      stepDeadlineMs?: number;
      expectedAttempt?: () => boolean;
    };

export interface JobSecretResolverOptions {
  jobId: string;
  deskId: string;
  bridge: () => JobBridge | null;
  events: Pick<JobEvents, "waitStepStartedFlushed">;
  activeStepId: () => string;
  authorizedRef: (stepId: string) => string | undefined;
  isFenced: () => boolean;
  deadlineMs: number;
  scrubber: SecretScrubber;
  now?: () => number;
  /**
   * On-machine local vault resolver or live provider (P5-09b; OV1–OV5, P5-06).
   * Using a function or `refreshLocalVault` ensures policy revocations take
   * effect immediately on running and paused jobs. Never falls back to bridge.
   */
  localVault?: LocalVaultResolver | (() => LocalVaultResolver | undefined);
  /** Optional async refresh hook called before and after local vault retrieval (P5-06). */
  refreshLocalVault?: () => Promise<LocalVaultResolver | undefined>;
  /** Step-bound authorized ON_MACHINE vault reference lookup for this job. */
  authorizedLocalVaultRef?: (
    stepId: string,
  ) => AuthorizedOnMachineVaultRef | undefined;
}

/**
 * Job-scoped `desk-secret` resolver (contract section 7.4).
 *
 * Enforces:
 * 1. Job scope (`jobId` + `deskId`, invalidated on `dispose()`).
 * 2. Step binding (`stepId` must be the currently executing step and `ref`
 *    must match that step's authorized reference).
 * 3. Single use (every redeemed `ref` is marked consumed before awaiting the
 *    bridge; re-redeeming a spent ref fails closed with `SECRET_UNAVAILABLE`).
 * 4. Post-`step_started` flush ordering (waits for `step_started` to leave on
 *    the live bridge connection and verifies the connection epoch did not
 *    change before sending `desk.secret.redeem`).
 * 5. Expiry, fencing, and abort checks before and after redemption.
 * 6. Mutable `Uint8Array` buffer zeroing on release or disposal.
 */
export class JobSecretResolver {
  private closed = false;
  private readonly consumedRefs = new Set<string>();
  private readonly liveBuffers = new Set<Uint8Array>();
  private readonly now: () => number;

  constructor(private readonly options: JobSecretResolverOptions) {
    this.now = options.now ?? (() => Date.now());
  }

  /** Whether `ref` has already been consumed in this job. */
  isConsumed(ref: string): boolean {
    return this.consumedRefs.has(ref);
  }

  /** Redeem a one-time secret reference into a zeroable mutable byte buffer. */
  async redeem(request: {
    ref: string;
    stepId: string;
    signal?: AbortSignal;
    stepDeadlineMs?: number;
    /** Optional predicate verifying the caller's attempt is still the active one. */
    expectedAttempt?: () => boolean;
  }): Promise<SecretRedeemResult> {
    const fail = (
      reason: SecretRedeemFailureReason,
      message: string,
    ): SecretRedeemResult => ({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason,
      message,
    });

    const ref = request.ref;
    const stepId = request.stepId;
    if (ref.length > 0) this.options.scrubber.registerRef(ref);

    if (this.closed) {
      return fail("resolver_closed", "the secret resolver for this job ended");
    }
    if (request.signal?.aborted || request.expectedAttempt?.() === false) {
      return fail("aborted", "secret redemption was aborted");
    }
    if (this.options.isFenced()) {
      return fail("fenced", "the desk lease was fenced out before redemption");
    }
    if (this.expired(request.stepDeadlineMs)) {
      return fail("expired", "the secret reference has expired");
    }
    const activeStep = this.options.activeStepId();
    if (!stepId || !activeStep || stepId !== activeStep) {
      return fail(
        "step_mismatch",
        "secret reference may only be redeemed by its active step",
      );
    }
    // P5-14 / OV1: control-plane redemption is strictly forbidden for any step
    // authorized for ON_MACHINE retrieval.
    if (this.options.authorizedLocalVaultRef?.(stepId) !== undefined) {
      return fail(
        "ref_mismatch",
        "control-plane redemption is forbidden for an on-machine vault step",
      );
    }
    const expectedRef = this.options.authorizedRef(stepId);
    if (!expectedRef || !ref || ref !== expectedRef) {
      return fail(
        "ref_mismatch",
        "no authorized secret reference matches this step",
      );
    }
    if (this.consumedRefs.has(ref)) {
      return fail(
        "already_redeemed",
        "one-time secret reference was already redeemed",
      );
    }

    // Wait for `step_started` to flush on the live bridge connection BEFORE
    // sending `desk.secret.redeem` (contract section 7.4).
    const flushed = await this.options.events.waitStepStartedFlushed(
      stepId,
      request.signal,
    );
    if (!flushed.flushed) {
      return fail(
        flushed.reason,
        "step_started was not flushed before secret redemption",
      );
    }

    // Re-check every invariant after the async flush wait (no TOCTOU / race).
    if (this.closed) {
      return fail("resolver_closed", "the secret resolver for this job ended");
    }
    if (request.signal?.aborted || request.expectedAttempt?.() === false) {
      return fail("aborted", "secret redemption was aborted");
    }
    if (this.options.isFenced()) {
      return fail("fenced", "the desk lease was fenced out before redemption");
    }
    if (this.expired(request.stepDeadlineMs)) {
      return fail("expired", "the secret reference has expired");
    }
    if (this.options.activeStepId() !== stepId) {
      return fail("step_mismatch", "active step changed before redemption");
    }
    if (this.options.authorizedRef(stepId) !== ref) {
      return fail("ref_mismatch", "authorized secret reference changed");
    }
    if (this.consumedRefs.has(ref)) {
      return fail(
        "already_redeemed",
        "one-time secret reference was already redeemed",
      );
    }

    const bridge = this.options.bridge();
    if (!bridge || typeof bridge.redeemSecret !== "function") {
      return fail(
        "no_bridge",
        "this agent cannot redeem secret references over the bridge",
      );
    }
    if (bridge.connectionEpoch() !== flushed.epoch) {
      return fail(
        "connection_changed",
        "the bridge connection changed after step_started flushed",
      );
    }

    // Mark single-use synchronously before awaiting the network call so two
    // concurrent callers can never double-redeem the same reference.
    this.consumedRefs.add(ref);

    let raw: DeskSecretRedeemResponse | string | Uint8Array | null;
    try {
      raw = await bridge.redeemSecret(
        { jobId: this.options.jobId, ref, stepId },
        request.signal,
      );
    } catch {
      return fail("redeem_failed", "secret redemption failed over the bridge");
    }

    let secretBytes: Uint8Array | null = null;
    try {
      const parsed = this.extractPayload(raw);
      if (!parsed.ok) {
        return fail(parsed.reason, parsed.message);
      }
      secretBytes = parsed.bytes;

      // Always register with scrubber immediately so even a post-redeem
      // refusal cannot leak bytes through any later message or log.
      this.options.scrubber.registerSecret(secretBytes);

      if (
        this.closed ||
        request.signal?.aborted ||
        request.expectedAttempt?.() === false ||
        this.options.isFenced() ||
        this.options.activeStepId() !== stepId ||
        this.options.authorizedRef(stepId) !== ref
      ) {
        zeroBuffer(secretBytes);
        return fail(
          this.closed
            ? "resolver_closed"
            : request.signal?.aborted || request.expectedAttempt?.() === false
              ? "aborted"
              : this.options.isFenced()
                ? "fenced"
                : this.options.authorizedRef(stepId) !== ref
                  ? "ref_mismatch"
                  : "step_mismatch",
          "secret redemption was cancelled before delivery",
        );
      }
      if (this.expired(request.stepDeadlineMs, parsed.expiresAtMs)) {
        zeroBuffer(secretBytes);
        return fail("expired", "the secret reference has expired");
      }

      const bytes = secretBytes;
      secretBytes = null;
      this.liveBuffers.add(bytes);
      let zeroed = false;
      const zero = () => {
        if (zeroed) return;
        zeroed = true;
        zeroBuffer(bytes);
        this.liveBuffers.delete(bytes);
      };
      return {
        ok: true,
        bytes,
        ...(parsed.expectedWindow !== undefined
          ? { expectedWindow: parsed.expectedWindow }
          : {}),
        ...(parsed.expiresAtMs !== undefined
          ? { expiresAtMs: parsed.expiresAtMs }
          : {}),
        zero,
      };
    } finally {
      if (secretBytes) zeroBuffer(secretBytes);
    }
  }

  /**
   * Resolve an `ON_MACHINE` vault reference strictly through the local vault
   * adapter on this machine (P5-09b, OV1–OV5).
   *
   * Security invariants:
   * - NEVER calls `bridge.redeemSecret` or falls back to the control plane.
   * - Registers resolved secret bytes with `SecretScrubber` immediately.
   * - Tracks the mutable `Uint8Array` in `liveBuffers` and zeroes it in
   *   `finally` on abort, fencing, expiry, or `dispose()`.
   */
  async resolveLocal(request: {
    reference: MachineVaultRef;
    stepId: string;
    expectedWindow?: DesktopWindowBinding;
    destination?: LocalVaultDestination;
    signal?: AbortSignal;
    stepDeadlineMs?: number;
    expectedAttempt?: () => boolean;
  }): Promise<LocalSecretResolveResult> {
    const fail = (
      code: LocalVaultErrorCode,
      reason: LocalSecretResolveFailureReason,
      message: string,
    ): LocalSecretResolveResult => ({
      ok: false,
      code,
      reason,
      message,
    });

    const parsedRef = parseMachineVaultRef(request.reference);
    if (!parsedRef.ok) {
      return fail(
        "LOCAL_VAULT_REF_NOT_ALLOWED",
        "invalid_ref",
        parsedRef.message,
      );
    }
    const ref = parsedRef.value;
    const stepId = request.stepId;

    if (this.closed) {
      return fail(
        "LOCAL_VAULT_UNAVAILABLE",
        "resolver_closed",
        "the secret resolver for this job ended",
      );
    }
    if (request.signal?.aborted || request.expectedAttempt?.() === false) {
      return fail(
        "LOCAL_VAULT_UNAVAILABLE",
        "aborted",
        "local vault retrieval was aborted",
      );
    }
    if (this.options.isFenced()) {
      return fail(
        "LOCAL_VAULT_UNAVAILABLE",
        "fenced",
        "the desk lease was fenced out before local vault retrieval",
      );
    }
    if (this.expired(request.stepDeadlineMs)) {
      return fail(
        "LOCAL_VAULT_UNAVAILABLE",
        "expired",
        "the secret step has expired",
      );
    }
    const activeStep = this.options.activeStepId();
    if (!stepId || !activeStep || stepId !== activeStep) {
      return fail(
        "LOCAL_VAULT_REF_NOT_ALLOWED",
        "step_mismatch",
        "local vault reference may only be resolved by its active step",
      );
    }

    let expectedWindow = request.expectedWindow;
    if (this.options.authorizedLocalVaultRef) {
      const authorized = this.options.authorizedLocalVaultRef(stepId);
      if (
        !authorized ||
        authorized.reference.kind !== ref.kind ||
        authorized.reference.path !== ref.path ||
        authorized.reference.field !== ref.field
      ) {
        return fail(
          "LOCAL_VAULT_REF_NOT_ALLOWED",
          "ref_mismatch",
          "no authorized on-machine vault reference matches this step",
        );
      }
      expectedWindow = expectedWindow ?? authorized.expectedWindow;
    }

    const currentVault = async (): Promise<LocalVaultResolver | undefined> => {
      if (this.options.refreshLocalVault) {
        return this.options.refreshLocalVault();
      }
      const lv = this.options.localVault;
      return typeof lv === "function" ? lv() : lv;
    };

    const localVault = await currentVault();
    if (!localVault) {
      return fail(
        "LOCAL_VAULT_UNAVAILABLE",
        "no_local_vault",
        "no local vault resolver is configured on this machine",
      );
    }

    const remainingMs = Math.max(
      1,
      Math.min(
        this.options.deadlineMs - this.now(),
        request.stepDeadlineMs !== undefined
          ? request.stepDeadlineMs - this.now()
          : Number.POSITIVE_INFINITY,
      ),
    );
    const resolved = await localVault.resolve(ref, {
      signal: request.signal,
      timeoutMs: remainingMs,
      ...(request.destination !== undefined
        ? { destination: request.destination }
        : {}),
    });
    if (!resolved.ok) {
      // OV1: never fall back to control-plane `desk.secret.redeem`.
      return fail(resolved.code, resolved.reason, resolved.message);
    }

    let secretBytes: Uint8Array | null = resolved.bytes;
    try {
      // Register with scrubber immediately so even a post-resolve cancellation
      // cannot leak secret bytes through any log, event, or error.
      this.options.scrubber.registerSecret(secretBytes);

      // P5-06: re-check live policy after async vault lookup so any mid-flight
      // revocation zeroes the secret and refuses delivery.
      const postVault = await currentVault();
      const postAuth = postVault?.isAuthorized(ref, request.destination);
      if (!postVault || !postAuth?.ok) {
        zeroBuffer(secretBytes);
        return fail(
          "LOCAL_VAULT_REF_NOT_ALLOWED",
          postAuth && !postAuth.ok ? postAuth.reason : "ref_not_allowed",
          "local vault authorization was revoked before secret delivery",
        );
      }

      const authAfter = this.options.authorizedLocalVaultRef?.(stepId);
      const authStillMatches =
        !this.options.authorizedLocalVaultRef ||
        (authAfter !== undefined &&
          authAfter.reference.kind === ref.kind &&
          authAfter.reference.path === ref.path &&
          authAfter.reference.field === ref.field);

      if (
        this.closed ||
        request.signal?.aborted ||
        request.expectedAttempt?.() === false ||
        this.options.isFenced() ||
        this.options.activeStepId() !== stepId ||
        !authStillMatches
      ) {
        zeroBuffer(secretBytes);
        return fail(
          !authStillMatches || this.options.activeStepId() !== stepId
            ? "LOCAL_VAULT_REF_NOT_ALLOWED"
            : "LOCAL_VAULT_UNAVAILABLE",
          this.closed
            ? "resolver_closed"
            : request.signal?.aborted || request.expectedAttempt?.() === false
              ? "aborted"
              : this.options.isFenced()
                ? "fenced"
                : !authStillMatches
                  ? "ref_mismatch"
                  : "step_mismatch",
          "local vault retrieval was cancelled before delivery",
        );
      }
      if (this.expired(request.stepDeadlineMs)) {
        zeroBuffer(secretBytes);
        return fail(
          "LOCAL_VAULT_UNAVAILABLE",
          "expired",
          "the secret step expired before delivery",
        );
      }

      const bytes = secretBytes;
      secretBytes = null;
      this.liveBuffers.add(bytes);
      let zeroed = false;
      const zero = () => {
        if (zeroed) return;
        zeroed = true;
        resolved.zero();
        zeroBuffer(bytes);
        this.liveBuffers.delete(bytes);
      };
      return {
        ok: true,
        bytes,
        ...(expectedWindow !== undefined ? { expectedWindow } : {}),
        zero,
      };
    } finally {
      if (secretBytes) {
        resolved.zero();
        zeroBuffer(secretBytes);
      }
    }
  }

  /**
   * Dispatch a `secret_fill` resolution request strictly according to its
   * retrieval mode (`ON_MACHINE` vs `CONTROL_PLANE`) with zero cross-fallback.
   */
  resolveSecretFill(
    request: SecretFillResolutionRequest,
  ): Promise<SecretRedeemResult | LocalSecretResolveResult> {
    if (request.retrieval === "ON_MACHINE") {
      return this.resolveLocal({
        reference: request.reference,
        stepId: request.stepId,
        expectedWindow: request.expectedWindow,
        destination: request.destination,
        signal: request.signal,
        stepDeadlineMs: request.stepDeadlineMs,
        expectedAttempt: request.expectedAttempt,
      });
    }
    if (request.retrieval === "CONTROL_PLANE") {
      return this.redeem({
        ref: request.ref,
        stepId: request.stepId,
        signal: request.signal,
        stepDeadlineMs: request.stepDeadlineMs,
        expectedAttempt: request.expectedAttempt,
      });
    }
    // P5-14: exhaustive runtime fail-closed guard (never defaults to control plane).
    return Promise.resolve({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "invalid_ref",
      message: "unsupported secret retrieval mode",
    });
  }

  /** End this job's resolver and immediately zero any still-live secret buffers. */
  dispose(): void {
    this.closed = true;
    for (const buf of this.liveBuffers) {
      zeroBuffer(buf);
    }
    this.liveBuffers.clear();
  }

  private expired(
    stepDeadlineMs?: number,
    serverExpiresAtMs?: number,
  ): boolean {
    const now = this.now();
    if (now >= this.options.deadlineMs) return true;
    if (stepDeadlineMs !== undefined && now >= stepDeadlineMs) return true;
    if (serverExpiresAtMs !== undefined && now >= serverExpiresAtMs) {
      return true;
    }
    return false;
  }

  private extractPayload(
    raw: DeskSecretRedeemResponse | string | Uint8Array | null,
  ):
    | {
        ok: true;
        bytes: Uint8Array;
        expectedWindow?: DesktopWindowBinding;
        expiresAtMs?: number;
      }
    | { ok: false; reason: SecretRedeemFailureReason; message: string } {
    const sourceBuffer: Uint8Array | null =
      raw instanceof Uint8Array
        ? raw
        : typeof raw === "object" &&
            raw !== null &&
            raw.value instanceof Uint8Array
          ? raw.value
          : null;
    let copy: Uint8Array | null = null;
    try {
      if (raw === null || raw === undefined) {
        return {
          ok: false,
          reason: "redeem_refused",
          message: "secret reference was refused",
        };
      }
      if (typeof raw === "string" || raw instanceof Uint8Array) {
        copy = encodeSecretBytes(raw);
        const sized = this.checkSecretSize(copy);
        if (!sized.ok) return sized;
        const out = copy;
        copy = null;
        return { ok: true, bytes: out };
      }
      if (typeof raw !== "object") {
        return {
          ok: false,
          reason: "redeem_refused",
          message: "secret redemption returned an invalid response",
        };
      }
      if (raw.ok === false || raw.error !== undefined) {
        return {
          ok: false,
          reason: "redeem_refused",
          message: "secret reference was refused by the server",
        };
      }
      if (raw.ok !== undefined && raw.ok !== true) {
        return {
          ok: false,
          reason: "redeem_refused",
          message: "secret redemption returned an invalid status",
        };
      }
      const rawValue = raw.value;
      if (typeof rawValue !== "string" && !(rawValue instanceof Uint8Array)) {
        return {
          ok: false,
          reason: "empty_secret",
          message: "secret redemption returned no value",
        };
      }
      copy = encodeSecretBytes(rawValue);

      const sized = this.checkSecretSize(copy);
      if (!sized.ok) {
        return sized;
      }

      let expiresAtMs: number | undefined;
      if (raw.expiresAtMs !== undefined) {
        if (
          typeof raw.expiresAtMs !== "number" ||
          !Number.isFinite(raw.expiresAtMs) ||
          raw.expiresAtMs <= 0
        ) {
          return {
            ok: false,
            reason: "expired",
            message: "secret redemption returned an invalid expiry",
          };
        }
        expiresAtMs = raw.expiresAtMs;
      }

      let expectedWindow: DesktopWindowBinding | undefined;
      if (raw.expectedWindow !== undefined) {
        const parsedWindow = parseDesktopWindowBinding(raw.expectedWindow);
        if (!parsedWindow.ok) {
          return {
            ok: false,
            reason: "invalid_window_binding",
            message: parsedWindow.message,
          };
        }
        expectedWindow = parsedWindow.value;
      }

      const out = copy;
      copy = null;
      return {
        ok: true,
        bytes: out,
        ...(expectedWindow !== undefined ? { expectedWindow } : {}),
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      };
    } finally {
      if (sourceBuffer) zeroBuffer(sourceBuffer);
      if (copy) zeroBuffer(copy);
    }
  }

  private checkSecretSize(
    bytes: Uint8Array,
  ):
    | { ok: true; bytes: Uint8Array }
    | { ok: false; reason: SecretRedeemFailureReason; message: string } {
    if (bytes.byteLength === 0) {
      return {
        ok: false,
        reason: "empty_secret",
        message: "secret redemption returned an empty value",
      };
    }
    if (bytes.byteLength > MAX_SECRET_BYTES) {
      return {
        ok: false,
        reason: "secret_too_large",
        message: "secret value exceeds maximum allowed size",
      };
    }
    return { ok: true, bytes };
  }
}
