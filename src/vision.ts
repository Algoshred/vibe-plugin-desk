/**
 * Vision wrapper wiring for `@vibecontrols/vibe-plugin-desk-vision`
 * (BOFF-19303; plan package P2-15 follow-up in the P2-04a lane; threat review
 * DR10).
 *
 * When `@vibecontrols/vibe-plugin-desk-vision` is installed and loaded, it
 * registers a {@link DeskVisionProvider} under its own provider type,
 * `desk-vision`. This module wraps an active desk provider inside the desk
 * guard with a cross-OS `captureCheck` that:
 *
 * - approves ONLY screenshots whose masking is proven for the provider's OS:
 *   - Linux `x11`: AT-SPI secret masking (warns via `shot.text` whenever
 *     unable; enforces `appScope` when present).
 *   - Windows `windows`: requires `enforcesAppScope === true`, active
 *     `capabilities()` reporting `"uia"` in `selectorPlatforms`, and a
 *     non-empty `appScope` (which forces per-window `PrintWindow` composition
 *     with verified `provenance === "window-composition"` and fail-closed
 *     secret masking, avoiding the unscoped framebuffer-vs-UIA TOCTOU race).
 *   - macOS `macos`: requires `enforcesAppScope === true`, active
 *     `capabilities()` reporting `"ax"` in `selectorPlatforms`, and a
 *     non-empty `appScope` (which forces ScreenCaptureKit window composition
 *     and full-window AX sensitive-field masking; unscoped macOS screenshots
 *     are unmasked and always refused).
 * - refuses vision outright (`captureCheck` omitted -> `DESK_UNAVAILABLE` /
 *   `capture_check_missing` and no `image`/`text` capability) on providers
 *   that cannot prove DR10 masked capture (browser, unknown kinds, or
 *   Windows/macOS providers without `enforcesAppScope` or `capabilities()`).
 * - enforces single-decoder parity (BOFF-19302 / BOFF-19303): every vision
 *   screenshot is strictly validated (CRC-32, chunk count, chunk order,
 *   terminal IEND, memory budgets), decoded ONCE with `decodePng`, judged on
 *   the decoded RGB `Raster`, preflight-checked against the canonical 8-bit
 *   RGB memory budget, and re-encoded as a canonical 8-bit RGB, filter-0,
 *   single-IDAT PNG with bounded deflate output before reaching `desk-vision`.
 * - isolates vision refs (`vis:*`) by `(deskId, normalizedAppScope,
 *   leaseGeneration)` and namespaces them by monotonic wrapper generation
 *   (`vis:g<gen>:<id>`) so refs never leak across app scopes, leases, or
 *   wrapper reloads.
 * - passes direct (non-vision) actions and top-level `screenshot` actions
 *   straight through to the raw provider unchanged.
 */
import type {
  DeskAction,
  DeskBackend,
  DeskBackendResult,
  DeskMatch,
  DeskProviderCapabilities,
  DeskSession,
  DeskWindowBinding,
} from "@vibecontrols/plugin-sdk/desk";

import {
  decodePng,
  encodePng,
  estimateDecodedBytes,
  type PngLimits,
  type Raster,
} from "./png.js";

/** Provider type `@vibecontrols/vibe-plugin-desk-vision` registers under. */
export const DESK_VISION_PROVIDER_TYPE = "desk-vision";

/** Plugin name `@vibecontrols/vibe-plugin-desk-vision` registers with. */
export const DESK_VISION_PLUGIN_NAME = "desk-vision";

/** Maximum compressed PNG size accepted for vision captures (matches desk-vision). */
export const VISION_MAX_PNG_BYTES = 32 * 1024 * 1024;

/** Maximum decoded working-memory bytes for vision captures (matches desk-vision). */
export const VISION_MAX_DECODED_BYTES = 256 * 1024 * 1024;

/** Maximum PNG chunk count accepted for vision captures (chunk-flood guard). */
export const VISION_MAX_PNG_CHUNKS = 1024;

/** Fixed overhead bytes of canonical PNG framing (signature + IHDR + IDAT/IEND headers). */
const CANONICAL_PNG_OVERHEAD_BYTES = 8 + 25 + 12 + 12;

/** Strict PNG decode limits matching `@vibecontrols/vibe-plugin-desk-vision`. */
export const VISION_SCREEN_LIMITS: PngLimits = {
  maxWidth: 32_767,
  maxHeight: 32_767,
  maxPixels: 68_000_000,
  maxBytes: VISION_MAX_PNG_BYTES,
  maxChunks: VISION_MAX_PNG_CHUNKS,
  maxDecodedBytes: VISION_MAX_DECODED_BYTES,
  strict: true,
};

/** Limits mirrored from DeskManager / provider app-scope validation. */
const MAX_SCOPE_APPS = 64;
const MAX_SCOPE_APP = 256;

const VISION_REF_PREFIX = "vis:";
const MUTATING_VISION_ACTIONS: ReadonlySet<DeskAction["type"]> = new Set([
  "click",
  "type",
  "scroll",
]);

/** Monotonic wrapper generation counter to prevent `vis:*` ref ID aliasing across reloads. */
let nextWrapperGeneration = 0;

/** What the on-machine capture check answers for one screenshot. */
export type VisionCaptureVerdict =
  | {
      verdict: "approved";
      /** Screen coordinates of the image's top-left pixel (default 0, 0). */
      origin?: { x: number; y: number };
      /** Image pixels per screen coordinate (default 1). */
      pixelRatio?: number;
    }
  | { verdict: "contaminated" | "inconclusive" };

/**
 * Callback passed to `VisionProvider.wrap(backend, { captureCheck })`.
 * Matches `@vibecontrols/vibe-plugin-desk-vision`'s `CaptureCheck`.
 */
export type VisionCaptureCheck = (
  png: Uint8Array,
  context: { deskId: string; signal: AbortSignal },
) => Promise<VisionCaptureVerdict>;

/**
 * Optional pixel-level verdict hook over the single-decoded RGB `Raster`.
 * Receives the exact decoded pixels that `desk-vision` will match against.
 */
export type DecodedCaptureCheck = (
  raster: Raster,
  context: { deskId: string; kind: string; signal: AbortSignal },
) => VisionCaptureVerdict | Promise<VisionCaptureVerdict>;

/**
 * Shape registered under {@link DESK_VISION_PROVIDER_TYPE} by
 * `@vibecontrols/vibe-plugin-desk-vision`.
 */
export interface DeskVisionProvider {
  readonly kind: "vision";
  readonly deskContractVersion: 3;
  readonly ocrVersion: string | null;
  wrap(
    backend: DeskBackend,
    options?: { captureCheck?: VisionCaptureCheck },
  ): DeskBackend;
}

/** Optional provider properties forwarded through the capture adapter. */
interface ProviderExtras {
  readonly enforcesAppScope?: boolean;
  sessions?(signal?: AbortSignal): Promise<DeskSession[]>;
}

/** Validated app scope extracted from an `act` context. */
interface ValidatedAppScope {
  readonly apps: readonly string[];
}

interface PreparedCapture {
  readonly deskId: string;
  readonly verdict: VisionCaptureVerdict;
}

export interface WrapWithVisionOptions {
  /**
   * Direct top-level `screenshot` action objects dispatched by `DeskManager`.
   * These bypass the vision capture adapter so direct screenshots (Stewards,
   * explicit script screenshot steps) remain byte-identical to unwrapped desks.
   */
  topLevelScreenshots?: WeakSet<DeskAction>;
  /**
   * Optional decoded-pixel check invoked on the single-decoded RGB `Raster`
   * before canonical re-encoding. Defaults to approving valid decoded frames
   * at origin `(0, 0)` and `pixelRatio: 1`.
   */
  checkDecodedPixels?: DecodedCaptureCheck;
  /**
   * Returns the current lease/fence generation key for `deskId`, used to
   * partition `desk-vision`'s internal ref cache so refs never cross leases.
   */
  leaseGeneration?: (deskId: string) => string;
  /**
   * Aborted when this wrapper is replaced or unloaded so in-flight vision
   * calls stop immediately instead of dispatching stale clicks.
   */
  wrapperSignal?: AbortSignal;
  /**
   * Optional admission re-check run right before dispatching a mutating input
   * (`click`, `type`, `scroll`) from `desk-vision` to the underlying provider.
   * May be async so master safety config can be refreshed before input lands.
   */
  recheckAdmission?: (
    context: Parameters<DeskBackend["act"]>[1],
  ) => string | null | Promise<string | null>;
  /**
   * Optional liveness check confirming the wrapped raw provider and
   * `desk-vision` provider are still the active registrations in the registry.
   */
  isWrapperCurrent?: () => boolean;
}

/** True when `value` matches the `VisionProvider` contract from desk-vision. */
export function isDeskVisionProvider(
  value: unknown,
): value is DeskVisionProvider {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<DeskVisionProvider>;
  return (
    candidate.kind === "vision" &&
    candidate.deskContractVersion === 3 &&
    (candidate.ocrVersion === null ||
      typeof candidate.ocrVersion === "string") &&
    typeof candidate.wrap === "function"
  );
}

/**
 * Parse and validate `context.appScope`.
 * - `undefined`: no app scope was requested.
 * - `null`: malformed app scope (must fail closed).
 * - `ValidatedAppScope`: well-formed list of lower-cased app names.
 */
function readAppScope(context: object): ValidatedAppScope | undefined | null {
  const scope = (context as { appScope?: unknown }).appScope;
  if (scope === undefined) return undefined;
  if (typeof scope !== "object" || scope === null) return null;
  const apps = (scope as { apps?: unknown }).apps;
  if (!Array.isArray(apps) || apps.length > MAX_SCOPE_APPS) return null;
  const names: string[] = [];
  for (const app of apps) {
    if (typeof app !== "string" || app.length > MAX_SCOPE_APP) return null;
    const trimmed = app.trim().toLowerCase();
    if (trimmed) names.push(trimmed);
  }
  return { apps: names };
}

function pickOwnBool(
  obj: object | undefined,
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

function pickOwnStringArray<T extends string>(
  obj: object | undefined,
  key: string,
): T[] {
  if (!obj) return [];
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  if (!desc || !("value" in desc) || !Array.isArray(desc.value)) return [];
  const arr = desc.value as unknown[];
  const lenDesc = Object.getOwnPropertyDescriptor(arr, "length");
  if (
    !lenDesc ||
    !("value" in lenDesc) ||
    typeof lenDesc.value !== "number" ||
    !Number.isInteger(lenDesc.value) ||
    lenDesc.value <= 0
  ) {
    return [];
  }
  const len = Math.min(lenDesc.value, 256);
  const out: T[] = [];
  for (let i = 0; i < len; i += 1) {
    const elDesc = Object.getOwnPropertyDescriptor(arr, i);
    if (elDesc && "value" in elDesc && typeof elDesc.value === "string") {
      out.push(elDesc.value as T);
    }
  }
  return out;
}

/**
 * Project a provider's capabilities object through own-data-property reads
 * (never invoking enumerable getters) so every surface (`/providers`, v3
 * health, `DeskRunner`, `DeskRecorder`, `wrapWithVision`) sees the exact same
 * sanitized descriptor (L1).
 */
export function projectProviderCapabilities(
  rawCaps: DeskProviderCapabilities | undefined,
): DeskProviderCapabilities {
  return mergeAdditiveCapabilities(undefined, rawCaps);
}

function cloneWindowBinding(
  binding: DeskWindowBinding,
): Readonly<DeskWindowBinding> {
  return Object.freeze({
    app: binding.app,
    processName: binding.processName,
    ...(binding.windowTitle !== undefined
      ? { windowTitle: binding.windowTitle }
      : {}),
  });
}

function sameWindowBinding(
  a: DeskWindowBinding | undefined,
  b: DeskWindowBinding | undefined,
): boolean {
  if (!a || !b) return false;
  return (
    a.app === b.app &&
    a.processName === b.processName &&
    a.windowTitle === b.windowTitle
  );
}

/**
 * Project validated capability fields without spreading arbitrary objects
 * (avoids invoking enumerable getters). Native hook flags always come from the
 * underlying raw backend that implements those hooks; `enforcesExpectedWindow`
 * is advertised only when the raw backend enforces it and the wrapper did not
 * explicitly disable it.
 */
function mergeAdditiveCapabilities(
  innerCaps: DeskProviderCapabilities | undefined,
  rawCaps: DeskProviderCapabilities | undefined,
): DeskProviderCapabilities {
  const base = innerCaps ?? rawCaps;
  const actions = pickOwnStringArray<DeskBackend["actions"][number]>(
    base,
    "actions",
  );
  const targetKinds = pickOwnStringArray<
    DeskProviderCapabilities["targetKinds"][number]
  >(base, "targetKinds");
  const selectorPlatforms = pickOwnStringArray<
    DeskProviderCapabilities["selectorPlatforms"][number]
  >(base, "selectorPlatforms");
  const nativeRecordInput = pickOwnBool(rawCaps, "nativeRecordInput");
  const nativePickPoint = pickOwnBool(rawCaps, "nativePickPoint");
  const recordingIndicator = pickOwnBool(rawCaps, "recordingIndicator");
  const rawEnforces = pickOwnBool(rawCaps, "enforcesExpectedWindow");
  const innerEnforces = pickOwnBool(innerCaps, "enforcesExpectedWindow");
  const enforcesExpectedWindow =
    rawEnforces === true && innerEnforces !== false
      ? true
      : rawEnforces === false || innerEnforces === false
        ? false
        : undefined;
  return {
    actions,
    targetKinds,
    selectorPlatforms,
    ...(nativeRecordInput !== undefined ? { nativeRecordInput } : {}),
    ...(nativePickPoint !== undefined ? { nativePickPoint } : {}),
    ...(recordingIndicator !== undefined ? { recordingIndicator } : {}),
    ...(enforcesExpectedWindow !== undefined ? { enforcesExpectedWindow } : {}),
  };
}

function backendEnforcesAppScope(backend: DeskBackend): boolean {
  return (backend as DeskBackend & ProviderExtras).enforcesAppScope === true;
}

function normalizedScopeKey(
  scope: ValidatedAppScope | undefined | null,
): string {
  if (!scope) return "";
  // JSON array serialization prevents delimiter collisions when an app name
  // itself contains a comma (e.g. `["a,b"]` vs `["a","b"]`).
  return JSON.stringify([...new Set(scope.apps)].sort());
}

/**
 * Whether `backend` has a DR10 masked-capture contract that `captureCheck`
 * can verify across Linux, Windows, and macOS:
 *
 * - `x11`: self-masking via AT-SPI (warns in `shot.text` whenever unable).
 * - `windows`: requires `enforcesAppScope === true` and `capabilities()`
 *   (runtime check also requires non-empty `appScope` for per-window
 *   `PrintWindow` composition and `"uia"` in `selectorPlatforms`).
 * - `macos`: requires `enforcesAppScope === true` and `capabilities()`
 *   (runtime check also requires non-empty `appScope` for ScreenCaptureKit
 *   full-window AX masking and `"ax"` in `selectorPlatforms`).
 * - `browser` and any other kind: NOT eligible (`browser` only masks
 *   top-document password inputs; unknown kinds have no masking guarantee).
 */
export function supportsVisionCaptureCheck(backend: DeskBackend): boolean {
  if (
    !backend.actions.includes("screenshot") ||
    !backend.actions.includes("click")
  ) {
    return false;
  }
  switch (backend.kind) {
    case "x11":
      return true;
    case "windows":
    case "macos":
      return (
        backendEnforcesAppScope(backend) &&
        typeof backend.capabilities === "function"
      );
    default:
      return false;
  }
}

/**
 * Per-capture DR10 masking provenance check run BEFORE and AFTER every
 * internal vision screenshot. Fails closed whenever masking cannot be proven
 * for the provider's OS and call context.
 */
function evaluateMaskingProvenance(
  backend: DeskBackend,
  context: Parameters<DeskBackend["act"]>[1],
): boolean {
  const scope = readAppScope(context);
  if (scope === null) return false;
  const enforcesScope = backendEnforcesAppScope(backend);
  if (scope !== undefined && (!enforcesScope || scope.apps.length === 0)) {
    return false;
  }

  switch (backend.kind) {
    case "x11":
      return true;
    case "windows": {
      // Windows scoped capture uses per-window PrintWindow composition +
      // verified UIA masking (BOFF-18783 / BOFF-19434). Unscoped CopyFromScreen
      // walks UIA after capture (TOCTOU race), so require non-empty appScope
      // and active UIA capability evidence.
      if (
        !enforcesScope ||
        scope === undefined ||
        scope.apps.length === 0 ||
        typeof backend.capabilities !== "function"
      ) {
        return false;
      }
      try {
        const caps = backend.capabilities();
        return caps.selectorPlatforms.includes("uia");
      } catch {
        return false;
      }
    }
    case "macos": {
      // macOS helper runs BOFF-18783 full-window AX masking ONLY when an app
      // scope is active; unscoped macOS screenshots are raw unmasked captures.
      if (
        !enforcesScope ||
        scope === undefined ||
        scope.apps.length === 0 ||
        typeof backend.capabilities !== "function"
      ) {
        return false;
      }
      try {
        const caps = backend.capabilities();
        return caps.selectorPlatforms.includes("ax");
      } catch {
        return false;
      }
    }
    default:
      return false;
  }
}

function isUsableVerdict(verdict: VisionCaptureVerdict): boolean {
  if (verdict.verdict !== "approved") {
    return (
      verdict.verdict === "contaminated" || verdict.verdict === "inconclusive"
    );
  }
  const origin = verdict.origin ?? { x: 0, y: 0 };
  const pixelRatio = verdict.pixelRatio ?? 1;
  return (
    Number.isFinite(origin.x) &&
    Number.isFinite(origin.y) &&
    Number.isFinite(pixelRatio) &&
    pixelRatio >= 0.25 &&
    pixelRatio <= 8
  );
}

function defaultPixelCheck(raster: Raster): VisionCaptureVerdict {
  if (
    raster.width < 1 ||
    raster.height < 1 ||
    raster.rgb.byteLength !== raster.width * raster.height * 3
  ) {
    return { verdict: "inconclusive" };
  }
  return { verdict: "approved", origin: { x: 0, y: 0 }, pixelRatio: 1 };
}

function unavailable(reason: string, message: string): DeskBackendResult {
  return {
    ok: false,
    error: { code: "DESK_UNAVAILABLE", message, detail: { reason } },
  };
}

function stripScreenshot(result: DeskBackendResult): DeskBackendResult {
  if (!result.screenshotPng) return result;
  const safe: DeskBackendResult = { ...result };
  delete safe.screenshotPng;
  return safe;
}

function tagRef(ref: string, genPrefix: string): string {
  if (!ref.startsWith(VISION_REF_PREFIX) || ref.startsWith(genPrefix)) {
    return ref;
  }
  return `${genPrefix}${ref.slice(VISION_REF_PREFIX.length)}`;
}

function untagRef(ref: string, genPrefix: string): string | null {
  if (!ref.startsWith(VISION_REF_PREFIX)) return ref;
  if (!ref.startsWith(genPrefix)) return null;
  const inner = ref.slice(genPrefix.length);
  return inner.length > 0 ? `${VISION_REF_PREFIX}${inner}` : null;
}

function tagMatches(
  matches: readonly DeskMatch[] | undefined,
  genPrefix: string,
): DeskMatch[] | undefined {
  if (!matches) return undefined;
  return matches.map((m) =>
    m.ref.startsWith(VISION_REF_PREFIX)
      ? { ...m, ref: tagRef(m.ref, genPrefix) }
      : m,
  );
}

function tagResultRefs(
  result: DeskBackendResult,
  genPrefix: string,
): DeskBackendResult {
  let out = result;
  if (out.matches) {
    out = { ...out, matches: tagMatches(out.matches, genPrefix) };
  }
  const detail = out.error?.detail;
  if (detail && Array.isArray(detail["candidates"])) {
    const candidates = (detail["candidates"] as DeskMatch[]).map((c) =>
      typeof c?.ref === "string" && c.ref.startsWith(VISION_REF_PREFIX)
        ? { ...c, ref: tagRef(c.ref, genPrefix) }
        : c,
    );
    out = {
      ...out,
      error: {
        ...out.error!,
        detail: { ...detail, candidates },
      },
    };
  }
  return out;
}

function rewriteActionVisionRef(
  action: DeskAction,
  genPrefix: string,
): { ok: true; action: DeskAction } | { ok: false } {
  if ("target" in action && action.target?.by === "ref") {
    const unwrapped = untagRef(action.target.ref, genPrefix);
    if (unwrapped === null) return { ok: false };
    if (unwrapped !== action.target.ref) {
      return {
        ok: true,
        action: {
          ...action,
          target: { by: "ref", ref: unwrapped },
        } as DeskAction,
      };
    }
  }
  if (
    action.type === "snapshot" &&
    action.scope &&
    "target" in action.scope &&
    action.scope.target.by === "ref"
  ) {
    const unwrapped = untagRef(action.scope.target.ref, genPrefix);
    if (unwrapped === null) return { ok: false };
    if (unwrapped !== action.scope.target.ref) {
      return {
        ok: true,
        action: {
          ...action,
          scope: { target: { by: "ref", ref: unwrapped } },
        },
      };
    }
  }
  return { ok: true, action };
}

/**
 * Wrap `rawBackend` with `vision` using a single-decoder capture pipeline.
 *
 * Eligible providers (`x11`, scoped-capable `windows` and `macos`) receive a
 * `captureCheck` bound to the exact canonical 8-bit RGB PNG decoded once by
 * this adapter. Ineligible providers (`browser`, unknown kinds, or
 * `windows`/`macos` without `enforcesAppScope` or `capabilities()`) are
 * wrapped without `captureCheck`, so `desk-vision` omits `image`/`text` from
 * `capabilities()` and refuses vision captures with `DESK_UNAVAILABLE`
 * (`capture_check_missing`).
 */
export function wrapWithVision(
  rawBackend: DeskBackend,
  vision: DeskVisionProvider,
  options: WrapWithVisionOptions = {},
): DeskBackend {
  const extras = rawBackend as DeskBackend & ProviderExtras;
  const eligible = supportsVisionCaptureCheck(rawBackend);
  const activeAtomicWindows = new Map<
    string,
    Array<Readonly<DeskWindowBinding>>
  >();
  const withTrackedAtomicWindow = async <T>(
    deskKey: string,
    action: DeskAction,
    run: (safeAction: DeskAction) => Promise<T>,
  ): Promise<T> => {
    if (action.type !== "type" || action.expectedWindow === undefined) {
      return run(action);
    }
    const expectedBinding = action.expectedWindow;
    // Freeze a private immutable snapshot so an in-place mutation of
    // `action.expectedWindow` inside `desk-vision` can never alter what the
    // adapter validates against or forwards to `rawBackend.act` (HIGH-3).
    const snapshot = cloneWindowBinding(expectedBinding);
    const isolatedAction: DeskAction = {
      ...action,
      expectedWindow: { ...snapshot },
    };
    const stack = activeAtomicWindows.get(deskKey) ?? [];
    stack.push(snapshot);
    activeAtomicWindows.set(deskKey, stack);
    try {
      return await run(isolatedAction);
    } finally {
      const current = activeAtomicWindows.get(deskKey);
      if (current) {
        const idx = current.lastIndexOf(snapshot);
        if (idx >= 0) current.splice(idx, 1);
        if (current.length === 0) activeAtomicWindows.delete(deskKey);
      }
    }
  };
  const generation = ++nextWrapperGeneration;
  const genPrefix = `${VISION_REF_PREFIX}g${generation}:`;

  // Maps isolated vision cache deskIds back to the caller's real deskId.
  const realDeskIdOf = (deskId: string): string => {
    const sep = deskId.indexOf("\0");
    return sep === -1 ? deskId : deskId.slice(0, sep);
  };

  // Single-use map binding each verified canonical PNG instance to its
  // real deskId and verdict so no spoofed or replayed buffer can pass captureCheck.
  const prepared = new WeakMap<Uint8Array, PreparedCapture>();

  const adapter: DeskBackend & ProviderExtras = {
    get kind() {
      return rawBackend.kind;
    },
    get actions() {
      return rawBackend.actions;
    },
    get enforcesAppScope() {
      return backendEnforcesAppScope(rawBackend);
    },
    ...(typeof rawBackend.capabilities === "function"
      ? {
          capabilities: () =>
            mergeAdditiveCapabilities(undefined, rawBackend.capabilities!()),
        }
      : {}),
    ...(typeof extras.sessions === "function"
      ? { sessions: (signal?: AbortSignal) => extras.sessions!(signal) }
      : {}),
    async act(
      action: DeskAction,
      context: Parameters<DeskBackend["act"]>[1],
    ): Promise<DeskBackendResult> {
      const realDeskId = realDeskIdOf(context.deskId);
      const rawContext =
        realDeskId === context.deskId
          ? context
          : { ...context, deskId: realDeskId };

      if (
        options.wrapperSignal?.aborted ||
        context.signal.aborted ||
        options.isWrapperCurrent?.() === false
      ) {
        return {
          ok: false,
          error: {
            code: "TIMEOUT",
            message: "the action was cancelled before it finished",
          },
        };
      }

      // Re-check admission (including fresh master switches) immediately before
      // any mutating input reaches the underlying provider so a mid-vision
      // revocation, config change, or kill never clicks.
      if (
        MUTATING_VISION_ACTIONS.has(action.type) &&
        options.recheckAdmission
      ) {
        const refusedBy = await options.recheckAdmission(rawContext);
        if (refusedBy) {
          return {
            ok: false,
            error: { code: "LOCAL_CONSENT_OFF", message: refusedBy },
          };
        }
        if (
          options.wrapperSignal?.aborted ||
          context.signal.aborted ||
          options.isWrapperCurrent?.() === false
        ) {
          return {
            ok: false,
            error: {
              code: "TIMEOUT",
              message: "the action was cancelled before it finished",
            },
          };
        }
      }

      // Every non-screenshot action and every direct (top-level) screenshot
      // passes straight through untouched with the real deskId. For atomic
      // `expectedWindow`-bound `type` actions, re-verify atomic enforcement
      // synchronously right before `rawBackend.act` after the admission await (Finding #3).
      if (
        action.type !== "screenshot" ||
        options.topLevelScreenshots?.has(action)
      ) {
        const requiredBindings = activeAtomicWindows.get(context.deskId);
        const requiredBinding =
          requiredBindings && requiredBindings.length > 0
            ? requiredBindings[requiredBindings.length - 1]
            : undefined;
        if (
          action.type === "type" &&
          (requiredBinding !== undefined || action.expectedWindow !== undefined)
        ) {
          if (
            requiredBinding !== undefined &&
            !sameWindowBinding(action.expectedWindow, requiredBinding)
          ) {
            return {
              ok: false,
              error: {
                code: "UNSUPPORTED_ON_DESK",
                message:
                  "the vision wrapper dropped or altered expectedWindow on type",
              },
            };
          }
          let liveRawCaps: DeskProviderCapabilities | undefined;
          try {
            liveRawCaps = rawBackend.capabilities?.();
          } catch {
            liveRawCaps = undefined;
          }
          if (pickOwnBool(liveRawCaps, "enforcesExpectedWindow") !== true) {
            return {
              ok: false,
              error: {
                code: "UNSUPPORTED_ON_DESK",
                message:
                  "the desk provider changed and cannot enforce expectedWindow on type",
              },
            };
          }
          if (requiredBinding !== undefined) {
            // Forward fresh copies of the verified immutable snapshot on BOTH
            // action and context so rawBackend never observes a mutated object (HIGH-3).
            const verifiedAction: DeskAction = {
              ...action,
              expectedWindow: { ...requiredBinding },
            };
            const verifiedContext = {
              ...rawContext,
              expectedWindow: { ...requiredBinding },
            };
            return rawBackend.act(verifiedAction, verifiedContext);
          }
        }
        return rawBackend.act(action, rawContext);
      }

      // Internal vision capture initiated by desk-vision.
      if (!eligible) {
        return unavailable(
          "capture_check_missing",
          `image and OCR targets are off on a ${rawBackend.kind} desk: nothing checks that its screenshots are masked`,
        );
      }

      // Pre-capture provenance check: refuse BEFORE taking a screenshot if
      // required scope or capability evidence is missing (DR10).
      if (!evaluateMaskingProvenance(rawBackend, rawContext)) {
        return unavailable(
          "capture_inconclusive",
          "the on-machine check could not verify screenshot masking provenance",
        );
      }

      const shot = await rawBackend.act(action, rawContext);
      if (!shot.ok) {
        // Never leak partial screenshot bytes inside an error result.
        return stripScreenshot(shot);
      }
      if (!shot.screenshotPng || shot.screenshotPng.byteLength === 0) {
        return unavailable("screenshot_empty", "the screenshot was empty");
      }
      // Drop any stale verdict if a provider reused the same Uint8Array buffer.
      prepared.delete(shot.screenshotPng);

      if (shot.screenshotPng.byteLength > VISION_MAX_PNG_BYTES) {
        return unavailable(
          "screenshot_too_large",
          "the screenshot exceeds the maximum allowed size",
        );
      }
      // A non-empty `text` warns that the provider could not mask secret fields.
      if (shot.text !== undefined && shot.text !== "") {
        return unavailable(
          "screenshot_unmasked",
          "the desk could not mask secret fields, so the screenshot is not used",
        );
      }
      // Re-verify provenance post-capture (e.g., Windows helper startup may
      // have just detected that UIA is unavailable).
      if (!evaluateMaskingProvenance(rawBackend, rawContext)) {
        return unavailable(
          "capture_inconclusive",
          "the on-machine check could not verify screenshot masking provenance",
        );
      }

      // Single-decoder step: strictly validate and decode once with the exact
      // decoder and memory budgets used by desk-vision, judge the decoded RGB
      // Raster, preflight the canonical RGB budget, then emit a canonical
      // 8-bit RGB filter-0 single-IDAT PNG.
      let raster: Raster;
      try {
        raster = decodePng(shot.screenshotPng, VISION_SCREEN_LIMITS);
      } catch {
        return unavailable(
          "capture_inconclusive",
          "the screenshot failed strict PNG validation and was not used",
        );
      }

      // Preflight canonical 8-bit RGB memory budget before re-encoding so a
      // large low-bit-depth PNG cannot exceed desk-vision's RGB decode budget.
      if (
        estimateDecodedBytes(raster.width, raster.height, 2, 8) >
        VISION_MAX_DECODED_BYTES
      ) {
        return unavailable(
          "capture_inconclusive",
          "the decoded screenshot exceeds the canonical RGB memory budget",
        );
      }

      let verdict: VisionCaptureVerdict;
      try {
        verdict = options.checkDecodedPixels
          ? await options.checkDecodedPixels(raster, {
              deskId: realDeskId,
              kind: rawBackend.kind,
              signal: rawContext.signal,
            })
          : defaultPixelCheck(raster);
      } catch {
        return unavailable(
          "capture_inconclusive",
          "the on-machine check failed to inspect the decoded screenshot",
        );
      }

      if (
        options.wrapperSignal?.aborted ||
        rawContext.signal.aborted ||
        !isUsableVerdict(verdict)
      ) {
        return unavailable(
          "capture_inconclusive",
          "the on-machine check did not approve the screenshot, so it is not used",
        );
      }

      if (verdict.verdict !== "approved") {
        return unavailable(
          `capture_${verdict.verdict}`,
          "the on-machine check did not approve the screenshot, so it is not used",
        );
      }

      let canonicalPng: Uint8Array;
      try {
        canonicalPng = encodePng(raster, {
          level: 1,
          maxOutputLength: VISION_MAX_PNG_BYTES - CANONICAL_PNG_OVERHEAD_BYTES,
        });
      } catch {
        return unavailable(
          "capture_inconclusive",
          "the canonicalized screenshot exceeded the maximum allowed size",
        );
      }
      if (canonicalPng.byteLength > VISION_MAX_PNG_BYTES) {
        return unavailable(
          "capture_inconclusive",
          "the canonicalized screenshot exceeded the maximum allowed size",
        );
      }

      prepared.set(canonicalPng, { deskId: realDeskId, verdict });
      return { ...shot, screenshotPng: canonicalPng };
    },
  };

  if (!eligible) {
    const wrapped = vision.wrap(adapter);
    const forwarded: DeskBackend & { readonly enforcesAppScope: boolean } = {
      get kind() {
        return wrapped.kind;
      },
      get actions() {
        return wrapped.actions;
      },
      get enforcesAppScope() {
        return backendEnforcesAppScope(wrapped);
      },
      ...(typeof wrapped.capabilities === "function" ||
      typeof rawBackend.capabilities === "function"
        ? {
            capabilities: () =>
              mergeAdditiveCapabilities(
                wrapped.capabilities?.(),
                rawBackend.capabilities?.(),
              ),
          }
        : {}),
      act: (action, context) =>
        withTrackedAtomicWindow(context.deskId, action, (safeAction) =>
          wrapped.act(safeAction, context),
        ),
    };
    return forwarded;
  }

  const captureCheck: VisionCaptureCheck = async (png, { deskId, signal }) => {
    if (
      options.wrapperSignal?.aborted ||
      signal.aborted ||
      options.isWrapperCurrent?.() === false
    ) {
      return { verdict: "inconclusive" };
    }
    const entry = prepared.get(png);
    prepared.delete(png);
    if (!entry || entry.deskId !== realDeskIdOf(deskId)) {
      return { verdict: "inconclusive" };
    }
    return entry.verdict;
  };

  const inner = vision.wrap(adapter, { captureCheck });
  // Belt-and-suspenders ref ownership map: maps each issued `vis:g<gen>:<id>`
  // to the exact `scopedDeskId` (`realDeskId\0scope\0leaseGen`) that created
  // it, so even a vision implementation that ignores `deskId` cannot leak refs
  // across app scopes or leases.
  const refOwners = new Map<string, string>();
  const MAX_TRACKED_REFS = 2_000;
  const recordOwnedRef = (ref: string, owner: string): void => {
    refOwners.set(ref, owner);
    if (refOwners.size > MAX_TRACKED_REFS) {
      const oldest = refOwners.keys().next().value;
      if (oldest !== undefined) refOwners.delete(oldest);
    }
  };
  const recordOwnedRefsFrom = (
    result: DeskBackendResult,
    owner: string,
  ): void => {
    for (const m of result.matches ?? []) {
      if (m.ref.startsWith(genPrefix)) recordOwnedRef(m.ref, owner);
    }
    const candidates = result.error?.detail?.["candidates"];
    if (Array.isArray(candidates)) {
      for (const c of candidates as DeskMatch[]) {
        if (typeof c?.ref === "string" && c.ref.startsWith(genPrefix)) {
          recordOwnedRef(c.ref, owner);
        }
      }
    }
  };
  const requestedVisionRef = (action: DeskAction): string | null => {
    if ("target" in action && action.target?.by === "ref") {
      return action.target.ref.startsWith(VISION_REF_PREFIX)
        ? action.target.ref
        : null;
    }
    if (
      action.type === "snapshot" &&
      action.scope &&
      "target" in action.scope &&
      action.scope.target.by === "ref"
    ) {
      return action.scope.target.ref.startsWith(VISION_REF_PREFIX)
        ? action.scope.target.ref
        : null;
    }
    return null;
  };

  // Outer proxy around VisionDesk that:
  // 1. partitions VisionDesk's internal `deskId` ref cache by
  //    `(realDeskId, normalizedAppScope, leaseGeneration)`;
  // 2. namespaces `vis:*` refs by monotonic `wrapperGeneration` so reloading
  //    desk-vision can never alias an old ref onto a newly created ref;
  // 3. binds calls to `wrapperSignal` so reload/unload aborts in-flight work.
  const proxy: DeskBackend & { readonly enforcesAppScope: boolean } = {
    get kind() {
      return inner.kind;
    },
    get actions() {
      return inner.actions;
    },
    get enforcesAppScope() {
      return backendEnforcesAppScope(inner);
    },
    ...(typeof inner.capabilities === "function" ||
    typeof rawBackend.capabilities === "function"
      ? {
          capabilities: () =>
            mergeAdditiveCapabilities(
              inner.capabilities?.(),
              rawBackend.capabilities?.(),
            ),
        }
      : {}),
    async act(action, context): Promise<DeskBackendResult> {
      if (
        options.wrapperSignal?.aborted ||
        context.signal.aborted ||
        options.isWrapperCurrent?.() === false
      ) {
        return {
          ok: false,
          error: {
            code: "TIMEOUT",
            message: "the action was cancelled before it finished",
          },
        };
      }
      const rewritten = rewriteActionVisionRef(action, genPrefix);
      if (!rewritten.ok) {
        return {
          ok: false,
          error: {
            code: "TARGET_NOT_FOUND",
            message: "the ref is from an older vision session; find it again",
            detail: { matches: 0 },
          },
        };
      }
      const scope = readAppScope(context);
      const leaseGen = options.leaseGeneration?.(context.deskId) ?? "";
      const scopedDeskId = `${context.deskId}\0${normalizedScopeKey(scope)}\0${leaseGen}`;
      const incomingRef = requestedVisionRef(action);
      if (incomingRef !== null && refOwners.get(incomingRef) !== scopedDeskId) {
        return {
          ok: false,
          error: {
            code: "TARGET_NOT_FOUND",
            message: "the ref is from another scope or lease; find it again",
            detail: { matches: 0 },
          },
        };
      }
      const signal = options.wrapperSignal
        ? AbortSignal.any([context.signal, options.wrapperSignal])
        : context.signal;
      const result = await withTrackedAtomicWindow(
        scopedDeskId,
        rewritten.action,
        (safeAction) =>
          inner.act(safeAction, {
            ...context,
            deskId: scopedDeskId,
            signal,
          }),
      );
      if (
        options.wrapperSignal?.aborted ||
        options.isWrapperCurrent?.() === false
      ) {
        return {
          ok: false,
          error: {
            code: "TIMEOUT",
            message: "the action was cancelled before it finished",
          },
        };
      }
      const tagged = tagResultRefs(result, genPrefix);
      recordOwnedRefsFrom(tagged, scopedDeskId);
      return tagged;
    },
  };

  return proxy;
}
