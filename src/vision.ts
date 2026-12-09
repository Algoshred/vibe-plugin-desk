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
 * - approves ONLY screenshots whose masking is proven for the provider's OS
 *   (Linux X11, Windows with UIA + BOFF-18783/19434, macOS with active app
 *   scope + BOFF-18783 full-window AX masking);
 * - refuses vision outright (`captureCheck` omitted -> `DESK_UNAVAILABLE` /
 *   `capture_check_missing` and no `image`/`text` capability) on providers
 *   that cannot prove DR10 masked capture (browser, unknown kinds, or
 *   Windows/macOS providers without `enforcesAppScope`);
 * - enforces single-decoder parity (BOFF-19302 / BOFF-19303): every vision
 *   screenshot is decoded ONCE with `decodePng` (exact same decoder and
 *   memory limits as `desk-vision`), judged on the decoded RGB `Raster`, and
 *   re-encoded as a canonical 8-bit RGB, filter-0, single-IDAT PNG before
 *   reaching `desk-vision`. Both `captureCheck` and `desk-vision` therefore
 *   judge the exact same decoded pixels, eliminating PNG parser differentials;
 * - passes direct (non-vision) actions and top-level `screenshot` actions
 *   straight through to the raw provider unchanged.
 */
import type {
  DeskAction,
  DeskBackend,
  DeskBackendResult,
  DeskSession,
} from "@vibecontrols/plugin-sdk/desk";

import { decodePng, encodePng, type PngLimits, type Raster } from "./png.js";

/** Provider type `@vibecontrols/vibe-plugin-desk-vision` registers under. */
export const DESK_VISION_PROVIDER_TYPE = "desk-vision";

/** Plugin name `@vibecontrols/vibe-plugin-desk-vision` registers with. */
export const DESK_VISION_PLUGIN_NAME = "desk-vision";

/** Maximum compressed PNG size accepted for vision captures (matches desk-vision). */
export const VISION_MAX_PNG_BYTES = 32 * 1024 * 1024;

/** Maximum decoded working-memory bytes for vision captures (matches desk-vision). */
export const VISION_MAX_DECODED_BYTES = 256 * 1024 * 1024;

/** PNG decode limits matching `@vibecontrols/vibe-plugin-desk-vision`. */
export const VISION_SCREEN_LIMITS: PngLimits = {
  maxWidth: 32_767,
  maxHeight: 32_767,
  maxPixels: 68_000_000,
  maxBytes: VISION_MAX_PNG_BYTES,
  maxDecodedBytes: VISION_MAX_DECODED_BYTES,
};

/** Limits mirrored from DeskManager / provider app-scope validation. */
const MAX_SCOPE_APPS = 64;
const MAX_SCOPE_APP = 256;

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

function backendEnforcesAppScope(backend: DeskBackend): boolean {
  return (backend as DeskBackend & ProviderExtras).enforcesAppScope === true;
}

/**
 * Whether `backend` has a DR10 masked-capture contract that `captureCheck`
 * can verify across Linux, Windows, and macOS:
 *
 * - `x11`: self-masking via AT-SPI (warns in `shot.text` whenever unable).
 * - `windows`: requires `enforcesAppScope === true` (BOFF-18648/18783/19434
 *   per-window composition and UIA secret masking; runtime check also
 *   confirms UIA is active and `shot.text` is absent).
 * - `macos`: requires `enforcesAppScope === true` (BOFF-18648/18783
 *   ScreenCaptureKit window composition and full-window AX masking; runtime
 *   check additionally requires an active non-empty `appScope`, because
 *   unscoped macOS screenshots are unmasked).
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
      return backendEnforcesAppScope(backend);
    default:
      return false;
  }
}

/**
 * Per-capture DR10 masking provenance check run on every internal vision
 * screenshot before any pixel is decoded or approved. Fails closed whenever
 * masking cannot be proven for the provider's OS and call context.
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
      if (!enforcesScope) return false;
      if (typeof backend.capabilities === "function") {
        try {
          const caps = backend.capabilities();
          if (!caps.selectorPlatforms.includes("uia")) return false;
        } catch {
          return false;
        }
      }
      return true;
    }
    case "macos": {
      // macOS helper runs BOFF-18783 full-window AX masking ONLY when an app
      // scope is active; unscoped macOS screenshots are raw unmasked captures.
      if (!enforcesScope || scope === undefined || scope.apps.length === 0) {
        return false;
      }
      if (typeof backend.capabilities === "function") {
        try {
          const caps = backend.capabilities();
          if (!caps.selectorPlatforms.includes("ax")) return false;
        } catch {
          return false;
        }
      }
      return true;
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

/**
 * Wrap `rawBackend` with `vision` using a single-decoder capture pipeline.
 *
 * Eligible providers (`x11`, scoped-capable `windows` and `macos`) receive a
 * `captureCheck` bound to the exact canonical 8-bit RGB PNG decoded once by
 * this adapter. Ineligible providers (`browser`, unknown kinds, or
 * `windows`/`macos` without `enforcesAppScope`) are wrapped without
 * `captureCheck`, so `desk-vision` omits `image`/`text` from `capabilities()`
 * and refuses vision captures with `DESK_UNAVAILABLE` (`capture_check_missing`).
 */
export function wrapWithVision(
  rawBackend: DeskBackend,
  vision: DeskVisionProvider,
  options: WrapWithVisionOptions = {},
): DeskBackend {
  const extras = rawBackend as DeskBackend & ProviderExtras;
  const eligible = supportsVisionCaptureCheck(rawBackend);

  // Single-use map binding each verified canonical PNG instance to its
  // deskId and verdict so no spoofed or replayed buffer can pass captureCheck.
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
      ? { capabilities: () => rawBackend.capabilities!() }
      : {}),
    ...(typeof extras.sessions === "function"
      ? { sessions: (signal?: AbortSignal) => extras.sessions!(signal) }
      : {}),
    async act(
      action: DeskAction,
      context: Parameters<DeskBackend["act"]>[1],
    ): Promise<DeskBackendResult> {
      // Every non-screenshot action and every direct (top-level) screenshot
      // passes straight through untouched.
      if (
        action.type !== "screenshot" ||
        options.topLevelScreenshots?.has(action)
      ) {
        return rawBackend.act(action, context);
      }

      // Internal vision capture initiated by desk-vision.
      if (!eligible) {
        return {
          ok: false,
          error: {
            code: "DESK_UNAVAILABLE",
            message: `image and OCR targets are off on a ${rawBackend.kind} desk: nothing checks that its screenshots are masked`,
            detail: { reason: "capture_check_missing" },
          },
        };
      }

      if (context.signal.aborted) {
        return {
          ok: false,
          error: {
            code: "TIMEOUT",
            message: "the action was cancelled before it finished",
          },
        };
      }

      const shot = await rawBackend.act(action, context);
      if (
        !shot.ok ||
        !shot.screenshotPng ||
        shot.screenshotPng.byteLength === 0
      ) {
        return shot;
      }
      // Drop any stale verdict if a provider reused the same Uint8Array buffer.
      prepared.delete(shot.screenshotPng);

      if (shot.screenshotPng.byteLength > VISION_MAX_PNG_BYTES) {
        return shot;
      }
      // A non-empty `text` warns that the provider could not mask secret fields.
      if (shot.text !== undefined && shot.text !== "") {
        return shot;
      }
      if (!evaluateMaskingProvenance(rawBackend, context)) {
        return shot;
      }

      // Single-decoder step: decode once with the exact decoder and memory
      // budgets used by desk-vision, judge the decoded RGB Raster, then hand
      // desk-vision a canonical 8-bit RGB filter-0 single-IDAT PNG.
      let raster: Raster;
      try {
        raster = decodePng(shot.screenshotPng, VISION_SCREEN_LIMITS);
      } catch {
        return shot;
      }

      let verdict: VisionCaptureVerdict;
      try {
        verdict = options.checkDecodedPixels
          ? await options.checkDecodedPixels(raster, {
              deskId: context.deskId,
              kind: rawBackend.kind,
              signal: context.signal,
            })
          : defaultPixelCheck(raster);
      } catch {
        return shot;
      }

      if (context.signal.aborted || !isUsableVerdict(verdict)) {
        return shot;
      }

      if (verdict.verdict !== "approved") {
        prepared.set(shot.screenshotPng, { deskId: context.deskId, verdict });
        return shot;
      }

      let canonicalPng: Uint8Array;
      try {
        canonicalPng = encodePng(raster, { level: 1 });
      } catch {
        return shot;
      }
      if (canonicalPng.byteLength > VISION_MAX_PNG_BYTES) {
        return shot;
      }

      prepared.set(canonicalPng, { deskId: context.deskId, verdict });
      return { ...shot, screenshotPng: canonicalPng };
    },
  };

  if (!eligible) {
    return vision.wrap(adapter);
  }

  const captureCheck: VisionCaptureCheck = async (png, { deskId, signal }) => {
    if (signal.aborted) return { verdict: "inconclusive" };
    const entry = prepared.get(png);
    prepared.delete(png);
    if (!entry || entry.deskId !== deskId) {
      return { verdict: "inconclusive" };
    }
    return entry.verdict;
  };

  return vision.wrap(adapter, { captureCheck });
}
