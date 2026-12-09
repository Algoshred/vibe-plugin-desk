/**
 * Tests for `@vibecontrols/vibe-plugin-desk-vision` wiring inside the desk
 * guard (BOFF-19303; plan package P2-15 follow-up in the P2-04a lane;
 * document 26 DR10).
 */
import { afterAll, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

import {
  DESKTOP_SCRIPT_SCHEMA_HASH,
  type DesktopUiScript,
} from "@burdenoff/ui-engine/script";
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import {
  DESK_V2_ACTION_TYPES,
  DESK_V2_TARGET_KINDS,
  type DeskAction,
  type DeskActionType,
  type DeskBackend,
  type DeskBackendResult,
  type DeskProviderCapabilities,
  type DeskSelectorPlatform,
  type DeskSession,
  type DeskTarget,
  type DeskTargetKind,
} from "@vibecontrols/plugin-sdk/desk";

import { ConsentStore } from "../consent.js";
import createPlugin, {
  DESK_CONFIG,
  DESK_VISION_PLUGIN_NAME,
  DESK_VISION_PROVIDER_TYPE,
  DeskManager,
  DeskRemote,
  DeskRunner,
  DeskSafety,
  type DeskSafetyHooks,
  type DeskVisionProvider,
  isDeskVisionProvider,
  supportsVisionCaptureCheck,
  VISION_MAX_PNG_BYTES,
  VISION_SCREEN_LIMITS,
  type VisionCaptureCheck,
  type VisionCaptureVerdict,
  wrapWithVision,
} from "../index.js";
import { decodePng, encodePng, type Raster } from "../png.js";
import { createDeskRoutes } from "../routes.js";
import { SESSION_FILE } from "../safety.js";
import { subjectDigest, subjectKey } from "../subjects.js";
import { fakeHost, solidPng, tempDir } from "./helpers.js";

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function dir(): string {
  const d = tempDir();
  dirs.push(d);
  return d;
}

const TEST_CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function testCrc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (const byte of bytes) c = TEST_CRC_TABLE[(c ^ byte) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** Build a synthetic PNG with valid CRCs, arbitrary header fields, extra chunks and optional trailing bytes. */
function customPng(
  header: {
    width: number;
    height: number;
    depth: number;
    colorType: number;
  },
  raw: Uint8Array,
  extra: Array<[string, Uint8Array]> = [],
  trailing: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const ihdr = new Uint8Array(13);
  const view = new DataView(ihdr.buffer);
  view.setUint32(0, header.width);
  view.setUint32(4, header.height);
  ihdr.set([header.depth, header.colorType, 0, 0, 0], 8);
  const makeChunk = (type: string, data: Uint8Array) => {
    const out = new Uint8Array(12 + data.length);
    const v = new DataView(out.buffer);
    v.setUint32(0, data.length);
    out.set(new TextEncoder().encode(type), 4);
    out.set(data, 8);
    v.setUint32(8 + data.length, testCrc32(out.subarray(4, 8 + data.length)));
    return out;
  };
  const parts = [
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    makeChunk("IHDR", ihdr),
    ...extra.map(([t, d]) => makeChunk(t, d)),
    makeChunk("IDAT", new Uint8Array(deflateSync(raw))),
    makeChunk("IEND", new Uint8Array()),
    ...(trailing.length > 0 ? [trailing] : []),
  ];
  return new Uint8Array(Buffer.concat(parts));
}

/** Inspect chunks of a PNG to verify canonical single-IDAT 8-bit RGB form. */
function pngChunkTypes(png: Uint8Array): {
  chunks: string[];
  colorType: number;
  depth: number;
  trailingBytes: number;
} {
  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  const chunks: string[] = [];
  let colorType = -1;
  let depth = -1;
  let offset = 8;
  while (offset + 12 <= png.length) {
    const length = view.getUint32(offset);
    const type = new TextDecoder().decode(png.subarray(offset + 4, offset + 8));
    chunks.push(type);
    if (type === "IHDR") {
      depth = view.getUint8(offset + 16);
      colorType = view.getUint8(offset + 17);
    }
    offset += 12 + length;
    if (type === "IEND") break;
  }
  return { chunks, colorType, depth, trailingBytes: png.length - offset };
}

/** Build a patterned RGB raster for template matching & pixel-parity checks. */
function patternRaster(width = 32, height = 24): Raster {
  const rgb = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 3;
      rgb[i] = (x * 7 + 13) & 0xff;
      rgb[i + 1] = (y * 11 + 29) & 0xff;
      rgb[i + 2] = ((x ^ y) * 5 + 41) & 0xff;
    }
  }
  return { width, height, rgb };
}

const SAMPLE_PNG = encodePng(patternRaster());
const SAMPLE_IMAGE_TARGET: DeskTarget = {
  by: "image",
  pngBase64: Buffer.from(SAMPLE_PNG).toString("base64"),
};
const SAMPLE_OCR_TARGET: DeskTarget = {
  by: "text",
  text: "Submit",
  source: "ocr",
};

interface MockVisionLog {
  wrappedCalls: Array<{ kind: string; hasCaptureCheck: boolean }>;
  visionDecodedRasters: Raster[];
  visionRawPngs: Uint8Array[];
  lastCaptureCheck?: VisionCaptureCheck;
}

/**
 * Faithful test double of `@vibecontrols/vibe-plugin-desk-vision`'s
 * `VisionProvider` / `VisionDesk` contract:
 * - enforces `offersVision` (`screenshot` + `click` + (`captureCheck` or `x11`));
 * - adds `image` (and `text` when `ocrVersion !== null`) to `capabilities()`;
 * - captures via `backend.act({ type: "screenshot" }, context)`, enforces
 *   `capture_check_missing` / `screenshot_unmasked` / `captureCheck` verdict,
 *   decodes PNG with `decodePng`, issues `vis:*` refs, and forwards actions as
 *   `point` targets;
 * - passes every non-vision action straight through to `backend.act`.
 */
function createMockVisionProvider(
  options: { ocrVersion?: string | null } = {},
): { provider: DeskVisionProvider; log: MockVisionLog } {
  const ocrVersion =
    options.ocrVersion === undefined ? "5.3.4" : options.ocrVersion;
  const log: MockVisionLog = {
    wrappedCalls: [],
    visionDecodedRasters: [],
    visionRawPngs: [],
  };

  const provider: DeskVisionProvider = {
    kind: "vision",
    deskContractVersion: 3,
    ocrVersion,
    wrap(backend, wrapOpts = {}) {
      const captureCheck = wrapOpts.captureCheck;
      log.wrappedCalls.push({
        kind: backend.kind,
        hasCaptureCheck: captureCheck !== undefined,
      });
      if (captureCheck) log.lastCaptureCheck = captureCheck;

      const refsByDesk = new Map<
        string,
        Map<string, { x: number; y: number; name?: string }>
      >();
      const refsFor = (deskId: string) => {
        let map = refsByDesk.get(deskId);
        if (!map) {
          map = new Map();
          refsByDesk.set(deskId, map);
        }
        return map;
      };
      let counter = 0;

      const offersVision = () =>
        backend.actions.includes("screenshot") &&
        backend.actions.includes("click") &&
        (captureCheck !== undefined || backend.kind === "x11");

      const providerKinds = (): readonly DeskTargetKind[] =>
        backend.capabilities?.().targetKinds ?? DESK_V2_TARGET_KINDS;

      const targetOf = (action: DeskAction): DeskTarget | undefined =>
        "target" in action ? action.target : undefined;

      const isVisionTarget = (target: DeskTarget): boolean => {
        if (target.by === "image") return true;
        if (target.by === "text") {
          return (
            target.source === "ocr" ||
            (target.source === undefined && !providerKinds().includes("text"))
          );
        }
        if (target.by === "ref") return target.ref.startsWith("vis:");
        return false;
      };

      const captureAndVerify = async (
        context: Parameters<DeskBackend["act"]>[1],
      ): Promise<
        { ok: true; raster: Raster } | { ok: false; result: DeskBackendResult }
      > => {
        if (!captureCheck && backend.kind !== "x11") {
          return {
            ok: false,
            result: {
              ok: false,
              error: {
                code: "DESK_UNAVAILABLE",
                message: `image and OCR targets are off on a ${backend.kind} desk: nothing checks that its screenshots are masked`,
                detail: { reason: "capture_check_missing" },
              },
            },
          };
        }
        const shot = await backend.act({ type: "screenshot" }, context);
        if (!shot.ok) return { ok: false, result: shot };
        if (!shot.screenshotPng || shot.screenshotPng.byteLength === 0) {
          return {
            ok: false,
            result: {
              ok: false,
              error: {
                code: "DESK_UNAVAILABLE",
                message: "the screenshot was empty",
                detail: { reason: "screenshot_empty" },
              },
            },
          };
        }
        if (shot.screenshotPng.byteLength > VISION_MAX_PNG_BYTES) {
          return {
            ok: false,
            result: {
              ok: false,
              error: {
                code: "DESK_UNAVAILABLE",
                message: "the screenshot exceeds the maximum allowed size",
                detail: { reason: "screenshot_too_large" },
              },
            },
          };
        }
        if (shot.text !== undefined && shot.text !== "") {
          return {
            ok: false,
            result: {
              ok: false,
              error: {
                code: "DESK_UNAVAILABLE",
                message:
                  "the desk could not mask secret fields, so the screenshot is not used",
                detail: { reason: "screenshot_unmasked" },
              },
            },
          };
        }
        if (captureCheck) {
          let verdict: VisionCaptureVerdict;
          try {
            verdict = await captureCheck(shot.screenshotPng, {
              deskId: context.deskId,
              signal: context.signal,
            });
          } catch {
            verdict = { verdict: "inconclusive" };
          }
          if (verdict.verdict !== "approved") {
            return {
              ok: false,
              result: {
                ok: false,
                error: {
                  code: "DESK_UNAVAILABLE",
                  message:
                    "the on-machine check did not approve the screenshot, so it is not used",
                  detail: { reason: `capture_${verdict.verdict}` },
                },
              },
            };
          }
        }
        log.visionRawPngs.push(shot.screenshotPng);
        const raster = decodePng(shot.screenshotPng, VISION_SCREEN_LIMITS);
        log.visionDecodedRasters.push(raster);
        return { ok: true, raster };
      };

      const wrapped: DeskBackend & { readonly enforcesAppScope: boolean } = {
        get kind() {
          return backend.kind;
        },
        get actions() {
          const own = backend.actions;
          if (!offersVision()) return own;
          const added = (["find", "get"] as const).filter(
            (a) => !own.includes(a),
          );
          return added.length > 0 ? [...own, ...added] : own;
        },
        get enforcesAppScope() {
          return (
            (backend as DeskBackend & DeskSafetyHooks).enforcesAppScope === true
          );
        },
        capabilities(): DeskProviderCapabilities {
          const kinds = new Set<DeskTargetKind>(providerKinds());
          if (offersVision()) {
            kinds.add("ref").add("image");
            if (ocrVersion !== null) kinds.add("text");
          }
          return {
            actions: [...wrapped.actions],
            targetKinds: [...kinds],
            selectorPlatforms: [
              ...(backend.capabilities?.().selectorPlatforms ?? []),
            ],
          };
        },
        async act(action, context): Promise<DeskBackendResult> {
          const refs = refsFor(context.deskId);
          const target = targetOf(action);
          if (!target || !isVisionTarget(target)) {
            if (action.type === "snapshot" || action.type === "find") {
              refs.clear();
            }
            return backend.act(action, context);
          }
          if (!offersVision()) {
            return {
              ok: false,
              error: {
                code: "UNSUPPORTED_ON_DESK",
                message: `image and OCR targets are off on this ${backend.kind} desk`,
              },
            };
          }
          if (target.by === "text" && ocrVersion === null) {
            return {
              ok: false,
              error: {
                code: "UNSUPPORTED_ON_DESK",
                message: "this desk has no OCR engine (Tesseract 5)",
              },
            };
          }
          const captured = await captureAndVerify(context);
          if (!captured.ok) return captured.result;

          if (action.type === "find") {
            if (target.by === "ref") {
              const saved = refs.get(target.ref);
              if (!saved) {
                return {
                  ok: false,
                  error: {
                    code: "TARGET_NOT_FOUND",
                    message: "the ref is from an older find; find it again",
                    detail: { matches: 0 },
                  },
                };
              }
              return {
                ok: true,
                matches: [
                  {
                    ref: target.ref,
                    role: "image",
                    ...(saved.name ? { name: saved.name } : {}),
                    enabled: true,
                    visible: true,
                    bounds: { x: saved.x - 5, y: saved.y - 5, w: 10, h: 10 },
                  },
                ],
                truncated: false,
              };
            }
            const ref = `vis:${++counter}`;
            const name = target.by === "text" ? target.text : undefined;
            refs.set(ref, { x: 16, y: 12, ...(name ? { name } : {}) });
            return {
              ok: true,
              matches: [
                {
                  ref,
                  role: target.by,
                  ...(name ? { name } : {}),
                  enabled: true,
                  visible: true,
                  bounds: { x: 11, y: 7, w: 10, h: 10 },
                },
              ],
              truncated: false,
            };
          }

          if (action.type === "get") {
            if (target.by === "ref") {
              const saved = refs.get(target.ref);
              if (!saved) {
                return {
                  ok: false,
                  error: {
                    code: "TARGET_NOT_FOUND",
                    message: "the ref is from an older find; find it again",
                    detail: { matches: 0 },
                  },
                };
              }
              return { ok: true, value: saved.name ?? "7" };
            }
            return {
              ok: true,
              value: target.by === "text" ? target.text : "7",
            };
          }

          if (action.type === "click") {
            let point = { x: 16, y: 12 };
            if (target.by === "ref") {
              const saved = refs.get(target.ref);
              if (!saved) {
                return {
                  ok: false,
                  error: {
                    code: "TARGET_NOT_FOUND",
                    message: "the ref is from an older find; find it again",
                    detail: { matches: 0 },
                  },
                };
              }
              point = { x: saved.x, y: saved.y };
            }
            return backend.act(
              { ...action, target: { by: "point", ...point } },
              context,
            );
          }

          return {
            ok: false,
            error: {
              code: "UNSUPPORTED_ON_DESK",
              message: `${action.type} does not take an image or OCR target`,
            },
          };
        },
      };
      return wrapped;
    },
  };

  return { provider, log };
}

/** Build a realistic v3 desk provider (x11, windows, macos, browser, etc.). */
function createDeskProvider(
  kind: string,
  options: {
    enforcesAppScope?: boolean;
    v2Only?: boolean;
    selectorPlatforms?: DeskSelectorPlatform[];
    targetKinds?: DeskTargetKind[];
    actions?: readonly DeskActionType[];
    screenshotPng?: Uint8Array;
    screenshotText?: string;
    screenshotError?: DeskBackendResult;
    capabilitiesThrow?: boolean;
    sessionsScale?: number;
  } = {},
) {
  const calls: Array<{
    action: DeskAction;
    deskId: string;
    appScope?: { apps: readonly string[] };
  }> = [];
  let png = options.screenshotPng ?? SAMPLE_PNG;
  let text = options.screenshotText;
  let selectorPlatforms: DeskSelectorPlatform[] =
    options.selectorPlatforms ??
    (kind === "windows" ? ["uia"] : kind === "macos" ? ["ax"] : []);
  let screenshotError = options.screenshotError;

  const actions: readonly DeskActionType[] = options.actions ?? [
    ...DESK_V2_ACTION_TYPES,
    "find",
    "get",
    "list_windows",
  ];
  const targetKinds: DeskTargetKind[] =
    options.targetKinds ??
    (kind === "windows"
      ? ["ref", "point", "window", "selector", "text"]
      : kind === "macos"
        ? ["ref", "point", "window", "selector"]
        : ["ref", "point", "window"]);

  const backend: DeskBackend &
    DeskSafetyHooks & {
      sessions?: () => Promise<DeskSession[]>;
    } = {
    kind,
    actions,
    ...(options.enforcesAppScope ? { enforcesAppScope: true } : {}),
    ...(options.v2Only
      ? {}
      : {
          capabilities: (): DeskProviderCapabilities => {
            if (options.capabilitiesThrow) {
              throw new Error("capabilities unavailable");
            }
            return {
              actions: [...actions],
              targetKinds: [...targetKinds],
              selectorPlatforms: [...selectorPlatforms],
            };
          },
        }),
    ...(options.sessionsScale !== undefined
      ? {
          sessions: async (): Promise<DeskSession[]> => [
            {
              sessionKey: "default",
              kind: "console",
              interactive: true,
              locked: false,
              width: 32,
              height: 24,
              scale: options.sessionsScale!,
              busy: null,
              missingPermissions: [],
            },
          ],
        }
      : {}),
    activeApp: async () => ({ name: "Calculator" }),
    async act(action, context): Promise<DeskBackendResult> {
      const scope = (context as { appScope?: { apps: readonly string[] } })
        .appScope;
      calls.push({
        action,
        deskId: context.deskId,
        ...(scope ? { appScope: scope } : {}),
      });
      if (action.type === "screenshot") {
        if (screenshotError) return screenshotError;
        return {
          ok: true,
          screenshotPng: png,
          ...(text !== undefined ? { text } : {}),
        };
      }
      if (action.type === "list_windows") {
        return {
          ok: true,
          windows: [
            {
              app: "Calculator",
              title: "Calculator",
              bounds: { x: 0, y: 0, w: 32, h: 24 },
              state: "normal",
              focused: true,
            },
          ],
        };
      }
      if (action.type === "snapshot") {
        return { ok: true, text: "snapshot-ok" };
      }
      return { ok: true, text: action.type };
    },
  };

  return {
    backend,
    calls,
    setPng: (next: Uint8Array) => {
      png = next;
    },
    setText: (next: string | undefined) => {
      text = next;
    },
    setSelectorPlatforms: (next: DeskSelectorPlatform[]) => {
      selectorPlatforms = next;
    },
    setScreenshotError: (next: DeskBackendResult | undefined) => {
      screenshotError = next;
    },
  };
}

async function setupManager(options: {
  kind: string;
  pluginName?: string;
  withVision?: boolean;
  ocrVersion?: string | null;
  enforcesAppScope?: boolean;
  v2Only?: boolean;
  selectorPlatforms?: DeskSelectorPlatform[];
  targetKinds?: DeskTargetKind[];
  screenshotPng?: Uint8Array;
  screenshotText?: string;
  checkDecodedPixels?: Parameters<typeof wrapWithVision>[2] extends
    infer O | undefined
    ? O extends { checkDecodedPixels?: infer F }
      ? F
      : never
    : never;
}) {
  const pluginName = options.pluginName ?? `desk-${options.kind}`;
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
  const desk = createDeskProvider(options.kind, options);
  h.host.serviceRegistry?.registerProvider?.("desk", desk.backend, pluginName);
  let visionMock: ReturnType<typeof createMockVisionProvider> | undefined;
  if (options.withVision) {
    visionMock = createMockVisionProvider({ ocrVersion: options.ocrVersion });
    h.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      visionMock.provider,
      DESK_VISION_PLUGIN_NAME,
    );
  }
  const manager = new DeskManager({
    dataDir: dir(),
    ...(options.checkDecodedPixels
      ? { checkDecodedPixels: options.checkDecodedPixels }
      : {}),
  });
  await manager.init(h.host);
  return { h, desk, manager, pluginName, visionMock };
}

describe("vision provider type guard and eligibility", () => {
  it("validates VisionProvider shape strictly", () => {
    expect(isDeskVisionProvider(null)).toBe(false);
    expect(isDeskVisionProvider("desk-vision")).toBe(false);
    expect(
      isDeskVisionProvider({ kind: "x11", actions: [], act: () => {} }),
    ).toBe(false);
    expect(
      isDeskVisionProvider({
        kind: "vision",
        deskContractVersion: 2,
        ocrVersion: null,
        wrap: () => {},
      }),
    ).toBe(false);
    expect(
      isDeskVisionProvider({
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: 123,
        wrap: () => {},
      }),
    ).toBe(false);
    expect(
      isDeskVisionProvider({
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: null,
        wrap: () => {},
      }),
    ).toBe(true);
    expect(
      isDeskVisionProvider({
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: "5.3.4",
        wrap: () => {},
      }),
    ).toBe(true);
  });

  it("allows captureCheck only on x11 and scope-enforcing windows/macos providers with screenshot+click", () => {
    expect(supportsVisionCaptureCheck(createDeskProvider("x11").backend)).toBe(
      true,
    );
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("x11", { actions: ["screenshot"] }).backend,
      ),
    ).toBe(false);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("windows", { enforcesAppScope: true }).backend,
      ),
    ).toBe(true);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("windows", { enforcesAppScope: false }).backend,
      ),
    ).toBe(false);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("macos", { enforcesAppScope: true }).backend,
      ),
    ).toBe(true);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("macos", { enforcesAppScope: false }).backend,
      ),
    ).toBe(false);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("windows", { enforcesAppScope: true, v2Only: true })
          .backend,
      ),
    ).toBe(false);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("macos", { enforcesAppScope: true, v2Only: true })
          .backend,
      ),
    ).toBe(false);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("browser", { enforcesAppScope: true }).backend,
      ),
    ).toBe(false);
    expect(
      supportsVisionCaptureCheck(
        createDeskProvider("custom", { enforcesAppScope: true }).backend,
      ),
    ).toBe(false);
  });
});

describe("golden parity: desks without desk-vision and Steward desks are byte-identical", () => {
  it("desks without desk-vision have identical providers, capabilities, routes, and act results", async () => {
    for (const kind of ["x11", "windows", "macos", "browser"] as const) {
      const { manager, pluginName } = await setupManager({
        kind,
        enforcesAppScope: kind !== "browser",
        withVision: false,
      });
      const caps = manager.capabilitiesOf(pluginName);
      expect(caps?.targetKinds).not.toContain("image");
      if (kind !== "windows") {
        expect(caps?.targetKinds).not.toContain("text");
      }
      const listed = manager.listProviders();
      expect(listed).toHaveLength(1);
      expect(listed[0]?.capabilities?.targetKinds).not.toContain("image");

      const shot = await manager.act(
        {
          deskId: "d1",
          fencingToken: "1",
          idempotencyKey: "k-shot",
          timeoutMs: 5_000,
          action: { type: "screenshot" },
        },
        pluginName,
      );
      expect(shot.ok).toBe(true);
      expect(shot.provenance).toBe("UNTRUSTED");
      expect(
        Buffer.from(shot.screenshotPng!).equals(Buffer.from(SAMPLE_PNG)),
      ).toBe(true);

      // Image target is refused before hitting provider.
      const refused = await manager.act(
        {
          deskId: "d1",
          deskContractVersion: 3,
          fencingToken: "1",
          idempotencyKey: "k-img",
          timeoutMs: 5_000,
          action: { type: "find", target: SAMPLE_IMAGE_TARGET },
        },
        pluginName,
      );
      expect(refused).toEqual({
        ok: false,
        provenance: "UNTRUSTED",
        error: {
          code: "UNSUPPORTED_ON_DESK",
          message: `this ${kind} desk cannot resolve a image target`,
        },
      });
    }
  });

  it("Steward v2 desks without desk-vision and with desk-vision produce byte-identical wire results", async () => {
    const rawPng = customPng(
      { width: 2, height: 2, depth: 8, colorType: 6 },
      Uint8Array.from([
        0, 10, 20, 30, 0, 40, 50, 60, 255, 0, 70, 80, 90, 128, 100, 110, 120,
        255,
      ]),
      [["tEXt", new TextEncoder().encode("Comment\0raw-steward-bytes")]],
    );

    const runStewardScenario = async (withVision: boolean) => {
      const { manager, pluginName } = await setupManager({
        kind: "x11",
        v2Only: true,
        enforcesAppScope: true,
        withVision,
        screenshotPng: rawPng,
        screenshotText: "unmasked: no AT-SPI",
      });
      const routes = createDeskRoutes(manager);
      const act = async (idempotencyKey: string, action: DeskAction) => {
        const res = await routes.handle(
          new Request("http://localhost/act", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              provider: pluginName,
              deskId: "steward-desk",
              fencingToken: "10",
              idempotencyKey,
              timeoutMs: 5_000,
              action,
            }),
          }),
        );
        return res.json();
      };
      return {
        shot: await act("s1", { type: "screenshot" }),
        snap: await act("s2", { type: "snapshot" }),
        click: await act("s3", {
          type: "click",
          target: { by: "point", x: 10, y: 20 },
        }),
        replay: await act("s3", {
          type: "click",
          target: { by: "point", x: 10, y: 20 },
        }),
        stale: await manager.act(
          {
            deskId: "steward-desk",
            fencingToken: "5",
            idempotencyKey: "s4",
            timeoutMs: 5_000,
            action: { type: "snapshot" },
          },
          pluginName,
        ),
      };
    };

    const withoutVision = await runStewardScenario(false);
    const withVision = await runStewardScenario(true);
    // Exact byte-for-byte identity across direct screenshot, snapshot, click,
    // idempotent replay, and stale fencing refusal.
    expect(withVision).toEqual(withoutVision);
  });

  it("v2 Steward browser desk stays completely unwrapped even when desk-vision is installed", async () => {
    const withoutV = await setupManager({
      kind: "browser",
      v2Only: true,
      withVision: false,
    });
    const withV = await setupManager({
      kind: "browser",
      v2Only: true,
      withVision: true,
    });
    expect(withV.manager.listProviders()).toEqual(
      withoutV.manager.listProviders(),
    );
    expect(withV.manager.capabilitiesOf("desk-browser")).toEqual(
      withoutV.manager.capabilitiesOf("desk-browser"),
    );
    expect(withV.visionMock?.log.wrappedCalls).toEqual([]);
  });
});

describe("capabilities().targetKinds and wrapper lifecycle inside the desk guard", () => {
  it("lists image and text only when desk-vision wrapper is active (and text only when OCR is present)", async () => {
    const { h, manager, pluginName } = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: false,
    });
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toEqual([
      "ref",
      "point",
      "window",
    ]);

    // Register desk-vision WITHOUT OCR -> image added, text NOT added.
    const noOcr = createMockVisionProvider({ ocrVersion: null });
    h.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      noOcr.provider,
      DESK_VISION_PLUGIN_NAME,
    );
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("image");
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).not.toContain(
      "text",
    );

    // Reload desk-vision WITH OCR -> image and text both listed.
    const withOcr = createMockVisionProvider({ ocrVersion: "5.3.4" });
    h.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      withOcr.provider,
      DESK_VISION_PLUGIN_NAME,
    );
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("image");
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("text");

    // Unload desk-vision -> immediately reverts to provider's own targetKinds.
    h.byType.get(DESK_VISION_PROVIDER_TYPE)?.delete(DESK_VISION_PLUGIN_NAME);
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toEqual([
      "ref",
      "point",
      "window",
    ]);
  });

  it("wraps once per provider so vis:* refs persist across calls, and resets on reload", async () => {
    const { h, desk, manager, pluginName, visionMock } = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
    });

    const found = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "k-find",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
    );
    expect(found.ok).toBe(true);
    expect(found.provenance).toBe("UNTRUSTED");
    const ref = found.matches?.[0]?.ref;
    expect(ref).toMatch(/^vis:g\d+:1$/);

    const clicked = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "k-click",
        timeoutMs: 5_000,
        action: { type: "click", target: { by: "ref", ref: ref! } },
      },
      pluginName,
    );
    expect(clicked.ok).toBe(true);
    expect(desk.calls.some((c) => c.action.type === "click")).toBe(true);
    // Wrapped exactly once for the same (provider, vision) pair.
    expect(visionMock?.log.wrappedCalls).toHaveLength(1);

    // Reloading desk-vision wraps fresh with a new generation so even after
    // the new wrapper issues its own first ref (`vis:g<n+1>:1`), the old ref
    // CANNOT alias onto it, while the desk guard keeps its fencing token.
    const reloaded = createMockVisionProvider({ ocrVersion: "5.4.0" });
    h.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      reloaded.provider,
      DESK_VISION_PLUGIN_NAME,
    );
    const freshFound = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "k-new-find",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
    );
    expect(freshFound.ok).toBe(true);
    const freshRef = freshFound.matches?.[0]?.ref;
    expect(freshRef).toMatch(/^vis:g\d+:1$/);
    expect(freshRef).not.toBe(ref);

    const staleRef = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "k-old-ref",
        timeoutMs: 5_000,
        action: { type: "click", target: { by: "ref", ref: ref! } },
      },
      pluginName,
    );
    expect(staleRef.ok).toBe(false);
    expect(staleRef.error?.code).toBe("TARGET_NOT_FOUND");
    expect(await manager.fenceOf("d1", pluginName)).toBe(1n);
  });

  it("isolates vision refs across app scopes and leases (no cross-scope or cross-lease recall)", async () => {
    const { manager, pluginName } = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
    });
    const foundA = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "scope-find-a",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_OCR_TARGET },
      },
      pluginName,
      { appScope: { apps: ["app-a"] } },
    );
    expect(foundA.ok).toBe(true);
    const refA = foundA.matches![0]!.ref;

    // Recalling refA under a DIFFERENT appScope must fail TARGET_NOT_FOUND.
    const crossScope = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "scope-get-b",
        timeoutMs: 5_000,
        action: { type: "get", what: "text", target: { by: "ref", ref: refA } },
      },
      pluginName,
      { appScope: { apps: ["app-b"] } },
    );
    expect(crossScope.ok).toBe(false);
    expect(crossScope.error?.code).toBe("TARGET_NOT_FOUND");

    // Raising the fence invalidates refA even under the same appScope.
    await manager.raiseFence("d1", "2", pluginName);
    const crossLease = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "2",
        idempotencyKey: "lease-get-a",
        timeoutMs: 5_000,
        action: { type: "get", what: "text", target: { by: "ref", ref: refA } },
      },
      pluginName,
      { appScope: { apps: ["app-a"] } },
    );
    expect(crossLease.ok).toBe(false);
    expect(crossLease.error?.code).toBe("TARGET_NOT_FOUND");

    // Comma in an app name cannot collide with a two-app scope (`["a,b"]` vs `["a","b"]`).
    const foundComma = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "2",
        idempotencyKey: "scope-comma-1",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_OCR_TARGET },
      },
      pluginName,
      { appScope: { apps: ["a,b"] } },
    );
    expect(foundComma.ok).toBe(true);
    const commaRef = foundComma.matches![0]!.ref;

    // A no-op raiseFence (equal/lower token) does NOT invalidate the live ref.
    await manager.raiseFence("d1", "2", pluginName);
    const stillValid = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "2",
        idempotencyKey: "scope-comma-ok",
        timeoutMs: 5_000,
        action: {
          type: "get",
          what: "text",
          target: { by: "ref", ref: commaRef },
        },
      },
      pluginName,
      { appScope: { apps: ["a,b"] } },
    );
    expect(stillValid.ok).toBe(true);

    // Distinct two-app scope `["a", "b"]` MUST NOT see `["a,b"]`'s ref.
    const collided = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "2",
        idempotencyKey: "scope-comma-2",
        timeoutMs: 5_000,
        action: {
          type: "get",
          what: "text",
          target: { by: "ref", ref: commaRef },
        },
      },
      pluginName,
      { appScope: { apps: ["a", "b"] } },
    );
    expect(collided.ok).toBe(false);
    expect(collided.error?.code).toBe("TARGET_NOT_FOUND");
  });

  it("refreshes master remote-control setting and wrapper liveness before vision dispatches input", async () => {
    // 1. Turning desk.remote-control off mid-capture blocks the translated click.
    const cfgCtx = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
      checkDecodedPixels: () => {
        cfgCtx.h.config[DESK_CONFIG.remoteControl] = "off";
        return { verdict: "approved", origin: { x: 0, y: 0 }, pixelRatio: 1 };
      },
    });
    const blockedClick = await cfgCtx.manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "mid-off",
        timeoutMs: 5_000,
        action: { type: "click", target: SAMPLE_IMAGE_TARGET },
      },
      cfgCtx.pluginName,
    );
    expect(blockedClick.ok).toBe(false);
    expect(blockedClick.error?.code).toBe("LOCAL_CONSENT_OFF");
    expect(cfgCtx.desk.calls.filter((c) => c.action.type === "click")).toEqual(
      [],
    );

    // 2. Unloading desk-vision mid-capture blocks the translated click AND
    // read-only observations immediately.
    const unloadCtx = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
      checkDecodedPixels: () => {
        unloadCtx.h.byType
          .get(DESK_VISION_PROVIDER_TYPE)
          ?.delete(DESK_VISION_PLUGIN_NAME);
        return { verdict: "approved", origin: { x: 0, y: 0 }, pixelRatio: 1 };
      },
    });
    const unloadedClick = await unloadCtx.manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "mid-unload",
        timeoutMs: 5_000,
        action: { type: "click", target: SAMPLE_IMAGE_TARGET },
      },
      unloadCtx.pluginName,
    );
    expect(unloadedClick.ok).toBe(false);
    expect(
      unloadCtx.desk.calls.filter((c) => c.action.type === "click"),
    ).toEqual([]);

    // 3. A request that fails admission with a higher token MUST NOT advance the fence.
    const fenceCtx = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
    });
    expect(
      (
        await fenceCtx.manager.act(
          {
            deskId: "d1",
            deskContractVersion: 3,
            fencingToken: "1",
            idempotencyKey: "f-init",
            timeoutMs: 5_000,
            action: { type: "find", target: SAMPLE_IMAGE_TARGET },
          },
          fenceCtx.pluginName,
        )
      ).ok,
    ).toBe(true);
    const refusedHigh = await fenceCtx.manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "99",
        idempotencyKey: "f-refused",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      fenceCtx.pluginName,
      { admit: () => "consent withdrawn" },
    );
    expect(refusedHigh.error?.code).toBe("LOCAL_CONSENT_OFF");
    expect(await fenceCtx.manager.fenceOf("d1", fenceCtx.pluginName)).toBe(1n);
  });

  it("enforces desk guard fencing, idempotency, kill switch, consent, concurrent dedup, and mid-flight takeover abort", async () => {
    const { h, desk, manager, pluginName } = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
    });

    // Concurrent duplicate retries with the same idempotencyKey click only once.
    const req = {
      deskId: "d1",
      deskContractVersion: 3 as const,
      fencingToken: "5",
      idempotencyKey: "idem-1",
      timeoutMs: 5_000,
      action: { type: "click", target: SAMPLE_IMAGE_TARGET } as DeskAction,
    };
    const [r1, r2] = await Promise.all([
      manager.act(req, pluginName),
      manager.act(req, pluginName),
    ]);
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    expect(desk.calls.filter((c) => c.action.type === "click")).toHaveLength(1);

    // Turning remote control off refuses even a replayed idempotencyKey.
    h.config[DESK_CONFIG.remoteControl] = "off";
    const replayNoConsent = await manager.act(req, pluginName);
    expect(replayNoConsent.error?.code).toBe("LOCAL_CONSENT_OFF");
    h.config[DESK_CONFIG.remoteControl] = "on";

    // Stale fence is refused before vision runs.
    const stale = await manager.act(
      { ...req, fencingToken: "4", idempotencyKey: "idem-2" },
      pluginName,
    );
    expect(stale.error?.code).toBe("STALE_FENCING_TOKEN");

    // Kill switch refuses both new requests AND replayed idempotencyKeys.
    manager.engageKillSwitch();
    const replayKilled = await manager.act(req, pluginName);
    expect(replayKilled.error?.code).toBe("KILL_SWITCH");
    const killed = await manager.act(
      { ...req, fencingToken: "6", idempotencyKey: "idem-3" },
      pluginName,
    );
    expect(killed.error?.code).toBe("KILL_SWITCH");

    // Mid-flight standalone vision action is aborted when raiseFence fires
    // during capture/matching, so no click reaches the provider.
    let releaseCapture!: () => void;
    const captureStarted = new Promise<void>((resolveStarted) => {
      releaseCapture = resolveStarted;
    });
    let allowContinue!: () => void;
    const waitContinue = new Promise<void>((resolveContinue) => {
      allowContinue = resolveContinue;
    });
    const slowCtx = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
      checkDecodedPixels: async () => {
        releaseCapture();
        await waitContinue;
        return { verdict: "approved", origin: { x: 0, y: 0 }, pixelRatio: 1 };
      },
    });
    const inFlight = slowCtx.manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "slow-click",
        timeoutMs: 5_000,
        action: { type: "click", target: SAMPLE_IMAGE_TARGET },
      },
      slowCtx.pluginName,
    );
    await captureStarted;
    await slowCtx.manager.raiseFence("d1", "2", slowCtx.pluginName);
    allowContinue();
    const fencedResult = await inFlight;
    expect(fencedResult.ok).toBe(false);
    expect(fencedResult.error?.code).toBe("STALE_FENCING_TOKEN");
    expect(slowCtx.desk.calls.filter((c) => c.action.type === "click")).toEqual(
      [],
    );
  });

  it("resolves only canonical desk-vision when getProviderByName exists, supports legacy getProvider, and degrades gracefully if wrap fails", async () => {
    const desk = createDeskProvider("x11", { enforcesAppScope: true });
    const mock = createMockVisionProvider();

    // Arbitrary plugin name under desk-vision type is IGNORED when getProviderByName exists.
    const spoofHost = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    spoofHost.host.serviceRegistry?.registerProvider?.(
      "desk",
      desk.backend,
      "desk-x11",
    );
    spoofHost.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      mock.provider,
      "evil-vision-spoof",
    );
    const spoofManager = new DeskManager({ dataDir: dir() });
    await spoofManager.init(spoofHost.host);
    expect(spoofManager.capabilitiesOf("desk-x11")?.targetKinds).not.toContain(
      "image",
    );

    // Legacy registry without getProviderByName falls back to getProvider.
    const legacyHost: HostServices = {
      serviceRegistry: {
        getProvider: <T>(type: string) =>
          type === DESK_VISION_PROVIDER_TYPE ? (mock.provider as T) : undefined,
        listProvidersForType: () => [],
      } as HostServices["serviceRegistry"],
      getConfig: async (key) =>
        key === DESK_CONFIG.remoteControl ? "on" : undefined,
    };
    const legacyManager = new DeskManager({ dataDir: dir() });
    await legacyManager.init(legacyHost);
    expect(legacyManager.listProviders()).toEqual([]);

    // If wrap throws or returns an invalid object, manager falls back to raw backend.
    const badHost = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    badHost.host.serviceRegistry?.registerProvider?.(
      "desk",
      desk.backend,
      "desk-x11",
    );
    badHost.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      {
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: null,
        wrap: () => {
          throw new Error("wrap boom");
        },
      },
      DESK_VISION_PLUGIN_NAME,
    );
    const fallbackManager = new DeskManager({ dataDir: dir() });
    await fallbackManager.init(badHost.host);
    expect(
      fallbackManager.capabilitiesOf("desk-x11")?.targetKinds,
    ).not.toContain("image");

    badHost.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      {
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: null,
        wrap: () => ({ notABackend: true }),
      },
      DESK_VISION_PLUGIN_NAME,
    );
    expect(
      fallbackManager.capabilitiesOf("desk-x11")?.targetKinds,
    ).not.toContain("image");
  });
});

describe("cross-OS DR10 captureCheck (Linux X11, Windows, macOS, Browser, unknown)", () => {
  it("Linux (x11): approves masked captures (unscoped and scoped) and refuses unmasked warnings", async () => {
    const { desk, manager, pluginName } = await setupManager({
      kind: "x11",
      enforcesAppScope: true,
      withVision: true,
    });

    // Unscoped masked capture -> approved.
    const okUnscoped = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "x11-1",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_OCR_TARGET },
      },
      pluginName,
    );
    expect(okUnscoped.ok).toBe(true);

    // Scoped masked capture -> approved and appScope reaches the provider.
    const okScoped = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "x11-2",
        timeoutMs: 5_000,
        action: { type: "click", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: ["calculator"] } },
    );
    expect(okScoped.ok).toBe(true);
    expect(
      desk.calls.some(
        (c) =>
          c.action.type === "screenshot" &&
          c.appScope?.apps[0] === "calculator",
      ),
    ).toBe(true);

    // Unmasked warning in shot.text -> refused, never runs vision.
    desk.setText("unmasked: AT-SPI unavailable");
    const unmasked = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "x11-3",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
    );
    expect(unmasked.ok).toBe(false);
    expect(unmasked.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "screenshot_unmasked" },
    });
  });

  it("Windows: approves ONLY scoped masked captures with enforcesAppScope+UIA; refuses unscoped, missing UIA, warning, or legacy providers", async () => {
    const { desk, manager, pluginName } = await setupManager({
      kind: "windows",
      enforcesAppScope: true,
      withVision: true,
    });
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("image");
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("text");

    // Scoped masked Windows capture -> approved.
    const okScoped = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "win-1",
        timeoutMs: 5_000,
        action: { type: "click", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: ["notepad"] } },
    );
    expect(okScoped.ok).toBe(true);

    // Unscoped Windows capture (CopyFromScreen + post-capture UIA walk TOCTOU) -> REFUSED!
    const refusedUnscoped = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "win-2",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_OCR_TARGET },
      },
      pluginName,
    );
    expect(refusedUnscoped.ok).toBe(false);
    expect(refusedUnscoped.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });

    // UIA unavailable (selectorPlatforms cleared) even with appScope -> refused closed.
    desk.setSelectorPlatforms([]);
    const noUia = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "win-3",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: ["notepad"] } },
    );
    expect(noUia.ok).toBe(false);
    expect(noUia.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });

    // Restore UIA, set unmasked warning -> refused closed.
    desk.setSelectorPlatforms(["uia"]);
    desk.setText("unmasked: UI Automation unavailable");
    const unmasked = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "win-4",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: ["notepad"] } },
    );
    expect(unmasked.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "screenshot_unmasked" },
    });

    // Windows provider WITHOUT enforcesAppScope -> no captureCheck, no image capability.
    const legacy = await setupManager({
      kind: "windows",
      enforcesAppScope: false,
      withVision: true,
    });
    expect(
      legacy.manager.capabilitiesOf("desk-windows")?.targetKinds,
    ).not.toContain("image");
    expect(legacy.visionMock?.log.wrappedCalls[0]?.hasCaptureCheck).toBe(false);
  });

  it("macOS: approves ONLY scoped masked captures with AX; refuses unscoped captures (DR10)", async () => {
    const { desk, manager, pluginName } = await setupManager({
      kind: "macos",
      enforcesAppScope: true,
      withVision: true,
    });
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("image");
    expect(manager.capabilitiesOf(pluginName)?.targetKinds).toContain("text");

    // Unscoped macOS screenshot is unmasked in DeskHelper -> MUST BE REFUSED!
    const unscoped = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "mac-1",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
    );
    expect(unscoped.ok).toBe(false);
    expect(unscoped.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });

    // Empty appScope -> MUST BE REFUSED!
    const emptyScope = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "mac-2",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: [] } },
    );
    expect(emptyScope.ok).toBe(false);
    expect(emptyScope.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });

    // Scoped macOS capture with AX -> approved!
    const scoped = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "mac-3",
        timeoutMs: 5_000,
        action: { type: "click", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: ["calculator"] } },
    );
    expect(scoped.ok).toBe(true);

    // Without AX in selectorPlatforms -> refused closed!
    desk.setSelectorPlatforms([]);
    const noAx = await manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "mac-4",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      pluginName,
      { appScope: { apps: ["calculator"] } },
    );
    expect(noAx.ok).toBe(false);
    expect(noAx.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });

    // macOS provider WITHOUT enforcesAppScope -> no captureCheck, no image capability.
    const legacy = await setupManager({
      kind: "macos",
      enforcesAppScope: false,
      withVision: true,
    });
    expect(
      legacy.manager.capabilitiesOf("desk-macos")?.targetKinds,
    ).not.toContain("image");
    expect(legacy.visionMock?.log.wrappedCalls[0]?.hasCaptureCheck).toBe(false);
  });

  it("Browser and unknown providers receive no captureCheck and refuse with capture_check_missing", async () => {
    for (const kind of ["browser", "unknown-desk"] as const) {
      const { manager, pluginName, visionMock } = await setupManager({
        kind,
        enforcesAppScope: true,
        withVision: true,
      });
      expect(manager.capabilitiesOf(pluginName)?.targetKinds).not.toContain(
        "image",
      );
      expect(manager.capabilitiesOf(pluginName)?.targetKinds).not.toContain(
        "text",
      );
      expect(visionMock?.log.wrappedCalls[0]?.hasCaptureCheck).toBe(false);

      // Guard refuses image target as UNSUPPORTED_ON_DESK.
      const guarded = await manager.act(
        {
          deskId: "d1",
          deskContractVersion: 3,
          fencingToken: "1",
          idempotencyKey: `k-${kind}`,
          timeoutMs: 5_000,
          action: { type: "find", target: SAMPLE_IMAGE_TARGET },
        },
        pluginName,
      );
      expect(guarded.error?.code).toBe("UNSUPPORTED_ON_DESK");

      // Direct internal screenshot call on the adapter refuses DESK_UNAVAILABLE / capture_check_missing.
      const raw = createDeskProvider(kind, { enforcesAppScope: true }).backend;
      let capturedAdapter: DeskBackend | undefined;
      wrapWithVision(raw, {
        kind: "vision",
        deskContractVersion: 3,
        ocrVersion: "5.3.4",
        wrap: (adapter) => {
          capturedAdapter = adapter;
          return adapter;
        },
      });
      const direct = await capturedAdapter!.act(
        { type: "screenshot" },
        { deskId: "d1", signal: new AbortController().signal, paths: {} },
      );
      expect(direct).toMatchObject({
        ok: false,
        error: {
          code: "DESK_UNAVAILABLE",
          detail: { reason: "capture_check_missing" },
        },
      });
    }
  });
});

describe("single-decoder parity and anti-spoofing (BOFF-19302 / BOFF-19303)", () => {
  it("captureCheck and desk-vision judge bit-for-bit identical RGB pixels across palette, RGBA, 16-bit, greyscale, and filtered PNGs, while rejecting trailing polyglot payloads and bad CRCs", async () => {
    const cases: Array<{ name: string; png: Uint8Array }> = [
      {
        name: "palette (colorType 3) with ancillary chunk",
        png: customPng(
          { width: 2, height: 1, depth: 8, colorType: 3 },
          Uint8Array.from([0, 0, 1]),
          [
            ["PLTE", Uint8Array.from([11, 22, 33, 44, 55, 66])],
            ["tEXt", new TextEncoder().encode("Title\0non-canonical")],
          ],
        ),
      },
      {
        name: "RGBA (colorType 6) with non-zero RGB under alpha=0",
        png: customPng(
          { width: 2, height: 1, depth: 8, colorType: 6 },
          Uint8Array.from([0, 200, 100, 50, 0, 10, 20, 30, 255]),
        ),
      },
      {
        name: "16-bit RGB (depth 16)",
        png: customPng(
          { width: 1, height: 2, depth: 16, colorType: 2 },
          Uint8Array.from([
            0, 0x12, 0xff, 0x34, 0x80, 0x56, 0x01, 0, 0x78, 0x00, 0x9a, 0x44,
            0xbc, 0x99,
          ]),
        ),
      },
      {
        name: "8-bit greyscale (colorType 0)",
        png: solidPng(6, 4, 173),
      },
      {
        name: "row-filtered RGB (Sub/Up/Avg/Paeth)",
        png: customPng(
          { width: 2, height: 4, depth: 8, colorType: 2 },
          Uint8Array.from([
            1, 10, 20, 30, 5, 5, 5, 2, 1, 1, 1, 2, 2, 2, 3, 4, 4, 4, 9, 9, 9, 4,
            1, 2, 3, 4, 5, 6,
          ]),
        ),
      },
    ];

    for (const [idx, testCase] of cases.entries()) {
      const judged: Raster[] = [];
      const { manager, pluginName, visionMock } = await setupManager({
        kind: "windows",
        enforcesAppScope: true,
        withVision: true,
        screenshotPng: testCase.png,
        checkDecodedPixels: (raster) => {
          judged.push(raster);
          return { verdict: "approved", origin: { x: 0, y: 0 }, pixelRatio: 1 };
        },
      });

      const res = await manager.act(
        {
          deskId: "d1",
          deskContractVersion: 3,
          fencingToken: "1",
          idempotencyKey: `parity-${idx}`,
          timeoutMs: 5_000,
          action: { type: "find", target: SAMPLE_IMAGE_TARGET },
        },
        pluginName,
        { appScope: { apps: ["notepad"] } },
      );
      expect(res.ok).toBe(true);
      expect(judged).toHaveLength(1);
      expect(visionMock?.log.visionDecodedRasters).toHaveLength(1);

      // Both captureCheck and desk-vision judged the exact same RGB pixels.
      const judgedRaster = judged[0]!;
      const visionRaster = visionMock!.log.visionDecodedRasters[0]!;
      expect(visionRaster.width).toBe(judgedRaster.width);
      expect(visionRaster.height).toBe(judgedRaster.height);
      expect(
        Buffer.from(visionRaster.rgb).equals(Buffer.from(judgedRaster.rgb)),
      ).toBe(true);

      // The PNG delivered to desk-vision is canonical: IHDR -> single IDAT -> IEND,
      // 8-bit RGB, zero ancillary chunks, zero trailing bytes.
      const inspected = pngChunkTypes(visionMock!.log.visionRawPngs[0]!);
      expect(inspected).toEqual({
        chunks: ["IHDR", "IDAT", "IEND"],
        colorType: 2,
        depth: 8,
        trailingBytes: 0,
      });
    }

    // Trailing polyglot bytes after IEND and bad CRCs are refused outright.
    const polyglot = customPng(
      { width: 2, height: 1, depth: 8, colorType: 2 },
      Uint8Array.from([0, 1, 2, 3, 4, 5, 6]),
      [],
      new TextEncoder().encode("TRAILING-POLYGLOT"),
    );
    const polyCtx = await setupManager({
      kind: "windows",
      enforcesAppScope: true,
      withVision: true,
      screenshotPng: polyglot,
    });
    const rPoly = await polyCtx.manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "poly-1",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      polyCtx.pluginName,
      { appScope: { apps: ["notepad"] } },
    );
    expect(rPoly.ok).toBe(false);
    expect(rPoly.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });
    expect(polyCtx.visionMock?.log.visionDecodedRasters).toEqual([]);
  });

  it("refuses corrupt PNGs, contaminated/inconclusive pixel checks, throwing pixel checks, and bad verdicts", async () => {
    // Corrupt PNG refused before desk-vision ever decodes it.
    const corrupt = await setupManager({
      kind: "windows",
      enforcesAppScope: true,
      withVision: true,
      screenshotPng: Buffer.from("not-a-valid-png"),
    });
    const rCorrupt = await corrupt.manager.act(
      {
        deskId: "d1",
        deskContractVersion: 3,
        fencingToken: "1",
        idempotencyKey: "c1",
        timeoutMs: 5_000,
        action: { type: "find", target: SAMPLE_IMAGE_TARGET },
      },
      corrupt.pluginName,
      { appScope: { apps: ["notepad"] } },
    );
    expect(rCorrupt.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });
    expect(corrupt.visionMock?.log.visionDecodedRasters).toEqual([]);

    // Pixel check verdicts: contaminated, inconclusive, invalid pixelRatio, throw.
    const scenarios: Array<{
      verdict: () => VisionCaptureVerdict;
      reason: string;
    }> = [
      {
        verdict: () => ({ verdict: "contaminated" }),
        reason: "capture_contaminated",
      },
      {
        verdict: () => ({ verdict: "inconclusive" }),
        reason: "capture_inconclusive",
      },
      {
        verdict: () => ({ verdict: "approved", pixelRatio: 0 }),
        reason: "capture_inconclusive",
      },
      {
        verdict: () => {
          throw new Error("pixel check failed");
        },
        reason: "capture_inconclusive",
      },
    ];
    for (const [i, sc] of scenarios.entries()) {
      const ctx = await setupManager({
        kind: "x11",
        enforcesAppScope: true,
        withVision: true,
        checkDecodedPixels: sc.verdict,
      });
      const res = await ctx.manager.act(
        {
          deskId: "d1",
          deskContractVersion: 3,
          fencingToken: "1",
          idempotencyKey: `v-${i}`,
          timeoutMs: 5_000,
          action: { type: "find", target: SAMPLE_IMAGE_TARGET },
        },
        ctx.pluginName,
      );
      expect(res.ok).toBe(false);
      expect(res.error).toMatchObject({
        code: "DESK_UNAVAILABLE",
        detail: { reason: sc.reason },
      });
      expect(ctx.visionMock?.log.visionDecodedRasters).toEqual([]);
    }
  });

  it("refuses spoofed, replayed, wrong-deskId, and aborted captureCheck calls", async () => {
    const raw = createDeskProvider("windows", {
      enforcesAppScope: true,
    }).backend;
    let adapterRef: DeskBackend | undefined;
    let checkRef: VisionCaptureCheck | undefined;
    wrapWithVision(raw, {
      kind: "vision",
      deskContractVersion: 3,
      ocrVersion: "5.3.4",
      wrap: (adapter, opts) => {
        adapterRef = adapter;
        checkRef = opts?.captureCheck;
        return adapter;
      },
    });
    expect(checkRef).toBeDefined();

    // Spoofed raw PNG never issued by adapter -> inconclusive.
    const spoofed = await checkRef!(SAMPLE_PNG, {
      deskId: "d1",
      signal: new AbortController().signal,
    });
    expect(spoofed).toEqual({ verdict: "inconclusive" });

    // Produce a genuine canonical PNG for deskId "d1" with appScope.
    const scopedWinCtx = {
      deskId: "d1",
      signal: new AbortController().signal,
      paths: {},
      appScope: { apps: ["notepad"] },
    };
    const shot = await adapterRef!.act({ type: "screenshot" }, scopedWinCtx);
    expect(shot.ok).toBe(true);
    const canonical = shot.screenshotPng!;

    // Wrong deskId -> inconclusive AND consumes/invalidates the entry.
    expect(
      await checkRef!(canonical, {
        deskId: "d2",
        signal: new AbortController().signal,
      }),
    ).toEqual({ verdict: "inconclusive" });

    // Replay with the original deskId after consumption -> still inconclusive.
    expect(
      await checkRef!(canonical, {
        deskId: "d1",
        signal: new AbortController().signal,
      }),
    ).toEqual({ verdict: "inconclusive" });

    // Fresh capture with aborted signal -> inconclusive.
    const shot2 = await adapterRef!.act({ type: "screenshot" }, scopedWinCtx);
    const aborted = new AbortController();
    aborted.abort();
    expect(
      await checkRef!(shot2.screenshotPng!, {
        deskId: "d1",
        signal: aborted.signal,
      }),
    ).toEqual({ verdict: "inconclusive" });

    // Failed internal capture strips any partial screenshotPng bytes.
    const leakyRaw = createDeskProvider("x11", {
      enforcesAppScope: true,
      screenshotError: {
        ok: false,
        screenshotPng: SAMPLE_PNG,
        error: { code: "DESK_OFFLINE", message: "capture failed" },
      },
    }).backend;
    const leakyVision = createMockVisionProvider();
    const leakyWrapped = wrapWithVision(leakyRaw, leakyVision.provider);
    const leakyRes = await leakyWrapped.act(
      { type: "find", target: SAMPLE_IMAGE_TARGET },
      { deskId: "d1", signal: new AbortController().signal, paths: {} },
    );
    expect(leakyRes.ok).toBe(false);
    expect(leakyRes.screenshotPng).toBeUndefined();
  });

  it("forwards sessions() through the vision capture adapter and fails closed on capabilities() throw", async () => {
    const provider = createDeskProvider("windows", {
      enforcesAppScope: true,
      sessionsScale: 1.5,
    });
    let adapterRef:
      | (DeskBackend & {
          sessions?: () => Promise<DeskSession[]>;
        })
      | undefined;
    wrapWithVision(provider.backend, {
      kind: "vision",
      deskContractVersion: 3,
      ocrVersion: "5.3.4",
      wrap: (adapter) => {
        adapterRef = adapter as typeof adapterRef;
        return adapter;
      },
    });
    expect(await adapterRef?.sessions?.()).toEqual([
      {
        sessionKey: "default",
        kind: "console",
        interactive: true,
        locked: false,
        width: 32,
        height: 24,
        scale: 1.5,
        busy: null,
        missingPermissions: [],
      },
    ]);

    // Capabilities throwing on Windows/macOS refuses the capture closed.
    const brokenWin = createDeskProvider("windows", {
      enforcesAppScope: true,
      capabilitiesThrow: true,
    });
    const visionMock = createMockVisionProvider();
    const wrapped = wrapWithVision(brokenWin.backend, visionMock.provider);
    const res = await wrapped.act(
      { type: "find", target: SAMPLE_IMAGE_TARGET },
      {
        deskId: "d1",
        signal: new AbortController().signal,
        paths: {},
        ...({ appScope: { apps: ["notepad"] } } as object),
      },
    );
    expect(res.ok).toBe(false);
    expect(res.error).toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "capture_inconclusive" },
    });
  });
});

describe("end-to-end plugin & DeskRunner integration with desk-vision", () => {
  it("exposes image and text targetKinds in DeskRunner.capabilities() and desk.health v3 only when desk-vision is loaded", async () => {
    const dataDir = dir();
    const plugin = createPlugin({ name: "default", dataDir });
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const x11 = createDeskProvider("x11", { enforcesAppScope: true });
    h.host.serviceRegistry?.registerProvider?.("desk", x11.backend, "desk-x11");
    await plugin.onServerStart?.(undefined, h.host);

    const remote = h.services.get("desk/remote") as DeskRemote;
    const before = await remote.health({ payload: { deskContractVersion: 3 } });
    const beforeCaps = before["capabilities"] as { targetKinds: string[] };
    expect(beforeCaps.targetKinds).not.toContain("image");
    expect(beforeCaps.targetKinds).not.toContain("text");

    const visionMock = createMockVisionProvider({ ocrVersion: "5.3.4" });
    h.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      visionMock.provider,
      DESK_VISION_PLUGIN_NAME,
    );
    const after = await remote.health({ payload: { deskContractVersion: 3 } });
    const afterCaps = after["capabilities"] as { targetKinds: string[] };
    expect(afterCaps.targetKinds).toContain("image");
    expect(afterCaps.targetKinds).toContain("text");

    await plugin.onServerStop?.({ reason: "shutdown" });
  });

  it("runs a DeskRunner script with image click and OCR get steps through DeskSafety on macOS with appScope", async () => {
    const dataDir = dir();
    const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
    const mac = createDeskProvider("macos", {
      enforcesAppScope: true,
      sessionsScale: 2,
    });
    h.host.serviceRegistry?.registerProvider?.(
      "desk",
      mac.backend,
      "desk-macos",
    );
    const visionMock = createMockVisionProvider({ ocrVersion: "5.3.4" });
    h.host.serviceRegistry?.registerProvider?.(
      DESK_VISION_PROVIDER_TYPE,
      visionMock.provider,
      DESK_VISION_PLUGIN_NAME,
    );

    const manager = new DeskManager({ dataDir });
    await manager.init(h.host);
    const subject = {
      kind: "workflow" as const,
      ref: "wf-vision",
      name: "Vision Workflow",
      version: "1",
      apps: ["Calculator"],
    };
    const store = new ConsentStore(dataDir);
    store.recordPendingSubject(subject);
    const key = subjectKey(subject.kind, subject.ref);
    const pending = store.read().pendingSubjects?.[key];
    expect(pending).toBeDefined();
    store.approveSubject(subject.kind, subject.ref, {
      request: subjectDigest(key, pending!),
    });
    const safety = new DeskSafety({
      store,
      manager,
      sessionFile: join(dataDir, SESSION_FILE),
    });
    safety.start(h.host);
    const events: unknown[] = [];
    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => null,
    });

    const script: DesktopUiScript = {
      scriptVersion: 1,
      surface: "desktop",
      steps: [
        {
          id: "click-7",
          action: "click",
          target: {
            methods: [
              {
                kind: "image",
                pngBase64: Buffer.from(SAMPLE_PNG).toString("base64"),
              },
            ],
          },
        },
        {
          id: "read-display",
          action: "getText",
          target: {
            methods: [{ kind: "ocr", text: "Submit" }],
          },
          saveAs: "display",
        },
      ],
      outputs: [{ name: "display", value: { var: "display" } }],
    };

    const ack = await runner.start(
      {
        deskContractVersion: 3,
        provider: "desk-macos",
        deskId: "default",
        jobId: "job-vision-1",
        fencingToken: "1",
        idempotencyKey: "run-vision-1",
        timeoutMs: 15_000,
        screenshots: "off",
        allowShell: false,
        scriptVersion: 1,
        schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
        subject: {
          subjectKind: "workflow",
          subjectRef: "wf-vision",
          subjectVersion: "1",
          displayName: "Vision Workflow",
          apps: ["Calculator"],
        },
        script,
      },
      subject,
      { kind: "local", onEvent: (e) => void events.push(e) },
    );
    expect(ack).toMatchObject({ accepted: true });

    // Wait for local script to finish.
    const deadline = Date.now() + 5_000;
    while (runner.current() !== null && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    const log = runner.localEvents("job-vision-1") ?? [];
    const finished = log.find((e) => e.event.kind === "finished");
    expect(finished?.event).toMatchObject({
      kind: "finished",
      status: "succeeded",
      outputs: { display: "Submit" },
    });
    expect(
      mac.calls.some(
        (c) =>
          c.action.type === "click" &&
          c.action.target.by === "point" &&
          c.appScope?.apps[0] === "calculator",
      ),
    ).toBe(true);

    runner.stop();
    safety.stop();
    manager.stop();
  });
});
