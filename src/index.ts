/**
 * @vibecontrols/vibe-plugin-desk
 *
 * The desk META plugin for BotManor Stewards (BOFF-16556; BotManor spec
 * `10-STEWARDS-TECH-SPEC.md` §7). It owns no screen of its own. Desk
 * providers do the work and register a `DeskBackend` (from
 * `@vibecontrols/plugin-sdk/desk`) under the `desk` provider type:
 *
 *   - `@vibecontrols/vibe-plugin-desk-browser`  a managed browser (BOFF-16562)
 *   - `@vibecontrols/vibe-plugin-desk-x11`      a Linux desktop  (BOFF-16563)
 *   - `@vibecontrols/vibe-plugin-desk-macos`    the person's Mac (BOFF-16565,
 *                                                Developer ID + notarised, BOFF-18070)
 *   - `@vibecontrols/vibe-plugin-desk-windows`  the person's Windows PC (BOFF-16566)
 *
 * This meta routes each action to one provider and wraps every provider in
 * the SDK desk guard, so fencing, idempotency, workspace-folder confinement,
 * timeouts, `UNTRUSTED` provenance, local consent and the kill switch are
 * enforced once, here, and not re-implemented by each provider.
 *
 * Remote control is OFF until the machine's owner runs
 * `vibe config --set desk.remote-control=on`. On top of that master switch,
 * own-machine safety (BOFF-16567, `safety.ts`) asks the person to approve
 * each Steward and grant (`vibe desk consent approve`), limits it to the apps
 * they allowed, shows who is in control, and gives them a kill switch
 * (`vibe desk kill`).
 *
 * Other plugins reach the manager in process as the `desk` / `manager`
 * service. The agent's bridge commands (B4.1) call the `desk` / `remote`
 * service, which runs every action through the safety checks.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join as joinPath } from "node:path";
import { fileURLToPath } from "node:url";

import {
  type HostServices,
  type MetaProviderRef,
  type PluginStopContext,
  type ProfileContext,
  type VibePlugin,
  type VibePluginFactory,
} from "@vibecontrols/plugin-sdk/contract";
import { createLifecycleHooks } from "@vibecontrols/plugin-sdk/lifecycle";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";
import { provisionMetaProviders } from "@vibecontrols/plugin-sdk/providers";

import { bridgeFrameSink, DeskBridgeStreams } from "./bridge-stream.js";
import { type CliCommand, registerDeskCommands } from "./cli.js";
import { ConsentStore, DAEMON_LOCK_WAIT_MS } from "./consent.js";
import { LOCAL_RUN_DIR, LocalRuns } from "./local-run.js";
import { DeskManager } from "./manager.js";
import { DeskRecorder, recordBridge } from "./recorder.js";
import { DeskRemote } from "./remote.js";
import { createDeskRoutes } from "./routes.js";
import { DeskRunner } from "./run.js";
import { jobBridge } from "./run-events.js";
import { DeskSafety, SESSION_FILE } from "./safety.js";
import { DESK_SECRET_PROVIDER_TYPE } from "./secret.js";
import { createDeskStreamService } from "./stream.js";

const PLUGIN_NAME = "desk";

/** The `desk`/`kill` service: lets a desk provider press the kill switch. */
export interface DeskKillService {
  kill(source: string): void;
}

const KILL_SOURCE_RE = /^[a-z0-9][a-z0-9._-]{0,39}$/;

/** A short, safe label for the audit trail; anything else becomes "provider". */
function killSource(source: unknown): string {
  return typeof source === "string" && KILL_SOURCE_RE.test(source)
    ? source
    : "provider";
}
const PLUGIN_PACKAGE_NAME = "@vibecontrols/vibe-plugin-desk";
const PLUGIN_VERSION = getPluginVersion();

function getPluginVersion(): string {
  try {
    let dir = dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 10 && dir && dir !== dirname(dir); i++) {
      const pkgPath = joinPath(dir, "package.json");
      if (existsSync(pkgPath)) {
        try {
          const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
            name?: string;
            version?: string;
          };
          if (
            pkg.name === PLUGIN_PACKAGE_NAME &&
            typeof pkg.version === "string"
          ) {
            return pkg.version;
          }
        } catch {
          /* malformed package.json: keep walking up */
        }
      }
      dir = dirname(dir);
    }
  } catch {
    /* fall through */
  }
  return "0.0.0";
}

/**
 * Desk providers this meta routes to. None is a platform default: a desk
 * hands a machine to a Steward, so every provider is installed on purpose,
 * never as a side effect of installing the meta.
 *
 * The macOS provider joined this list once its helper app was signed with the
 * company's Developer ID, notarised and stapled, and a real Mac showed that
 * Gatekeeper accepts it and that the person's Accessibility and Screen
 * Recording grants survive an update (BOFF-18070). Like the others it has no
 * `defaultOn`: it is offered, never installed by itself.
 *
 * The Windows provider joined it after a real Windows Server 2025 desktop
 * showed a Notepad task through this meta's remote service with consent, the
 * app allow list (it reports the app in front), the "Steward in control"
 * indicator, the kill hotkey, and refusals for UAC prompts and elevated
 * windows (BOFF-16566).
 *
 * The list is the same on every platform. The agent's plugin catalogue pins
 * each provider to a signed release and to the platform it runs on (x11 on
 * Linux, macOS on darwin, Windows on win32), and refuses an install on any
 * other platform before anything is downloaded (BOFF-18233).
 */
export const DESK_PROVIDERS: ReadonlyArray<MetaProviderRef> = [
  {
    packageName: "@vibecontrols/vibe-plugin-desk-browser",
    pluginName: "desk-browser",
    providerType: "desk",
  },
  {
    packageName: "@vibecontrols/vibe-plugin-desk-x11",
    pluginName: "desk-x11",
    providerType: "desk",
  },
  {
    packageName: "@vibecontrols/vibe-plugin-desk-macos",
    pluginName: "desk-macos",
    providerType: "desk",
  },
  {
    packageName: "@vibecontrols/vibe-plugin-desk-windows",
    pluginName: "desk-windows",
    providerType: "desk",
  },
  {
    packageName: "@vibecontrols/vibe-plugin-desk-vision",
    pluginName: "desk-vision",
  },
];

/**
 * Plugin Contract v2 factory. Per-profile state (the DeskManager, with its
 * fencing tokens and idempotency keys) lives in this closure, so two profiles
 * never share a desk.
 */
export const createPlugin: VibePluginFactory = (
  ctx: ProfileContext,
): VibePlugin => {
  const log = new BoundLogger(ctx.logger, PLUGIN_NAME);
  const manager = new DeskManager({ dataDir: ctx.dataDir, logger: log });
  // The daemon fails fast on a held consent-file lock (its event loop must
  // keep running); the CLI, a separate process, waits for it.
  const store = new ConsentStore(ctx.dataDir, undefined, DAEMON_LOCK_WAIT_MS);
  const cliStore = new ConsentStore(ctx.dataDir);
  const sessionFile = joinPath(ctx.dataDir, SESSION_FILE);
  const safety = new DeskSafety({ store, manager, logger: log, sessionFile });
  let host: HostServices | undefined;
  // The live view over the bridge (S-16552a). The agent's `agent` / `bridge`
  // service is looked up per use: the agent registers it after plugins load.
  const streams = new DeskBridgeStreams(manager, {
    sink: () => bridgeFrameSink(host),
    log,
    liveView: () => safety.liveView(),
    consentHolds: (consent) => safety.liveViewConsentHolds(consent),
    watchPersonInput: (holderKind, onInput) =>
      safety.watchTakeover(holderKind, onInput),
  });
  safety.onSessionEvent((event) => {
    if (event.event === "ended") streams.sessionEnded(event.reason);
  });
  // The recorder and the element picker (P2-04b). Wired with the active job's
  // secret scrubber once `runner` is constructed below (P2-17c).
  let activeScrubber: () =>
    { scrubText(text: string): string } | undefined = () => undefined;
  let onRecorderIdle: () => void = () => undefined;
  const recorder = new DeskRecorder({
    manager,
    safety,
    bridge: () =>
      recordBridge(host?.serviceRegistry?.getService?.("agent", "bridge")),
    log,
    scrubber: () => activeScrubber(),
    onIdle: () => onRecorderIdle(),
  });
  // Whole scripts (P2-04a), from the server or from the person here.
  const runner = new DeskRunner({
    manager,
    safety,
    bridge: () =>
      jobBridge(host?.serviceRegistry?.getService?.("agent", "bridge")),
    log,
    canRecord: (provider) => recorder.canRecord(provider),
    isRecorderActive: () => recorder.isActive(),
  });
  activeScrubber = () => runner.activeScrubber();
  onRecorderIdle = () => runner.clearRetainedScrubbers();
  const localRuns = new LocalRuns(
    runner,
    manager,
    joinPath(ctx.dataDir, LOCAL_RUN_DIR),
  );
  safety.onTick(() => localRuns.poll());
  const remote = new DeskRemote(manager, safety, streams, runner, recorder);

  const lifecycle = createLifecycleHooks({
    name: PLUGIN_NAME,
    telemetryEventName: "desk.meta.ready",
    onInit: async (hostServices: HostServices) => {
      host = hostServices;
      await manager.init(hostServices);
      safety.start(hostServices);
      hostServices.serviceRegistry?.registerService?.(
        PLUGIN_NAME,
        "manager",
        manager,
      );
      hostServices.serviceRegistry?.registerService?.(
        PLUGIN_NAME,
        "remote",
        remote,
      );
      // The live view and takeover stream (BOFF-16552). The agent owns the
      // `/api/desk/stream` socket, authenticates it and calls this service.
      hostServices.serviceRegistry?.registerService?.(
        PLUGIN_NAME,
        "stream",
        createDeskStreamService(manager, { log }),
      );
      // Providers with their own stop control (the macOS menu bar item and
      // hotkey) press the kill switch here. Only pressing is offered:
      // releasing it stays with the person (CLI or the owner-authenticated
      // HTTP route).
      const kill: DeskKillService = {
        kill: (source) => safety.kill(killSource(source)),
      };
      hostServices.serviceRegistry?.registerService?.(
        PLUGIN_NAME,
        "kill",
        kill,
      );
      // Job-scoped `desk-secret` provider (P2-17c, BOFF-19880): serves
      // one-time secret references for the active job on `desk-browser` and
      // other providers that resolve secrets through the registry.
      hostServices.serviceRegistry?.registerProvider?.(
        DESK_SECRET_PROVIDER_TYPE,
        runner.secretResolverProvider(),
        PLUGIN_NAME,
      );
    },
    onShutdown: (context?: PluginStopContext) => {
      streams.stopAll("plugin_stopped");
      recorder.stopAll();
      runner.stop();
      safety.stop();
      manager.stop();
      log.info(`desk manager stopped (${context?.reason ?? "shutdown"})`);
    },
  });

  return {
    name: PLUGIN_NAME,
    version: PLUGIN_VERSION,
    description:
      "Desk manager: routes Steward desk actions to a registered desk provider",
    tags: ["backend", "integration"],
    apiPrefix: "/api/desk",
    capabilities: {
      audit: true,
      telemetry: true,
    },
    metaProviders: DESK_PROVIDERS,
    provisionProviders: (hostServices: HostServices) =>
      provisionMetaProviders(hostServices, DESK_PROVIDERS),
    createRoutes: () =>
      createDeskRoutes(manager, safety, { runner, localRuns }),
    onCliSetup: (program: unknown) => {
      // The agent passes its commander program; only the methods in
      // CliCommand are used.
      registerDeskCommands(program as CliCommand, cliStore, sessionFile);
    },
    onServerStart: lifecycle.onServerStart,
    onServerStop: lifecycle.onServerStop,
  };
};

export default createPlugin;

export { DESK_LIMITS, parseDeskAction, parseDeskTarget } from "./actions.js";
export {
  BRIDGE_STREAM_LIMITS,
  type BridgeFrame,
  type BridgeFrameSink,
  DeskBridgeStreams,
  type DeskInputEvent,
  DeskStreamError,
  type FrameSendResult,
} from "./bridge-stream.js";
export {
  CONSENT_FILE,
  ConsentError,
  ConsentStore,
  HOLDER_KINDS,
  type HolderKind,
  PAUSE_ON_INPUT_DEFAULTS,
  type StewardRef,
} from "./consent.js";
export { isLocalRequest } from "./routes.js";
export { DeskRemote } from "./remote.js";
export {
  DeskRemoteError,
  parseRequester,
  parseSteward,
  parseSubject,
} from "./requester.js";
export {
  DeskRecorder,
  RECORDER_LIMITS,
  type RecordBridge,
  type RecordEnvelope,
  type RecordEvent,
  recordBridge,
  type RecordingEndReason,
  type RecordingSummary,
} from "./recorder.js";
export { isSecretField, RecordingMask } from "./record-mask.js";
export {
  type DeskCapabilitiesWithLocalVaults,
  DeskRunner,
  RUN_LIMITS,
} from "./run.js";
export {
  type DeskSecretRedeemRequest,
  type DeskSecretRedeemResponse,
  type JobBridge,
  JobOutbox,
  OUTBOX_LIMITS,
  type StepStartedFlushResult,
} from "./run-events.js";
export {
  type AuthorizedOnMachineVaultRef,
  DESK_SECRET_PROVIDER_TYPE,
  type DeskSecretResolver,
  desktopOsOf,
  type DesktopOs,
  type DesktopWindowBinding,
  encodeSecretBytes,
  formatDesktopWindowBindingUri,
  JobSecretResolver,
  type JobSecretResolverOptions,
  type LiveDesktopState,
  type LocalSecretResolveFailureReason,
  type LocalSecretResolveResult,
  MAX_BINDING_CHARS,
  MAX_SECRET_BYTES,
  mergeDesktopWindowBindings,
  parseDesktopWindowBinding,
  type RefProvenance,
  SECRET_REDACTED,
  type SecretFillResolutionRequest,
  type SecretRedeemFailureReason,
  type SecretRedeemResult,
  SecretScrubber,
  verifyDesktopWindowBinding,
  type WindowBindingFailureReason,
  type WindowBindingVerdict,
  withSecretBytes,
  zeroBuffer,
} from "./secret.js";
export {
  type BoundedFileReader,
  DEFAULT_VAULT_AGENT_ADDR,
  DEFAULT_VAULT_TIMEOUT_MS,
  defaultDirectFetch,
  type ExecFileRunner,
  type FileStatChecker,
  type HostLookup,
  isMachineVaultKind,
  LOCAL_VAULT_CONFIG,
  type LocalVaultAllowRule,
  type LocalVaultConfig,
  type LocalVaultDependencies,
  type LocalVaultDestination,
  type LocalVaultErrorCode,
  type LocalVaultFailureReason,
  type LocalVaultFetch,
  LocalVaultResolver,
  type LocalVaultResolverOptions,
  type LocalVaultResolveResult,
  MACHINE_VAULT_KINDS,
  type MachineVaultKind,
  type MachineVaultRef,
  matchesVaultAllowPrefix,
  MAX_LOCAL_SECRET_BYTES,
  MAX_VAULT_FIELD,
  MAX_VAULT_FILE_BYTES,
  MAX_VAULT_PATH,
  MAX_VAULT_RESPONSE_BYTES,
  parseCyberarkQuery,
  parseLocalVaultAllowList,
  parseMachineVaultRef,
  validateConjurEndpoint,
  validateCyberarkCliPath,
  validateLoopbackEndpoint,
  type WindowsCredReadFn,
} from "./secrets/local-vault.js";
export {
  intersectApps,
  normalizeApps,
  type PendingSubject,
  type RobotEnrolment,
  type SubjectApproval,
  type SubjectKind,
  type SubjectRef,
} from "./subjects.js";
export {
  DESK_SESSION_TOPIC,
  type DeskRemoteResult,
  type DeskRequester,
  type DeskLiveViewTerms,
  DeskSafety,
  type DeskSessionEvent,
  frontAppOnly,
  type LiveViewConsent,
  SAFETY_LIMITS,
} from "./safety.js";
export {
  firstSystemShortcut,
  type ParsedCombo,
  parseCombo,
  printableCombo,
  type ShortcutPlatform,
  shortcutPlatform,
  systemShortcut,
} from "./shortcuts.js";
export {
  createDeskStreamService,
  DESK_STREAM_CLOSE,
  type DeskLeaseHolder,
  type DeskStreamConnection,
  type DeskStreamMode,
  type DeskStreamOptions,
  type DeskStreamRequest,
  type DeskStreamService,
  parseStreamHeaders,
  translateInput,
} from "./stream.js";
export {
  DESK_CONFIG,
  DESK_PROVIDER_TYPE,
  DESK_TERMINAL_PLUGIN_NAME,
  DESK_TERMINAL_PROVIDER_TYPE,
  type DeskAppInfo,
  type DeskAppScope,
  type DeskAppScopedContext,
  type DeskIndicatorState,
  type DeskInputTap,
  type DeskManagerHealth,
  type DeskPickPointOptions,
  type DeskPickPointResult,
  type DeskPoint,
  type DeskProviderHealthExtras,
  type DeskProviderInfo,
  type DeskProviderRecordInput,
  type DeskRecordInput,
  type DeskRecordingState,
  type DeskScreenSize,
  DeskManager,
  DeskManagerError,
  type DeskSafetyHooks,
  type DeskUserInput,
  isDeskBackend,
  notOnAllowList,
} from "./manager.js";
export {
  DESK_VISION_PLUGIN_NAME,
  DESK_VISION_PROVIDER_TYPE,
  type DecodedCaptureCheck,
  type DeskVisionProvider,
  isDeskVisionProvider,
  supportsVisionCaptureCheck,
  VISION_MAX_DECODED_BYTES,
  VISION_MAX_PNG_BYTES,
  VISION_MAX_PNG_CHUNKS,
  VISION_SCREEN_LIMITS,
  type VisionCaptureCheck,
  type VisionCaptureVerdict,
  type WrapWithVisionOptions,
  wrapWithVision,
} from "./vision.js";
