/**
 * The `desk` / `remote` service: what the agent's bridge commands
 * (`desk.act`, `desk.fence`, `desk.health`, BOFF-16560) call when BotManor
 * drives this machine. Unlike the local HTTP routes, every action here passes
 * the own-machine safety checks first (BOFF-16567).
 *
 * `desk.act` payload (JSON):
 *
 *   {
 *     "steward": { "id", "name", "grantId", "grantVersion", "apps": [...] },
 *     "provider"?, "deskId", "fencingToken", "idempotencyKey", "timeoutMs", "action"
 *   }
 *
 * FluidGrids sends a `subject` block instead (desk contract v3 section 8,
 * always with `"deskContractVersion": 3`):
 *
 *   "subject": { "subjectKind": "workflow" | "fluidgrids_automation" | "steward",
 *                "subjectRef", "subjectVersion"?, "displayName",
 *                "grantId"?, "grantVersion"?, "apps": [...] }
 *
 * A `steward` subject names the same consent entry as a `steward` block.
 *
 * The result is the desk result in its JSON form (`screenshotPngBase64`).
 * Desk-level refusals (KILL_SWITCH, LOCAL_CONSENT_OFF, ...) come back as a
 * result with `ok: false`; a malformed payload throws a {@link DeskRemoteError}
 * with code `BAD_REQUEST`.
 *
 * The live view over the bridge (S-16552a) adds `streamStart`, `streamStop`
 * and `input` for the agent's `desk.stream.start`, `desk.stream.stop` and
 * `desk.input` commands. They throw a `DeskStreamError` whose code the agent
 * passes on (see `bridge-stream.ts`).
 *
 * Whole scripts (P2-04a, desk contract v3 section 7) add `run`, `cancel`,
 * `resume` and `sessions` for `desk.run`, `desk.cancel`, `desk.resume` and
 * `desk.sessions`. A refusal is an answer (`accepted: false`, `ok: false`);
 * only a malformed payload throws.
 *
 * The recorder and the picker (P2-04b, `recorder.ts`) add `recordStart`,
 * `recordStop` and `pick` for `desk.record.start`, `desk.record.stop` and
 * `desk.pick`, with the same rule: a refusal is an answer (`ok: false`).
 */
import type { DeskBridgeStreams } from "./bridge-stream.js";
import { type DeskManager, DeskManagerError } from "./manager.js";
import { DeskRemoteError, ID, isRecord, parseRequester } from "./requester.js";
import { parseActBody, toWire } from "./routes.js";
import type { DeskRecorder } from "./recorder.js";
import { DeskRunBadRequest, type DeskRunner } from "./run.js";
import type { DeskSafety } from "./safety.js";

export {
  DeskRemoteError,
  parseRequester,
  parseSteward,
  parseSubject,
} from "./requester.js";

/** The bridge streams, or DESK_OFFLINE when this remote has none. */
function bridgeStreams(
  streams: DeskBridgeStreams | undefined,
): DeskBridgeStreams {
  if (!streams) {
    throw new DeskRemoteError(
      "DESK_OFFLINE",
      "this desk plugin does not stream over the bridge",
    );
  }
  return streams;
}

/** The recorder, or DESK_OFFLINE when this remote has none. */
function recorderOf(recorder: DeskRecorder | undefined): DeskRecorder {
  if (recorder) return recorder;
  throw new DeskRemoteError("DESK_OFFLINE", "this desk cannot record");
}

/** Pass a malformed run request on as BAD_REQUEST. */
async function answered<T>(answer: () => T | Promise<T>): Promise<T> {
  try {
    return await answer();
  } catch (err) {
    if (err instanceof DeskRunBadRequest) {
      throw new DeskRemoteError("BAD_REQUEST", err.message);
    }
    throw err;
  }
}

export class DeskRemote {
  constructor(
    private readonly manager: DeskManager,
    private readonly safety: DeskSafety,
    private readonly streams?: DeskBridgeStreams,
    private readonly runner?: DeskRunner,
    private readonly recorder?: DeskRecorder,
  ) {}

  /** `desk.record.start` (P2-04b): events follow as `desk.record.event`. */
  async recordStart(payload: unknown) {
    return recorderOf(this.recorder).start(payload);
  }

  /** `desk.record.stop` (P2-04b). Stopping takes access away: no consent needed. */
  async recordStop(payload: unknown) {
    return recorderOf(this.recorder).stop(payload);
  }

  /** `desk.pick` (P2-04b): the element the person points at, masked. */
  async pick(payload: unknown, context?: { signal: AbortSignal }) {
    return recorderOf(this.recorder).pickElement(payload, context?.signal);
  }

  private scripts(): DeskRunner {
    if (this.runner) return this.runner;
    throw new DeskRemoteError("DESK_OFFLINE", "this desk cannot run scripts");
  }

  /** `desk.run`: answers at once; the script's events follow on the bridge. */
  async run(payload: unknown) {
    const requester = parseRequester(payload);
    return answered(() =>
      this.scripts().start(payload, requester, { kind: "bridge" }),
    );
  }

  /** `desk.cancel`. Stopping takes access away, so it needs no consent. */
  async cancel(payload: unknown) {
    return answered(() => this.scripts().cancel(payload));
  }

  /** `desk.resume`: hand a paused script back with a new fencing token. */
  async resume(payload: unknown) {
    return answered(() => this.scripts().resume(payload));
  }

  /** `desk.sessions`. Nothing while the person has remote control off. */
  async sessions() {
    const on = await this.manager.remoteControlOn();
    return { ok: true, sessions: on ? await this.scripts().sessions() : [] };
  }

  /** `desk.stream.start` (S-16552a). */
  async streamStart(
    payload: unknown,
    context?: { signal: AbortSignal },
  ): Promise<Record<string, unknown>> {
    return bridgeStreams(this.streams).start(payload, context?.signal);
  }

  /** `desk.stream.stop` (S-16552a). */
  async streamStop(payload: unknown): Promise<Record<string, unknown>> {
    return bridgeStreams(this.streams).stop(payload);
  }

  /** `desk.input` (S-16552a): a takeover's input on a running stream. */
  async input(
    payload: unknown,
    context: { signal: AbortSignal },
  ): Promise<Record<string, unknown>> {
    return bridgeStreams(this.streams).input(payload, context);
  }

  async act(
    payload: unknown,
    context: { signal: AbortSignal },
  ): Promise<Record<string, unknown>> {
    const requester = parseRequester(payload);
    const parsed = parseActBody(payload);
    if (!parsed.ok) throw new DeskRemoteError("BAD_REQUEST", parsed.error);
    const result = await this.safety.run(
      requester,
      parsed.value.provider,
      parsed.value.request,
      context.signal,
    );
    return toWire(result);
  }

  /**
   * Raise a desk's fence (a person took over, or the lease moved). Lowering
   * trust is always allowed, so this needs no consent.
   */
  async fence(payload: unknown): Promise<{ ok: true }> {
    if (!isRecord(payload)) {
      throw new DeskRemoteError("BAD_REQUEST", "body must be a JSON object");
    }
    const deskId = payload["deskId"];
    const token = payload["fencingToken"];
    const provider = payload["provider"];
    if (typeof deskId !== "string" || !ID.test(deskId)) {
      throw new DeskRemoteError("BAD_REQUEST", "deskId is required");
    }
    if (typeof token !== "string" || !/^\d{1,30}$/.test(token)) {
      throw new DeskRemoteError(
        "BAD_REQUEST",
        "fencingToken must be a decimal string",
      );
    }
    if (
      provider !== undefined &&
      (typeof provider !== "string" || !ID.test(provider))
    ) {
      throw new DeskRemoteError(
        "BAD_REQUEST",
        "provider must be a plugin name",
      );
    }
    try {
      await this.manager.raiseFence(deskId, token, provider);
    } catch (err) {
      if (err instanceof DeskManagerError) {
        throw new DeskRemoteError("DESK_OFFLINE", err.message);
      }
      throw err;
    }
    return { ok: true };
  }

  /**
   * Safety state the server may show: never the consent details. The
   * pause-on-input setting is reported read-only; nothing on this service
   * changes it. A caller of desk contract v3 also gets the desk's
   * capabilities and sessions; without `payload` the answer is as before.
   */
  async health(context?: {
    payload?: unknown;
  }): Promise<Record<string, unknown>> {
    const health = await this.manager.health();
    const session = this.safety.current();
    // Only while someone watches, so the answer is unchanged otherwise.
    const viewing = this.streams?.size ?? 0;
    const recording = this.recorder?.current() ?? null;
    const payload = context?.payload;
    const v3 =
      this.runner && isRecord(payload) && payload["deskContractVersion"] === 3
        ? {
            capabilities: await this.runner.defaultCapabilities(),
            sessions: await this.sessions()
              .then((answer) => answer.sessions)
              .catch(() => []),
          }
        : {};
    return {
      ...health,
      ...v3,
      ...(viewing > 0 ? { viewing } : {}),
      ...(recording ? { recording } : {}),
      pauseOnInput: this.safety.pauseOnInput(),
      inControl: session
        ? {
            stewardId: session.stewardId,
            since: session.since,
            ...(session.holderKind ? { holderKind: session.holderKind } : {}),
          }
        : null,
    };
  }
}
