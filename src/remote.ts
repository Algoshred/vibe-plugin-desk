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
 */
import { DESK_LIMITS } from "./actions.js";
import type { DeskBridgeStreams } from "./bridge-stream.js";
import { hasUnsafeText, isStewardId, type StewardRef } from "./consent.js";
import { type DeskManager, DeskManagerError } from "./manager.js";
import { parseActBody, toWire } from "./routes.js";
import type { DeskRequester, DeskSafety } from "./safety.js";
import {
  isSubjectId,
  isSubjectKind,
  isSubjectVersion,
  type SubjectRef,
} from "./subjects.js";

export class DeskRemoteError extends Error {
  constructor(
    readonly code: "BAD_REQUEST" | "DESK_OFFLINE",
    message: string,
  ) {
    super(message);
    this.name = "DeskRemoteError";
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const ID = /^[A-Za-z0-9._:-]{1,256}$/;
const MAX_NAME = 200;
const MAX_APPS = 64;

function text(v: unknown, max: number): string | null {
  return typeof v === "string" && v.trim().length > 0 && v.length <= max
    ? v.trim()
    : null;
}

/** Parse the `steward` block of a remote request. */
export function parseSteward(value: unknown): StewardRef {
  if (!isRecord(value)) {
    throw new DeskRemoteError("BAD_REQUEST", "steward is required");
  }
  const id = value["id"];
  const grantId = value["grantId"];
  const grantVersion = value["grantVersion"];
  if (typeof id !== "string" || !isStewardId(id)) {
    throw new DeskRemoteError("BAD_REQUEST", "steward.id is invalid");
  }
  if (typeof grantId !== "string" || !ID.test(grantId)) {
    throw new DeskRemoteError("BAD_REQUEST", "steward.grantId is invalid");
  }
  if (typeof grantVersion !== "string" || !ID.test(grantVersion)) {
    throw new DeskRemoteError("BAD_REQUEST", "steward.grantVersion is invalid");
  }
  const name = parseName(value["name"], "steward.name") ?? id;
  const apps = parseAppNames(value["apps"] ?? [], "steward.apps");
  return { id, name, grantId, grantVersion, apps };
}

/**
 * A name the person reads in `vibe desk status` before they approve: no
 * control or text-reordering characters (BOFF-18646). Null when empty.
 */
function parseName(value: unknown, field: string): string | null {
  const name = text(value, MAX_NAME);
  if (name !== null && hasUnsafeText(name)) {
    throw new DeskRemoteError("BAD_REQUEST", `${field} has control characters`);
  }
  return name;
}

/** The apps a request asks for, under the same rule as {@link parseName}. */
function parseAppNames(rawApps: unknown, field: string): string[] {
  const apps = Array.isArray(rawApps)
    ? rawApps.filter(
        (a): a is string =>
          typeof a === "string" &&
          a.length > 0 &&
          a.length <= DESK_LIMITS.maxShortString &&
          !hasUnsafeText(a),
      )
    : [];
  if (
    !Array.isArray(rawApps) ||
    apps.length !== rawApps.length ||
    apps.length > MAX_APPS
  ) {
    throw new DeskRemoteError(
      "BAD_REQUEST",
      `${field} must be at most ${MAX_APPS} app names without control characters`,
    );
  }
  return apps;
}

/** Parse a FluidGrids `subject` block (not a `steward` subject). */
export function parseSubject(value: Record<string, unknown>): SubjectRef {
  const bad = (message: string) => new DeskRemoteError("BAD_REQUEST", message);
  const kind = value["subjectKind"];
  const ref = value["subjectRef"];
  const version = value["subjectVersion"];
  const grantId = value["grantId"];
  const grantVersion = value["grantVersion"];
  if (!isSubjectKind(kind)) throw bad("subject.subjectKind is invalid");
  if (!isSubjectId(ref)) throw bad("subject.subjectRef is invalid");
  if (kind === "workflow" && !isSubjectVersion(version)) {
    throw bad("subject.subjectVersion is required for a workflow");
  }
  const granted = grantId !== undefined || grantVersion !== undefined;
  if (kind === "fluidgrids_automation" && !granted) {
    throw bad("subject.grantId is required for FluidGrids automation");
  }
  if (granted && !(isSubjectId(grantId) && isSubjectId(grantVersion))) {
    throw bad("subject.grantId and subject.grantVersion are invalid");
  }
  return {
    kind,
    ref,
    ...(kind === "workflow" && isSubjectVersion(version) ? { version } : {}),
    name: parseName(value["displayName"], "subject.displayName") ?? ref,
    ...(isSubjectId(grantId) && isSubjectId(grantVersion)
      ? { grantId, grantVersion }
      : {}),
    apps: parseAppNames(value["apps"] ?? [], "subject.apps"),
  };
}

/** Who a remote request acts for. */
export function parseRequester(payload: unknown): DeskRequester {
  const body = isRecord(payload) ? payload : {};
  const steward = body["steward"];
  const subject = body["subject"];
  // Without a subject the request is read exactly as before version 3.
  if (subject === undefined) return parseSteward(steward);
  if (!isRecord(subject)) {
    throw new DeskRemoteError("BAD_REQUEST", "subject must be an object");
  }
  if (subject["subjectKind"] === "steward") {
    const named = parseSteward(
      steward ?? {
        id: subject["subjectRef"],
        name: subject["displayName"],
        grantId: subject["grantId"],
        grantVersion: subject["grantVersion"],
        apps: subject["apps"],
      },
    );
    if (named.id !== subject["subjectRef"]) {
      throw new DeskRemoteError(
        "BAD_REQUEST",
        "subject and steward name different Stewards",
      );
    }
    return named;
  }
  if (steward !== undefined) {
    throw new DeskRemoteError(
      "BAD_REQUEST",
      "a FluidGrids subject cannot carry a steward block",
    );
  }
  if (body["deskContractVersion"] !== 3) {
    throw new DeskRemoteError(
      "BAD_REQUEST",
      "a FluidGrids subject needs deskContractVersion 3",
    );
  }
  return parseSubject(subject);
}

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

export class DeskRemote {
  constructor(
    private readonly manager: DeskManager,
    private readonly safety: DeskSafety,
    private readonly streams?: DeskBridgeStreams,
  ) {}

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
   * changes it.
   */
  async health(): Promise<Record<string, unknown>> {
    const health = await this.manager.health();
    const session = this.safety.current();
    // Only while someone watches, so the answer is unchanged otherwise.
    const viewing = this.streams?.size ?? 0;
    return {
      ...health,
      ...(viewing > 0 ? { viewing } : {}),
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
