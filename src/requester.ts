/**
 * Who a remote request acts for: the `steward` block of a Steward request, or
 * the `subject` block of desk contract v3 section 8 (see `remote.ts`).
 */
import { DESK_LIMITS } from "./actions.js";
import { hasUnsafeText, isStewardId, type StewardRef } from "./consent.js";
import type { DeskRequester } from "./safety.js";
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

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export const ID = /^[A-Za-z0-9._:-]{1,256}$/;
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

/**
 * Subject names that only a script started on this machine carries. The
 * person's approval of a local script must never admit a request from the
 * server that names the same subject.
 */
export const LOCAL_SUBJECT_PREFIX = "local.";

/** Where a request comes from: the server (the default) or this machine. */
export type RequestOrigin = "remote" | "local";

/** Parse a FluidGrids `subject` block (not a `steward` subject). */
export function parseSubject(
  value: Record<string, unknown>,
  origin: RequestOrigin = "remote",
): SubjectRef {
  const bad = (message: string) => new DeskRemoteError("BAD_REQUEST", message);
  const kind = value["subjectKind"];
  const ref = value["subjectRef"];
  const version = value["subjectVersion"];
  const grantId = value["grantId"];
  const grantVersion = value["grantVersion"];
  if (!isSubjectKind(kind)) throw bad("subject.subjectKind is invalid");
  if (!isSubjectId(ref)) throw bad("subject.subjectRef is invalid");
  if (origin === "remote" && ref.startsWith(LOCAL_SUBJECT_PREFIX)) {
    throw bad(
      `subject.subjectRef '${LOCAL_SUBJECT_PREFIX}…' is kept for scripts started on this machine`,
    );
  }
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
export function parseRequester(
  payload: unknown,
  origin: RequestOrigin = "remote",
): DeskRequester {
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
  return parseSubject(subject, origin);
}
