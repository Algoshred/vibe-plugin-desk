/**
 * Consent subjects beyond Stewards (P2-04c, desk contract v3 section 8).
 *
 * Besides a BotManor Steward, two FluidGrids subjects may ask to use this
 * machine:
 *
 *   workflow               one workflow, at one version. A new version, or a
 *                          changed automation grant, needs a new approval
 *                          (threat review DR5c).
 *   fluidgrids_automation  FluidGrids automation of one workspace in general,
 *                          under one automation grant (id and version).
 *
 * The server builds the subject from its own job and grant rows. This module
 * checks its shape only; whether the person approved it is the
 * {@link ConsentStore}'s answer.
 *
 * The consent file keeps them beside the Steward maps, keyed
 * `<subjectKind>:<subjectRef>`:
 *
 *   "subjects":        { "workflow:<key>": { name, grantId?, grantVersion?, subjectVersion?, apps[], approvedAt, revision, shell? } },
 *   "pendingSubjects": { "workflow:<key>": { name, grantId?, grantVersion?, subjectVersion?, apps[], requestedAt } },
 *   "robot":           { pool, apps?, shell?, enrolledAt, revision }
 *
 * `robot` marks a machine that is enrolled as a workspace robot in a pool.
 * Workflows without an automation grant then need no approval of their own;
 * the remote-control switch and the kill switch still hold. Only `vibe desk
 * robot` on the machine writes it.
 */
import { createHash } from "node:crypto";

export type SubjectKind = "workflow" | "fluidgrids_automation";

export function isSubjectKind(value: unknown): value is SubjectKind {
  return value === "workflow" || value === "fluidgrids_automation";
}

/** A FluidGrids subject as a remote request names it. */
export interface SubjectRef {
  kind: SubjectKind;
  /** The workflow key, or the workspace id for `fluidgrids_automation`. */
  ref: string;
  /** The workflow version. Always set for `workflow`, never otherwise. */
  version?: string;
  name: string;
  /** Both or neither. Always set for `fluidgrids_automation`. */
  grantId?: string;
  grantVersion?: string;
  /** Apps the subject asks to use; the person may approve fewer. */
  apps: string[];
}

interface SubjectTerms {
  name: string;
  grantId?: string;
  grantVersion?: string;
  subjectVersion?: string;
  apps: string[];
}

export interface SubjectApproval extends SubjectTerms {
  approvedAt: string;
  /** Unique per approval. */
  revision: string;
  /** The person also allowed shell commands and file writes. */
  shell?: true;
}

export interface PendingSubject extends SubjectTerms {
  requestedAt: string;
}

export interface RobotEnrolment {
  /** The pool the machine was enrolled for, as the person named it. */
  pool: string;
  /** Apps workflows may use; absent: every app (`--all-apps`). */
  apps?: string[];
  shell?: true;
  enrolledAt: string;
  /** Unique per enrolment: a changed one ends the running session. */
  revision: string;
}

/** What an approved FluidGrids subject may do here. */
export interface SubjectPermit {
  name: string;
  /** Null: every app (a workspace robot enrolled with `--all-apps`). */
  apps: string[] | null;
  shell: boolean;
  revision: string;
}

export type SubjectVerdict =
  | { ok: true; permit: SubjectPermit }
  | {
      ok: false;
      reason:
        | "NOT_APPROVED"
        | "VERSION_CHANGED"
        | "GRANT_CHANGED"
        | "APPS_NOT_APPROVED";
    };

const MAX_APPS = 64;
const MAX_FIELD = 256;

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

/** Normalized intersection of two app lists; never widens beyond either list. */
export function intersectApps(
  allowed: readonly string[],
  requested: readonly string[],
): string[] {
  const allowedSet = new Set(normalizeApps(allowed));
  return normalizeApps(requested).filter((app) => allowedSet.has(app));
}

const REF = /^[A-Za-z0-9._:-]{1,256}$/;
const VERSION = /^[A-Za-z0-9._:+-]{1,64}$/;

export const isSubjectId = (v: unknown): v is string =>
  typeof v === "string" && REF.test(v);
export const isSubjectVersion = (v: unknown): v is string =>
  typeof v === "string" && VERSION.test(v);

/** The consent file key. The kind prefix also keeps it off `__proto__`. */
export function subjectKey(kind: SubjectKind, ref: string): string {
  return `${kind}:${ref}`;
}

/** Read a key back; null when it is not one. */
export function parseSubjectKey(
  key: string,
): { kind: SubjectKind; ref: string } | null {
  const at = key.indexOf(":");
  const kind = key.slice(0, at);
  const ref = key.slice(at + 1);
  return at > 0 && isSubjectKind(kind) && isSubjectId(ref)
    ? { kind, ref }
    : null;
}

/** "FluidGrids workflow <name>", or "FluidGrids automation". */
export function subjectLabel(kind: SubjectKind, name: string): string {
  return kind === "workflow"
    ? `FluidGrids workflow ${name}`
    : "FluidGrids automation";
}

/** What a pending request asks for, as `--request` binds an approval to it. */
export function subjectDigest(
  key: string,
  request: Omit<PendingSubject, "requestedAt">,
): string {
  return createHash("sha256")
    .update(
      JSON.stringify([
        key,
        request.name,
        request.subjectVersion ?? null,
        request.grantId ?? null,
        request.grantVersion ?? null,
        request.apps,
      ]),
    )
    .digest("hex")
    .slice(0, 16);
}

export function sameTerms(a: SubjectTerms, b: SubjectTerms): boolean {
  return subjectDigest("", a) === subjectDigest("", b);
}

/** The terms of a request, in the order the file keeps them. */
export function termsOf(
  subject: SubjectRef,
  apps: readonly string[],
): SubjectTerms {
  return {
    name: subject.name,
    ...(subject.grantId !== undefined ? { grantId: subject.grantId } : {}),
    ...(subject.grantVersion !== undefined
      ? { grantVersion: subject.grantVersion }
      : {}),
    ...(subject.version !== undefined
      ? { subjectVersion: subject.version }
      : {}),
    apps: [...apps],
  };
}

/** Decide one subject against what the person recorded. */
export function checkSubjectConsent(
  subject: SubjectRef,
  approval: SubjectApproval | undefined,
  robot: RobotEnrolment | undefined,
): SubjectVerdict {
  const hasAskedApps = subject.apps.length > 0;
  const asked = normalizeApps(subject.apps);
  // A grant means a person's private machine: its owner decides here too, so
  // an enrolment left from an earlier life of the machine does not answer.
  if (robot && subject.kind === "workflow" && subject.grantId === undefined) {
    if (hasAskedApps && asked.length === 0) {
      return { ok: false, reason: "APPS_NOT_APPROVED" };
    }
    const allowed =
      robot.apps === undefined ? undefined : normalizeApps(robot.apps);
    let effectiveApps: string[] | null;
    if (allowed === undefined) {
      effectiveApps = hasAskedApps ? asked : null;
    } else if (hasAskedApps) {
      effectiveApps = intersectApps(allowed, asked);
      if (effectiveApps.length === 0) {
        return { ok: false, reason: "APPS_NOT_APPROVED" };
      }
    } else {
      effectiveApps = allowed;
    }
    return {
      ok: true,
      permit: {
        name: subject.name,
        apps: effectiveApps,
        shell: robot.shell === true,
        revision: robot.revision,
      },
    };
  }
  if (!approval) return { ok: false, reason: "NOT_APPROVED" };
  if (approval.subjectVersion !== subject.version) {
    return { ok: false, reason: "VERSION_CHANGED" };
  }
  if (
    approval.grantId !== subject.grantId ||
    approval.grantVersion !== subject.grantVersion
  ) {
    return { ok: false, reason: "GRANT_CHANGED" };
  }
  const approvedApps = normalizeApps(approval.apps);
  if (hasAskedApps) {
    // Private-agent per-subject approval: intersect approval.apps with
    // subject.apps so a request can only narrow, never widen, and disjoint
    // lists fail closed (BOFF-19529 / BOFF-19880).
    if (asked.length === 0) {
      return { ok: false, reason: "APPS_NOT_APPROVED" };
    }
    const effectiveApps = intersectApps(approvedApps, asked);
    if (effectiveApps.length === 0) {
      return { ok: false, reason: "APPS_NOT_APPROVED" };
    }
    return {
      ok: true,
      permit: {
        name: approval.name,
        apps: effectiveApps,
        shell: approval.shell === true,
        revision: approval.revision,
      },
    };
  }
  return {
    ok: true,
    permit: {
      name: approval.name,
      apps: approvedApps,
      shell: approval.shell === true,
      revision: approval.revision,
    },
  };
}
