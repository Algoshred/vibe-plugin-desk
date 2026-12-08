/**
 * HTTP routes, mounted by the agent under `/api/desk`. The agent's own
 * authentication applies to every route here.
 *
 *   GET  /providers  registered desk providers and the actions each supports
 *   GET  /health     remote-control, kill-switch and readiness state
 *   POST /act        run one action          { provider?, deskId, fencingToken,
 *                                               idempotencyKey, timeoutMs, action }
 *   POST /fence      raise a desk's fence    { provider?, deskId, fencingToken }
 *
 * The live view and takeover WebSocket, `GET /api/desk/stream` (BOFF-16552),
 * is served by the agent itself and backed by the `desk` / `stream` service
 * (stream.ts): a plugin router cannot upgrade a connection.
 *
 * Own-machine safety (BOFF-16567), for the person who owns this agent:
 *
 *   GET  /session                       the Steward in control, or null
 *   GET  /consent                       approvals, pending requests, kill switch
 *   POST /consent/:stewardId/approve    approve a pending request
 *                                       { apps?, request?, allowShell? }
 *   POST /consent/:stewardId/revoke     withdraw an approval
 *   POST /kill                          press the kill switch
 *   POST /resume                        release it
 *   GET  /settings                      the person's local settings
 *   POST /settings                      change them  { pauseOnInput: { steward?, workflow? } }
 *
 * FluidGrids subjects (P2-04c), from this machine only (see `/settings`):
 *
 *   POST /consent/subject/:kind/:ref/approve   { request, apps?, allowShell? }
 *   POST /consent/subject/:kind/:ref/revoke
 *
 * On a workspace robot (`vibe desk robot on`), `POST /resume` is local-only
 * too.
 *
 * Scripts (P2-04a):
 *
 *   GET  /capabilities       what a script can use on this desk
 *   GET  /sessions           the machine's sessions and who is busy on them
 *   POST /run                run a script, from this machine only
 *   GET  /run/:jobId         its events, from this machine only
 *   POST /run/:jobId/cancel  stop it
 *
 * The command channel never reaches these routes: it calls the
 * `desk` / `remote` service, which cannot approve anything or change a
 * setting.
 *
 * `POST /settings` (S-16567, threat review DR17) is stricter than the other
 * routes: a setting that weakens a safety control must never be changed from
 * outside the machine, even with the agent's key. It answers 403 unless the
 * request comes from a loopback peer and carries no proxy, tunnel or browser
 * header (`cf-connecting-ip`, `cf-ray`, `cdn-loop`, `x-forwarded-*`,
 * `x-real-ip`, `forwarded`, `true-client-ip`, `origin`, `sec-fetch-site`):
 * the agent's quick tunnel reaches it from loopback too, but with
 * Cloudflare's headers. The app shows the settings read-only (`/health`).
 * Under a non-default profile mount the agent dispatches to this router
 * without a listening server, so the peer is unknown and the route answers
 * 403: the CLI is the way to change the setting there.
 *
 * JSON has no bytes or bigints: `fencingToken` is a decimal string, and a
 * screenshot comes back as `screenshotPngBase64`.
 */
import type { DeskActRequest } from "@vibecontrols/plugin-sdk/desk";
import { Elysia } from "elysia";

import { DESK_LIMITS, type ParseResult, parseDeskAction } from "./actions.js";
import {
  ConsentError,
  type HolderKind,
  isHolderKind,
  requestDigest,
} from "./consent.js";
import type { LocalRuns } from "./local-run.js";
import { type DeskManager, DeskManagerError } from "./manager.js";
import { DeskRemoteError } from "./requester.js";
import { DeskRunBadRequest, type DeskRunner } from "./run.js";
import type { DeskRemoteResult, DeskSafety } from "./safety.js";
import { isSubjectId, isSubjectKind, subjectDigest } from "./subjects.js";

type Body = Record<string, unknown>;

/** Headers that mean the request crossed a proxy, a tunnel or a web page. */
const NOT_LOCAL_HEADERS = [
  "cf-connecting-ip",
  "cf-ray",
  "cf-ipcountry",
  "cdn-loop",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "forwarded",
  "true-client-ip",
  "origin",
  "sec-fetch-site",
] as const;

const LOOPBACK_PEERS = new Set(["127.0.0.1", "::1"]);

/**
 * True when a request comes from this machine itself: a loopback peer
 * address and none of {@link NOT_LOCAL_HEADERS}.
 */
export function isLocalRequest(
  headers: Headers,
  peer: string | null | undefined,
): boolean {
  if (!peer) return false;
  const address = peer
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/^::ffff:/, "");
  if (!LOOPBACK_PEERS.has(address)) return false;
  return NOT_LOCAL_HEADERS.every((name) => !headers.has(name));
}

/** The part of Bun's server the settings route asks for the peer address. */
interface PeerServer {
  requestIP(request: Request): { address: string } | null;
}

export interface DeskRoutesOptions {
  /** The peer address of a request. Defaults to the server's view of it. */
  peerOf?: (request: Request, server: PeerServer | null) => string | null;
  runner?: DeskRunner;
  localRuns?: LocalRuns;
}

const defaultPeerOf = (request: Request, server: PeerServer | null) =>
  server?.requestIP(request)?.address ?? null;

const isBody = (value: unknown): value is Body =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const SUBJECT_LOCAL_ONLY =
  "FluidGrids consent can only be changed on this machine: run 'vibe desk status'";

const RUN_LOCAL_ONLY =
  "scripts can only be started on this machine: run 'vibe desk run <script.json>'";

const MAX_ID = 256;
const ID = /^[A-Za-z0-9._:-]+$/;

function id(body: Body, key: string): string | null {
  const value = body[key];
  return typeof value === "string" && value.length <= MAX_ID && ID.test(value)
    ? value
    : null;
}

function token(body: Body): string | null {
  const value = body["fencingToken"];
  return typeof value === "string" && /^\d{1,30}$/.test(value) ? value : null;
}

function provider(body: Body): string | undefined | null {
  const value = body["provider"];
  if (value === undefined) return undefined;
  return typeof value === "string" && value.length <= MAX_ID && ID.test(value)
    ? value
    : null;
}

/**
 * Parse the body of an act request (`POST /act`, and the `desk.act` bridge
 * command). Every field is checked; extra keys are ignored.
 */
export function parseActBody(
  body: unknown,
): ParseResult<{ request: DeskActRequest; provider: string | undefined }> {
  const bad = (error: string) => ({ ok: false as const, error });
  if (!isBody(body)) return bad("body must be a JSON object");
  const deskId = id(body, "deskId");
  if (!deskId) return bad("deskId is required");
  const idempotencyKey = id(body, "idempotencyKey");
  if (!idempotencyKey) return bad("idempotencyKey is required");
  const fencingToken = token(body);
  if (!fencingToken) return bad("fencingToken must be a decimal string");
  const timeoutMs = body["timeoutMs"];
  if (
    typeof timeoutMs !== "number" ||
    !Number.isInteger(timeoutMs) ||
    timeoutMs < 1 ||
    timeoutMs > DESK_LIMITS.maxTimeoutMs
  ) {
    return bad(
      `timeoutMs must be an integer from 1 to ${DESK_LIMITS.maxTimeoutMs}`,
    );
  }
  const name = provider(body);
  if (name === null) return bad("provider must be a plugin name");
  const action = parseDeskAction(body["action"]);
  if (!action.ok) return bad(action.error);
  return {
    ok: true,
    value: {
      request: {
        deskId,
        fencingToken,
        idempotencyKey,
        timeoutMs,
        action: action.value,
        // A version 3 caller gets the version 3 error codes.
        ...(body["deskContractVersion"] === 3
          ? { deskContractVersion: 3 as const }
          : {}),
      },
      provider: name,
    },
  };
}

/** The JSON form of a result: bytes become base64. */
export function toWire(result: DeskRemoteResult): Record<string, unknown> {
  const { screenshotPng, ...rest } = result;
  return screenshotPng
    ? {
        ...rest,
        screenshotPngBase64: Buffer.from(screenshotPng).toString("base64"),
      }
    : rest;
}

export function createDeskRoutes(
  manager: DeskManager,
  safety?: DeskSafety,
  options: DeskRoutesOptions = {},
) {
  const peerOf = options.peerOf ?? defaultPeerOf;
  const fail = (
    set: { status?: number | string },
    status: number,
    error: string,
  ) => {
    set.status = status;
    return { error };
  };
  const managerFailure = (set: { status?: number | string }, err: unknown) => {
    if (err instanceof DeskManagerError) {
      return fail(set, err.code === "NO_PROVIDER" ? 404 : 503, err.message);
    }
    return fail(set, 500, "desk request failed");
  };

  const consentFailure = (set: { status?: number | string }, err: unknown) => {
    if (!(err instanceof ConsentError)) throw err;
    const status =
      err.kind === "changed" ? 409 : err.kind === "busy" ? 503 : 404;
    return fail(set, status, err.message);
  };

  return new Elysia()
    .get("/providers", () => ({ providers: manager.listProviders() }))

    .get("/health", async () => ({
      ...(await manager.health()),
      ...(safety ? { pauseOnInput: safety.pauseOnInput() } : {}),
    }))

    .post("/act", async ({ body, set }) => {
      const parsed = parseActBody(body);
      if (!parsed.ok) return fail(set, 400, parsed.error);
      try {
        const result = await manager.act(
          parsed.value.request,
          parsed.value.provider,
        );
        return toWire(result);
      } catch (err) {
        return managerFailure(set, err);
      }
    })

    .get("/capabilities", async () => ({
      capabilities: (await options.runner?.defaultCapabilities()) ?? null,
    }))

    .get("/sessions", async ({ set }) => {
      try {
        return { sessions: (await options.runner?.sessions()) ?? [] };
      } catch {
        return fail(set, 503, "the desk did not report its sessions");
      }
    })

    .post("/run", async ({ body, set, request, server }) => {
      if (!options.localRuns) return fail(set, 503, "desk is not ready");
      if (!isLocalRequest(request.headers, peerOf(request, server))) {
        return fail(set, 403, RUN_LOCAL_ONLY);
      }
      try {
        return await options.localRuns.start(body);
      } catch (err) {
        if (
          err instanceof DeskRunBadRequest ||
          err instanceof DeskRemoteError
        ) {
          return fail(set, 400, err.message);
        }
        return managerFailure(set, err);
      }
    })

    .get("/run/:jobId", ({ params, set, request, server }) => {
      if (!isLocalRequest(request.headers, peerOf(request, server))) {
        return fail(set, 403, RUN_LOCAL_ONLY);
      }
      const events = options.runner?.localEvents(params.jobId);
      return events ? { events } : fail(set, 404, "no such local script run");
    })

    .post("/run/:jobId/cancel", ({ params, set }) =>
      options.runner
        ? options.runner.cancel({ jobId: params.jobId })
        : fail(set, 503, "desk is not ready"),
    )

    .get("/session", () => ({ inControl: safety?.current() ?? null }))

    .get("/consent", ({ set }) => {
      if (!safety) return fail(set, 503, "desk safety is not ready");
      const state = safety.store.read();
      // Each pending request with the digest an approval can be bound to.
      const pending = Object.fromEntries(
        Object.entries(state.pending).map(([id, p]) => [
          id,
          { ...p, request: requestDigest(id, p) },
        ]),
      );
      return {
        ...state,
        pending,
        ...(state.pendingSubjects
          ? {
              pendingSubjects: Object.fromEntries(
                Object.entries(state.pendingSubjects).map(([key, p]) => [
                  key,
                  { ...p, request: subjectDigest(key, p) },
                ]),
              ),
            }
          : {}),
      };
    })

    .post("/consent/:stewardId/approve", ({ params, body, set }) => {
      if (!safety) return fail(set, 503, "desk safety is not ready");
      const apps = isBody(body) ? body["apps"] : undefined;
      if (
        apps !== undefined &&
        (!Array.isArray(apps) || !apps.every((a) => typeof a === "string"))
      ) {
        return fail(set, 400, "apps must be a list of app names");
      }
      const request = isBody(body) ? body["request"] : undefined;
      if (request !== undefined && typeof request !== "string") {
        return fail(set, 400, "request must be the request digest");
      }
      const allowShell = isBody(body) ? body["allowShell"] : undefined;
      if (allowShell !== undefined && typeof allowShell !== "boolean") {
        return fail(set, 400, "allowShell must be true or false");
      }
      try {
        return {
          approval: safety.approve(params.stewardId, apps, {
            ...(request !== undefined ? { request } : {}),
            allowShell: allowShell === true,
          }),
        };
      } catch (err) {
        return consentFailure(set, err);
      }
    })

    .post("/consent/:stewardId/revoke", ({ params, set }) => {
      if (!safety) return fail(set, 503, "desk safety is not ready");
      try {
        return { revoked: safety.revoke(params.stewardId) };
      } catch (err) {
        if (err instanceof ConsentError) return fail(set, 503, err.message);
        throw err;
      }
    })

    .post(
      "/consent/subject/:kind/:ref/approve",
      ({ params, body, set, request, server }) => {
        if (!safety) return fail(set, 503, "desk safety is not ready");
        if (!isLocalRequest(request.headers, peerOf(request, server))) {
          return fail(set, 403, SUBJECT_LOCAL_ONLY);
        }
        const { kind, ref } = params;
        if (!isSubjectKind(kind) || !isSubjectId(ref)) {
          return fail(set, 400, "unknown consent subject");
        }
        const input = isBody(body) ? body : {};
        const { request: digest, apps, allowShell } = input;
        if (typeof digest !== "string") {
          return fail(set, 400, "request must be the request digest");
        }
        if (
          apps !== undefined &&
          (!Array.isArray(apps) || !apps.every((a) => typeof a === "string"))
        ) {
          return fail(set, 400, "apps must be a list of app names");
        }
        if (allowShell !== undefined && typeof allowShell !== "boolean") {
          return fail(set, 400, "allowShell must be true or false");
        }
        try {
          return {
            approval: safety.approveSubject(kind, ref, {
              request: digest,
              ...(apps ? { apps } : {}),
              allowShell: allowShell === true,
            }),
          };
        } catch (err) {
          return consentFailure(set, err);
        }
      },
    )

    .post(
      "/consent/subject/:kind/:ref/revoke",
      ({ params, set, request, server }) => {
        if (!safety) return fail(set, 503, "desk safety is not ready");
        if (!isLocalRequest(request.headers, peerOf(request, server))) {
          return fail(set, 403, SUBJECT_LOCAL_ONLY);
        }
        const { kind, ref } = params;
        if (!isSubjectKind(kind) || !isSubjectId(ref)) {
          return fail(set, 400, "unknown consent subject");
        }
        try {
          return { revoked: safety.revokeSubject(kind, ref) };
        } catch (err) {
          return consentFailure(set, err);
        }
      },
    )

    .post("/kill", ({ set }) => {
      if (!safety) return fail(set, 503, "desk safety is not ready");
      safety.kill("api");
      return { ok: true };
    })

    .post("/resume", ({ set, request, server }) => {
      if (!safety) return fail(set, 503, "desk safety is not ready");
      // Stewards need a new approval after a kill, but a workspace robot's
      // workflows would run again at once: only the person here may say so.
      if (
        safety.store.read().robot &&
        !isLocalRequest(request.headers, peerOf(request, server))
      ) {
        return fail(
          set,
          403,
          "this machine is a workspace robot: run 'vibe desk resume' on it",
        );
      }
      safety.resume();
      return { ok: true };
    })

    .get("/settings", ({ set }) =>
      safety
        ? { pauseOnInput: safety.pauseOnInput() }
        : fail(set, 503, "desk safety is not ready"),
    )

    .post("/settings", ({ body, set, request, server }) => {
      if (!safety) return fail(set, 503, "desk safety is not ready");
      if (!isLocalRequest(request.headers, peerOf(request, server))) {
        return fail(
          set,
          403,
          "desk settings can only be changed on this machine: run 'vibe desk pause-on-input'",
        );
      }
      const pause = isBody(body) ? body["pauseOnInput"] : undefined;
      if (!isBody(pause)) {
        return fail(set, 400, "pauseOnInput must be an object");
      }
      const changes: Array<[HolderKind, boolean]> = [];
      for (const [kind, on] of Object.entries(pause)) {
        if (!isHolderKind(kind) || typeof on !== "boolean") {
          return fail(
            set,
            400,
            "pauseOnInput takes steward and workflow, each true or false",
          );
        }
        changes.push([kind, on]);
      }
      for (const [kind, on] of changes) safety.setPauseOnInput(kind, on);
      return { pauseOnInput: safety.pauseOnInput() };
    })

    .post("/fence", async ({ body, set }) => {
      if (!isBody(body)) return fail(set, 400, "body must be a JSON object");
      const deskId = id(body, "deskId");
      if (!deskId) return fail(set, 400, "deskId is required");
      const fencingToken = token(body);
      if (!fencingToken)
        return fail(set, 400, "fencingToken must be a decimal string");
      const name = provider(body);
      if (name === null)
        return fail(set, 400, "provider must be a plugin name");
      try {
        await manager.raiseFence(deskId, fencingToken, name);
        return { ok: true };
      } catch (err) {
        return managerFailure(set, err);
      }
    });
}
