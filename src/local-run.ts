/**
 * Scripts the person starts on this machine (P2-04a): `POST /api/desk/run`
 * and `vibe desk run script.json`.
 *
 * A local script passes the same checks as one from the server. It asks for
 * consent as the subject `workflow:local.<name>`, with the script's hash as
 * its version, so the person approves what they saw, once per change.
 *
 * The CLI is another process and has no API key. It leaves the request as a
 * file in the profile's `desk-runs` folder (mode 0700), and the daemon picks
 * it up and writes the events next to it. Only someone who can write this
 * user's profile folder can do that, as with the consent file. Nothing that
 * arrives over the bridge or a tunnel reaches either way in (DR17).
 *
 *   desk-runs/<id>.json         the request, taken (deleted) by the daemon
 *   desk-runs/<id>.jsonl        one line per answer or event, from the daemon
 *   desk-runs/<id>.cancel       the CLI was interrupted: cancel the script
 */
import { createHash, randomUUID } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

import { DESKTOP_SCRIPT_SCHEMA_HASH } from "@burdenoff/ui-engine/script";
import type {
  DeskJobEventEnvelope,
  DeskRunAck,
} from "@vibecontrols/plugin-sdk/desk";

import type { DeskManager } from "./manager.js";
import { LOCAL_SUBJECT_PREFIX, parseRequester } from "./requester.js";
import { DeskRunBadRequest, type DeskRunner } from "./run.js";

export const LOCAL_RUN_DIR = "desk-runs";
const REQUEST = /^([0-9a-f-]{36})\.json$/;
const MAX_REQUEST_BYTES = 3 * 1024 * 1024;
/** A request or event file older than this was left behind. */
const STALE_MS = 24 * 60 * 60_000;
const DEFAULT_TIMEOUT_MS = 10 * 60_000;

/** One line of an event file. */
export type LocalRunLine =
  { ack: DeskRunAck } | { event: DeskJobEventEnvelope } | { error: string };

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** A subject-safe form of a script's name. */
const refOf = (name: unknown) =>
  `${LOCAL_SUBJECT_PREFIX}${
    (typeof name === "string" ? name : "")
      .replaceAll(/[^A-Za-z0-9._-]+/g, "-")
      .slice(0, 100) || "script"
  }`;

export class LocalRuns {
  private swept = false;

  constructor(
    private readonly runner: DeskRunner,
    private readonly manager: DeskManager,
    private readonly dir: string,
  ) {}

  /**
   * Start a script: `{ script, name?, inputs?, apps?, allowShell?, provider?,
   * screenshots?, timeoutMs? }`.
   */
  async start(
    body: unknown,
    onEvent?: (envelope: DeskJobEventEnvelope) => void,
  ): Promise<DeskRunAck> {
    if (!isRecord(body) || !isRecord(body["script"])) {
      throw new DeskRunBadRequest("script must be a desktop UI script");
    }
    const { script, inputs, provider, screenshots } = body;
    const ref = refOf(body["name"]);
    const jobId = `local-${randomUUID()}`;
    const deskId = "default";
    const payload = {
      deskContractVersion: 3,
      jobId,
      idempotencyKey: jobId,
      deskId,
      // The desk's own current token: a local run takes no lease from anyone.
      fencingToken: String((await this.fence(deskId, provider)) ?? 1n),
      subject: {
        subjectKind: "workflow",
        subjectRef: ref,
        subjectVersion: createHash("sha256")
          .update(JSON.stringify(script))
          .digest("hex")
          .slice(0, 16),
        displayName: ref,
        apps: body["apps"] ?? [],
      },
      script,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      allowShell: body["allowShell"] === true,
      timeoutMs: body["timeoutMs"] ?? DEFAULT_TIMEOUT_MS,
      ...(inputs === undefined ? {} : { inputs }),
      ...(provider === undefined ? {} : { provider }),
      ...(screenshots === undefined ? {} : { screenshots }),
    };
    return this.runner.start(payload, parseRequester(payload, "local"), {
      kind: "local",
      ...(onEvent ? { onEvent } : {}),
    });
  }

  private async fence(
    deskId: string,
    provider: unknown,
  ): Promise<bigint | null> {
    try {
      return await this.manager.fenceOf(
        deskId,
        typeof provider === "string" ? provider : undefined,
      );
    } catch {
      // No such provider: the run itself answers that.
      return null;
    }
  }

  /** Take the requests the CLI left. Called on every safety tick. */
  poll(): void {
    const names = existsSync(this.dir) ? readdirSync(this.dir) : [];
    if (!this.swept) {
      this.swept = true;
      this.sweep(names);
      return;
    }
    for (const name of names) {
      const id = REQUEST.exec(name)?.[1];
      if (id && !this.starting.has(id)) void this.take(id);
    }
    // After the requests, so a cancel finds the one it belongs to.
    for (const name of names) {
      if (name.endsWith(".cancel")) this.cancel(name.slice(0, -7));
    }
  }

  private readonly jobs = new Map<string, string>();
  /** Requests being checked now, and whether the CLI gave up on them. */
  private readonly starting = new Map<string, { cancelled: boolean }>();

  private cancel(id: string): void {
    rmSync(join(this.dir, `${id}.cancel`), { force: true });
    const starting = this.starting.get(id);
    if (starting) starting.cancelled = true;
    const jobId = this.jobs.get(id);
    if (jobId) this.runner.cancel({ jobId });
  }

  /** First tick only: files from before this daemon started. */
  private sweep(names: readonly string[]): void {
    for (const name of names) {
      const path = join(this.dir, name);
      try {
        // A request from before the daemon started is not run late.
        const old = Date.now() - statSync(path).mtimeMs > STALE_MS;
        if (old || REQUEST.test(name)) rmSync(path, { force: true });
      } catch {
        // Gone already.
      }
    }
  }

  private async take(id: string): Promise<void> {
    const path = join(this.dir, `${id}.json`);
    const out = join(this.dir, `${id}.jsonl`);
    const write = (line: LocalRunLine) => {
      try {
        appendFileSync(out, `${JSON.stringify(line)}\n`, { mode: 0o600 });
      } catch {
        // The CLI is gone or the disk is full; the script's end still counts.
      }
    };
    const starting = { cancelled: false };
    this.starting.set(id, starting);
    // The CLI removes its request when it gives up; then nobody waits here.
    if (!existsSync(path)) {
      this.starting.delete(id);
      return;
    }
    let over = false;
    try {
      const tooLarge = statSync(path).size > MAX_REQUEST_BYTES;
      const text = tooLarge ? "" : readFileSync(path, "utf8");
      rmSync(path, { force: true });
      if (tooLarge) throw new DeskRunBadRequest("the script is too large");
      const ack = await this.start(JSON.parse(text), (event) => {
        // The image of a failed step stays out of the file.
        if (event.event.kind !== "screenshot") write({ event });
        if (event.event.kind === "finished") {
          over = true;
          this.jobs.delete(id);
        }
      });
      // A script that already ended has been followed to its end: the CLI
      // is gone and its file removed, so nothing more is written or kept.
      if (over) return;
      write({ ack });
      if (ack.accepted) {
        this.jobs.set(id, ack.jobId);
        if (starting.cancelled) this.runner.cancel({ jobId: ack.jobId });
      }
    } catch (err) {
      write({ error: err instanceof Error ? err.message : String(err) });
    } finally {
      this.starting.delete(id);
    }
  }
}

/** The CLI's side: leave a request and follow its events until the end. */
export async function runFromCli(
  dir: string,
  body: Record<string, unknown>,
  onLine: (line: LocalRunLine) => void,
  options: { signal?: AbortSignal; startMs?: number; pollMs?: number } = {},
): Promise<void> {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const id = randomUUID();
  const path = join(dir, `${id}.json`);
  const out = join(dir, `${id}.jsonl`);
  writeFileSync(`${path}.tmp`, JSON.stringify(body), { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
  options.signal?.addEventListener("abort", () =>
    writeFileSync(join(dir, `${id}.cancel`), "", { mode: 0o600 }),
  );
  const deadline = Date.now() + (options.startMs ?? 10_000);
  let seen = 0;
  try {
    for (;;) {
      const text = existsSync(out) ? readFileSync(out, "utf8") : "";
      const lines = text.slice(0, text.lastIndexOf("\n") + 1).split("\n");
      for (const raw of lines.slice(seen, -1)) {
        seen += 1;
        const line = JSON.parse(raw) as LocalRunLine;
        onLine(line);
        if (
          "error" in line ||
          ("ack" in line && !line.ack.accepted) ||
          ("event" in line && line.event.event.kind === "finished")
        ) {
          return;
        }
      }
      if (seen === 0 && Date.now() > deadline) {
        onLine({
          error: "the agent did not take the script; is it running?",
        });
        return;
      }
      await Bun.sleep(options.pollMs ?? 100);
    }
  } finally {
    rmSync(path, { force: true });
    rmSync(out, { force: true });
  }
}
