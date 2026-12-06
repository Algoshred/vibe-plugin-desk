/**
 * `vibe desk …`: the person at the machine controls the Stewards using it
 * (BOFF-16567). These commands run in the CLI process and act on the consent
 * file directly, so they work without the daemon's API key and only for
 * someone who can write this user's profile directory. The daemon notices
 * within {@link SAFETY_LIMITS.pollMs}.
 *
 *   vibe desk status                         who is in control, kill switch, approvals
 *   vibe desk consent list                   approved Stewards and pending requests
 *   vibe desk consent approve <steward> [--request <digest>] [--apps "Safari,Notes"] [--allow-shell]
 *   vibe desk consent revoke <steward>
 *   vibe desk consent approve-subject <workflow:key> --request <digest> [--apps …] [--allow-shell]
 *   vibe desk consent revoke-subject <workflow:key>
 *                                            the same for FluidGrids (P2-04c)
 *   vibe desk robot [on|off] [--pool <key>] [--apps "…" | --all-apps] [--allow-shell]
 *                                            make this machine a workspace robot:
 *                                            workflows need no approval each
 *   vibe desk kill                           stop every Steward now
 *   vibe desk resume                         release the kill switch
 *   vibe desk pause-on-input [on|off] [--for steward|workflow|all]
 *                                            whether your own mouse or keyboard
 *                                            input pauses a session (S-16567)
 *
 * Everything a Steward sent (its name and the apps it asks for) is printed
 * with control characters shown as `?`, and the suggested approve command
 * carries only the Steward id (a restricted pattern) and the request digest,
 * never text from the Steward (BOFF-18646).
 */
import {
  ConsentError,
  type ConsentStore,
  HOLDER_KINDS,
  type HolderKind,
  isHolderKind,
  isStewardId,
  printable,
  requestDigest,
} from "./consent.js";
import { readSessionState, SAFETY_LIMITS } from "./safety.js";
import {
  parseSubjectKey,
  type PendingSubject,
  type RobotEnrolment,
  subjectDigest,
  subjectLabel,
} from "./subjects.js";

/** The part of commander's `Command` these commands use. */
export interface CliCommand {
  command(nameAndArgs: string): CliCommand;
  description(text: string): CliCommand;
  option(flags: string, description?: string): CliCommand;
  action(fn: (...args: unknown[]) => void | Promise<void>): CliCommand;
}

export interface DeskCliIo {
  out(line: string): void;
  err(line: string): void;
  /** Sets the process exit code on failure. */
  fail(): void;
}

const consoleIo: DeskCliIo = {
  out: (line) => console.log(line),
  err: (line) => console.error(line),
  fail: () => {
    process.exitCode = 1;
  },
};

/** Each app quoted, so a Steward's app name cannot pass for other text. */
const appsList = (apps: readonly string[]) =>
  apps.length
    ? apps.map((a) => JSON.stringify(printable(a))).join(", ")
    : "(none)";

/** A Steward id from the consent file, safe to print and to paste. */
const shownId = (id: string) => printable(id);

const KIND_LABEL: Record<HolderKind, string> = {
  steward: "Steward sessions",
  workflow: "FluidGrids sessions",
};

function pauseLine(store: ConsentStore): string {
  const settings = store.pauseOnInput();
  const parts = HOLDER_KINDS.map(
    (kind) => `${KIND_LABEL[kind]} ${settings[kind] ? "on" : "off"}`,
  );
  return `Pause on your input: ${parts.join(", ")}. Change with 'vibe desk pause-on-input on|off --for steward|workflow'.`;
}

function robotLine(robot: RobotEnrolment): string {
  return `Workspace robot of pool ${printable(robot.pool)}: FluidGrids workflows may use this machine without an approval each, apps: ${robot.apps ? appsList(robot.apps) : "EVERY APP"}; shell commands and file writes: ${robot.shell ? "ALLOWED" : "not allowed"}. Stop with 'vibe desk robot off'.`;
}

/** "FluidGrids workflow Invoices (workflow:inv) version 3, grant g@1". */
function subjectLine(
  key: string,
  entry: Omit<PendingSubject, "requestedAt">,
): string {
  const kind = parseSubjectKey(key)?.kind ?? "workflow";
  return [
    `${printable(subjectLabel(kind, entry.name))} (${shownId(key)})`,
    ...(entry.subjectVersion ? [`version ${entry.subjectVersion}`] : []),
    ...(entry.grantId ? [`grant ${entry.grantId}@${entry.grantVersion}`] : []),
  ].join(", ");
}

/** FluidGrids lines; none on a machine only Stewards use. */
function subjectStatusLines(store: ConsentStore): string[] {
  const { robot, subjects = {}, pendingSubjects = {} } = store.read();
  const approved = Object.entries(subjects);
  const pending = Object.entries(pendingSubjects);
  return [
    ...(robot ? [robotLine(robot)] : []),
    ...(approved.length ? ["Approved for FluidGrids:"] : []),
    ...approved.map(
      ([key, a]) =>
        `  ${subjectLine(key, a)}, apps: ${appsList(a.apps)}; shell commands and file writes: ${a.shell ? "ALLOWED" : "not allowed"}`,
    ),
    ...(pending.length ? ["FluidGrids, waiting for your approval:"] : []),
    ...pending.flatMap(([key, p]) => [
      `  ${subjectLine(key, p)}, asks for apps: ${appsList(p.apps)}`,
      `    approve: vibe desk consent approve-subject ${key} --request ${subjectDigest(key, p)}${p.apps.length ? "" : ' --apps "<apps it may use>"'}`,
    ]),
  ];
}

const optionsOf = (opts: unknown): Record<string, unknown> =>
  typeof opts === "object" && opts !== null
    ? (opts as Record<string, unknown>)
    : {};

function subjectArgument(value: unknown) {
  const subject = parseSubjectKey(String(value));
  if (!subject) {
    throw new ConsentError(
      "name the subject as 'vibe desk status' shows it: workflow:<key> or fluidgrids_automation:<workspace id>",
    );
  }
  return subject;
}

export function deskStatusLines(
  store: ConsentStore,
  sessionFile: string,
): string[] {
  const state = store.read();
  const session = readSessionState(sessionFile);
  const lines = [
    session
      ? `${session.holderKind ? "In control" : "Steward in control"}: ${printable(session.stewardName)} (${shownId(session.stewardId)}) since ${printable(session.since)}`
      : "No Steward is in control of this machine.",
    state.killSwitch
      ? `Kill switch: ENGAGED (${printable(state.killSwitch.source)}, ${printable(state.killSwitch.at)}). Run 'vibe desk resume' to release it.`
      : "Kill switch: off. Run 'vibe desk kill' to stop every Steward at once.",
    pauseLine(store),
  ];
  const approved = Object.entries(state.stewards);
  lines.push(
    approved.length ? "Approved Stewards:" : "Approved Stewards: none",
  );
  for (const [id, a] of approved) {
    lines.push(
      `  ${printable(a.name)} (${shownId(id)}) grant ${printable(`${a.grantId}@${a.grantVersion}`)}, apps: ${appsList(a.apps)}; shell commands: ${a.shell ? "ALLOWED" : "not allowed"}`,
    );
  }
  const pending = Object.entries(state.pending);
  if (pending.length) lines.push("Waiting for your approval:");
  for (const [id, p] of pending) {
    lines.push(
      `  ${printable(p.name)} (${shownId(id)}) grant ${printable(`${p.grantId}@${p.grantVersion}`)}, asks for apps: ${appsList(p.apps)}`,
    );
    // Only ids that are safe to paste get a ready command; the request
    // digest ties the approval to what is shown here.
    if (isStewardId(id)) {
      lines.push(
        `    approve: vibe desk consent approve ${id} --request ${requestDigest(id, p)}`,
      );
    }
  }
  return [...lines, ...subjectStatusLines(store)];
}

export function registerDeskCommands(
  program: CliCommand,
  store: ConsentStore,
  sessionFile: string,
  io: DeskCliIo = consoleIo,
): void {
  const run = (fn: () => void) => () => {
    try {
      fn();
    } catch (err) {
      io.err(
        err instanceof ConsentError ? err.message : `desk: ${String(err)}`,
      );
      io.fail();
    }
  };

  const desk = program
    .command("desk")
    .description("Control the BotManor Stewards that use this machine");

  desk
    .command("status")
    .description("Who is in control, the kill switch, and approved Stewards")
    .action(run(() => deskStatusLines(store, sessionFile).forEach(io.out)));

  desk
    .command("kill")
    .description("Stop every Steward now and withdraw every approval")
    .action(
      run(() => {
        store.engageKillSwitch("cli");
        io.out(
          `Kill switch engaged. Running actions stop within ${SAFETY_LIMITS.pollMs * 4} ms; every Steward must be approved again.`,
        );
      }),
    );

  desk
    .command("resume")
    .description("Release the kill switch (Stewards still need a new approval)")
    .action(
      run(() => {
        store.releaseKillSwitch();
        io.out("Kill switch released.");
        const { robot } = store.read();
        if (robot) io.out(robotLine(robot));
      }),
    );

  desk
    .command("pause-on-input [state]")
    .description(
      "Whether your own mouse or keyboard input pauses a session (on or off; no state shows it)",
    )
    .option(
      "--for <kind>",
      "steward, workflow (FluidGrids) or all (default: all)",
    )
    .action((...args: unknown[]) =>
      run(() => {
        const [state, opts] = args;
        if (state === undefined) {
          io.out(pauseLine(store));
          return;
        }
        const value = String(state).trim().toLowerCase();
        if (value !== "on" && value !== "off") {
          throw new ConsentError("pause-on-input takes on or off");
        }
        const raw =
          typeof opts === "object" && opts !== null && "for" in opts
            ? String(opts.for).trim().toLowerCase()
            : "all";
        if (raw !== "all" && !isHolderKind(raw)) {
          throw new ConsentError("--for takes steward, workflow or all");
        }
        const kinds: readonly HolderKind[] =
          raw === "all" ? HOLDER_KINDS : [raw];
        for (const kind of kinds) store.setPauseOnInput(kind, value === "on");
        io.out(pauseLine(store));
      })(),
    );

  desk
    .command("robot [state]")
    .description(
      "Make this machine a workspace robot, so FluidGrids workflows need no approval each (on or off; no state shows it)",
    )
    .option("--pool <key>", "The robot pool this machine is enrolled in")
    .option("--apps <apps>", "Comma-separated apps workflows may use")
    .option("--all-apps", "Let workflows use every app on this machine")
    .option(
      "--allow-shell",
      "Also let workflows run shell commands and write files in the workspace folder (off by default)",
    )
    .action((...args: unknown[]) =>
      run(() => {
        const [state, opts] = args;
        const options = optionsOf(opts);
        if (state === undefined) {
          const { robot } = store.read();
          io.out(
            robot ? robotLine(robot) : "This machine is not a workspace robot.",
          );
          return;
        }
        if (state === "off") {
          store.leaveRobot();
          io.out(
            "This machine is not a workspace robot. Every workflow needs your approval.",
          );
          return;
        }
        if (state !== "on") throw new ConsentError("robot takes on or off");
        const apps = options["apps"];
        if (typeof options["pool"] !== "string") {
          throw new ConsentError("robot on needs --pool <key>");
        }
        if ((typeof apps === "string") === (options["allApps"] === true)) {
          throw new ConsentError(
            "robot on needs either --apps <apps> or --all-apps",
          );
        }
        io.out(
          robotLine(
            store.enrolRobot(
              options["pool"],
              typeof apps === "string" ? apps.split(",") : null,
              options["allowShell"] === true,
            ),
          ),
        );
      })(),
    );

  const consent = desk
    .command("consent")
    .description("Approve or withdraw Stewards on this machine");

  consent
    .command("list")
    .description("Approved Stewards and pending requests")
    .action(
      run(() => deskStatusLines(store, sessionFile).slice(3).forEach(io.out)),
    );

  consent
    .command("approve <stewardId>")
    .description(
      "Let a Steward that asked use this machine, under the grant it asked with",
    )
    .option(
      "--request <digest>",
      "The request digest 'vibe desk status' shows; refuses if the request changed since",
    )
    .option(
      "--apps <apps>",
      "Comma-separated apps it may act in (default: the apps it asked for)",
    )
    .option(
      "--allow-shell",
      "Also let it run shell commands in the workspace folder (off by default)",
    )
    .action((...args: unknown[]) =>
      run(() => {
        const [stewardId, opts] = args;
        const options =
          typeof opts === "object" && opts !== null
            ? (opts as Record<string, unknown>)
            : {};
        const apps =
          typeof options["apps"] === "string"
            ? options["apps"].split(",")
            : undefined;
        const approval = store.approve(String(stewardId), apps, {
          ...(typeof options["request"] === "string"
            ? { request: options["request"] }
            : {}),
          allowShell: options["allowShell"] === true,
        });
        io.out(
          `Approved ${printable(approval.name)} (grant ${printable(`${approval.grantId}@${approval.grantVersion}`)}) for apps: ${appsList(approval.apps)}${approval.shell ? ", and shell commands" : ""}`,
        );
      })(),
    );

  consent
    .command("revoke <stewardId>")
    .description("Withdraw a Steward's approval; its session ends at once")
    .action((...args: unknown[]) =>
      run(() => {
        const id = String(args[0]);
        io.out(
          store.revoke(id)
            ? `Withdrew the approval of ${shownId(id)}.`
            : `${shownId(id)} was neither approved nor waiting.`,
        );
      })(),
    );

  consent
    .command("approve-subject <subject>")
    .description(
      "Let a FluidGrids workflow version, or FluidGrids automation, that asked use this machine",
    )
    .option(
      "--request <digest>",
      "The request digest 'vibe desk status' shows (required)",
    )
    .option(
      "--apps <apps>",
      "Comma-separated apps it may act in (default: the apps it asked for)",
    )
    .option(
      "--allow-shell",
      "Also let it run shell commands and write files in the workspace folder (off by default)",
    )
    .action((...args: unknown[]) =>
      run(() => {
        const { kind, ref } = subjectArgument(args[0]);
        const options = optionsOf(args[1]);
        if (typeof options["request"] !== "string") {
          throw new ConsentError(
            "approve-subject needs --request <digest>; 'vibe desk status' shows it",
          );
        }
        const approval = store.approveSubject(kind, ref, {
          request: options["request"],
          ...(typeof options["apps"] === "string"
            ? { apps: options["apps"].split(",") }
            : {}),
          allowShell: options["allowShell"] === true,
        });
        io.out(
          `Approved ${subjectLine(`${kind}:${ref}`, approval)} for apps: ${appsList(approval.apps)}${approval.shell ? ", and shell commands and file writes" : ""}`,
        );
      })(),
    );

  consent
    .command("revoke-subject <subject>")
    .description("Withdraw a FluidGrids approval; its session ends at once")
    .action((...args: unknown[]) =>
      run(() => {
        const { kind, ref } = subjectArgument(args[0]);
        io.out(
          store.revokeSubject(kind, ref)
            ? `Withdrew the approval of ${kind}:${ref}.`
            : `${kind}:${ref} was neither approved nor waiting.`,
        );
        if (kind === "workflow" && store.read().robot) {
          io.out(
            "This machine is a workspace robot, so the workflow may still run here without an approval. Stop that with 'vibe desk robot off', or stop everything with 'vibe desk kill'.",
          );
        }
      })(),
    );
}
