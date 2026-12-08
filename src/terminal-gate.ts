/**
 * The desk's own gate for terminal steps (RPA plan P2-04a, acceptance item of
 * BOFF-18949; document 30 TM10).
 *
 * The robot dispatch in wspace-workflow-svc checks a script's terminal steps
 * before the script leaves the service (`checkTerminalDispatch`). As defence
 * in depth the desk checks them again before any action runs: a `terminal.*`
 * step that this desk's own capabilities do not cover is refused with
 * `UNSUPPORTED_ON_DESK`. The check is the UI engine's
 * `checkTerminalActionForDesk`, so the desk and the service judge a terminal
 * step the same way.
 *
 * The gate reads the script as it arrived, before the desktop schema parses
 * it. Today the desktop schema has no terminal step, so without this gate a
 * terminal step would still be refused, but only as an invalid script. The
 * gate names the step and the reason, and it keeps refusing once a later
 * schema can carry terminal steps that a desk cannot run.
 *
 * What the gate deliberately does:
 *
 * - It fails closed. A script with more steps than it walks is refused as a
 *   whole (`TOO_MANY_STEPS`), so no step is ever let through unchecked.
 * - It checks every terminal step, also a `disabled` one and one before the
 *   request's `startAtStep`. A script that names a terminal step this desk
 *   cannot run is refused, whether or not that step would run this time.
 * - It does not check a `terminal.connect` step's protocol. A step names its
 *   connection only by a dispatch-time `connectionRef`; the protocol lives on
 *   the `robotcredential` connection, which the desk never receives. The
 *   service checks the protocol (`checkTerminalDispatch`) before the script
 *   leaves it.
 */
import {
  checkTerminalActionForDesk,
  isTerminalActionType,
  parseTerminalAction,
  type TerminalCapabilitiesLike,
  type TerminalDeskRefusal,
} from "@burdenoff/ui-engine/terminal";

/**
 * The fields every UI script step may carry (the engine's `UiStepBase`) that
 * say how a step runs, not what it does. They are left out of the terminal
 * action. `timeoutMs` is handled apart (`OWN_TIMEOUT_ACTIONS`).
 */
const STEP_FIELDS: ReadonlySet<string> = new Set([
  "id",
  "action",
  "intent",
  "note",
  "saveAs",
  "disabled",
  "breakpoint",
  "retry",
  "onError",
  "verify",
  "screenshot",
  "inputMethod",
  "safeToRepeat",
  "screenshotRef",
  "fingerprint",
]);

/**
 * The terminal actions whose own fields include `timeoutMs`. For every other
 * terminal action `timeoutMs` is the common step field, and is left out.
 */
const OWN_TIMEOUT_ACTIONS: ReadonlySet<string> = new Set([
  "terminal.connect",
  "terminal.wait",
]);

/** The nested step blocks of a step (the engine's `childBlocks`), in document order. */
const BLOCKS = ["then", "else", "steps"] as const;

/**
 * Most steps the gate looks at, so a hostile script cannot make it walk
 * forever. A script with more is refused (`TOO_MANY_STEPS`).
 */
export const TERMINAL_GATE_MAX_STEPS = 10_000;

/** Longest step path a refusal names; a longer one keeps its innermost end. */
export const TERMINAL_GATE_MAX_PATH_CHARS = 200;

/** A terminal step the desk cannot run. */
export interface TerminalStepRefusal {
  /**
   * The step's path, as the step events name it (`"2.then.0"`,
   * `"cleanup.1"`), at most `TERMINAL_GATE_MAX_PATH_CHARS` long: a longer
   * path starts with `"…"` and keeps its innermost end. Empty for
   * `TOO_MANY_STEPS`.
   */
  path: string;
  /** The step's `terminal.*` action; empty for `TOO_MANY_STEPS`. */
  action: string;
  /**
   * The engine's reason, `INVALID_STEP` for a step that is not a valid
   * terminal action, or `TOO_MANY_STEPS` for a script longer than the gate
   * walks.
   */
  reason: TerminalDeskRefusal["reason"] | "INVALID_STEP" | "TOO_MANY_STEPS";
  message: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The terminal action a step asks for: the step's own fields, with `action`
 * as `type`. `Object.fromEntries` defines every key as an own field, so a
 * step's own `__proto__` key stays a field (and the strict terminal schema
 * refuses it) instead of becoming the prototype of the action.
 */
function actionOf(step: Record<string, unknown>, action: string): unknown {
  const ownTimeout = OWN_TIMEOUT_ACTIONS.has(action);
  const entries = Object.entries(step).filter(
    ([key]) => !STEP_FIELDS.has(key) && (key !== "timeoutMs" || ownTimeout),
  );
  return Object.fromEntries([["type", action], ...entries]);
}

/** A path short enough to name in a refusal. */
function shortPath(path: string): string {
  return path.length > TERMINAL_GATE_MAX_PATH_CHARS
    ? `…${path.slice(-(TERMINAL_GATE_MAX_PATH_CHARS - 1))}`
    : path;
}

/** A step list being walked, and the index of its next step. */
interface OpenList {
  prefix: string;
  list: readonly unknown[];
  index: number;
}

function openList(prefix: string, list: unknown): OpenList[] {
  return Array.isArray(list) ? [{ prefix, list, index: 0 }] : [];
}

/**
 * Every step object of a raw script with its path, in document order: the
 * main steps, then the clean-up block. Returns `"too_many"` when it stopped
 * at `TERMINAL_GATE_MAX_STEPS` before the end of the script.
 */
function* rawSteps(
  script: unknown,
): Generator<[string, Record<string, unknown>], "complete" | "too_many"> {
  if (!isRecord(script)) return "complete";
  // A stack, not recursion, so a deeply nested hostile script cannot
  // overflow the call stack. The top of the stack is the innermost list.
  const lists: Array<[string, unknown]> = [
    ["", script.steps],
    ["cleanup", script.cleanup],
  ];
  let seen = 0;
  for (const [prefix, list] of lists) {
    const stack = openList(prefix, list);
    for (let top = stack.at(-1); top; top = stack.at(-1)) {
      if (top.index >= top.list.length) {
        stack.pop();
        continue;
      }
      const index = top.index;
      const step = top.list[index];
      top.index += 1;
      if (!isRecord(step)) continue;
      seen += 1;
      if (seen > TERMINAL_GATE_MAX_STEPS) return "too_many";
      const path = top.prefix ? `${top.prefix}.${index}` : String(index);
      yield [path, step];
      // Pushed in reverse, so `then` is walked before `else`.
      for (const block of [...BLOCKS].reverse()) {
        stack.push(...openList(`${path}.${block}`, step[block]));
      }
    }
  }
  return "complete";
}

/**
 * The first terminal step of a script that this desk cannot run, or `null`
 * when the script has none or the desk covers every one of them. A script
 * longer than the gate walks is refused (`TOO_MANY_STEPS`).
 */
export function terminalStepRefusal(
  script: unknown,
  capabilities: TerminalCapabilitiesLike,
): TerminalStepRefusal | null {
  const walk = rawSteps(script);
  for (let next = walk.next(); ; next = walk.next()) {
    if (next.done) {
      if (next.value === "complete") return null;
      return {
        path: "",
        action: "",
        reason: "TOO_MANY_STEPS",
        message: `the script has more than ${TERMINAL_GATE_MAX_STEPS} steps for the terminal check`,
      };
    }
    const [fullPath, step] = next.value;
    const action = step.action;
    if (!isTerminalActionType(action)) continue;
    const path = shortPath(fullPath);
    const parsed = parseTerminalAction(actionOf(step, action));
    if (!parsed.ok) {
      return {
        path,
        action,
        reason: "INVALID_STEP",
        message: `step ${path} is not a valid ${action} step`,
      };
    }
    const refusal = checkTerminalActionForDesk(parsed.value, capabilities);
    if (refusal) {
      return {
        path,
        action,
        reason: refusal.reason,
        message: `step ${path}: ${refusal.message}`,
      };
    }
  }
}
