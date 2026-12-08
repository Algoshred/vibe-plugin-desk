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
 * action. `timeoutMs` is not among them: `terminal.connect` and
 * `terminal.wait` carry their own.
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

/** The nested step blocks of a step (the engine's `childBlocks`), in document order. */
const BLOCKS = ["then", "else", "steps"] as const;

/** Most steps the gate looks at, so a hostile script cannot make it walk forever. */
export const TERMINAL_GATE_MAX_STEPS = 10_000;

/** A terminal step the desk cannot run. */
export interface TerminalStepRefusal {
  /** The step's path, as the step events name it (`"2.then.0"`, `"cleanup.1"`). */
  path: string;
  /** The step's `terminal.*` action. */
  action: string;
  /** The engine's reason, or `INVALID_STEP` for a step that is not a valid terminal action. */
  reason: TerminalDeskRefusal["reason"] | "INVALID_STEP";
  message: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The terminal action a step asks for: the step's own fields, with `action` as `type`. */
function actionOf(step: Record<string, unknown>, action: string): unknown {
  const fields: Record<string, unknown> = { type: action };
  for (const [key, value] of Object.entries(step)) {
    if (!STEP_FIELDS.has(key)) fields[key] = value;
  }
  return fields;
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

/** Every step object of a raw script with its path, in document order: the main steps, then the clean-up block. */
function* rawSteps(
  script: unknown,
): Generator<[string, Record<string, unknown>]> {
  if (!isRecord(script)) return;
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
      if (seen > TERMINAL_GATE_MAX_STEPS) return;
      const path = top.prefix ? `${top.prefix}.${index}` : String(index);
      yield [path, step];
      // Pushed in reverse, so `then` is walked before `else`.
      for (const block of [...BLOCKS].reverse()) {
        stack.push(...openList(`${path}.${block}`, step[block]));
      }
    }
  }
}

/**
 * The first terminal step of a script that this desk cannot run, or `null`
 * when the script has none or the desk covers every one of them.
 */
export function terminalStepRefusal(
  script: unknown,
  capabilities: TerminalCapabilitiesLike,
): TerminalStepRefusal | null {
  for (const [path, step] of rawSteps(script)) {
    const action = step.action;
    if (!isTerminalActionType(action)) continue;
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
  return null;
}
