/**
 * The desk's own gate for terminal steps (P2-04a acceptance item of
 * BOFF-18949, document 30 TM10).
 */
import { describe, expect, it } from "bun:test";

import type { TerminalCapabilitiesLike } from "@burdenoff/ui-engine/terminal";

import {
  TERMINAL_GATE_MAX_STEPS,
  terminalStepRefusal,
} from "../terminal-gate.js";

const CONNECT = {
  id: "c",
  action: "terminal.connect",
  connectionRef: "tc_abcdefghijklmnop",
  timeoutMs: 5_000,
};
const ENTER = { id: "k", action: "terminal.key", key: "ENTER" };
const WAIT = { id: "w", action: "waitFor", milliseconds: 10 };

/** A desk of today: desk contract v3, desktop target kinds, no terminal. */
const DESKTOP: TerminalCapabilitiesLike = {
  deskContractVersion: 3,
  actions: ["click", "type", "screenshot"],
  targetKinds: ["uia", "image"],
};
/** A desk with a terminal provider that runs connect and key. */
const TERMINAL: TerminalCapabilitiesLike = {
  deskContractVersion: 3,
  actions: ["terminal.connect", "terminal.key", "terminal.disconnect"],
  targetKinds: ["uia", "terminal"],
  terminalProtocols: ["tn3270"],
};

describe("terminal steps on the desk", () => {
  it("passes a script without terminal steps, and input that is not a script", () => {
    expect(terminalStepRefusal({ steps: [WAIT] }, DESKTOP)).toBeNull();
    expect(terminalStepRefusal({ steps: [] }, DESKTOP)).toBeNull();
    for (const odd of [null, 1, "s", [], { steps: 1 }, { steps: [1, null] }]) {
      expect(terminalStepRefusal(odd, DESKTOP)).toBeNull();
    }
  });

  it("refuses a terminal step on a desk without a terminal provider", () => {
    expect(terminalStepRefusal({ steps: [WAIT, CONNECT] }, DESKTOP)).toEqual({
      path: "1",
      action: "terminal.connect",
      reason: "NO_TERMINAL_TARGET",
      message: "step 1: The desk has no terminal provider",
    });
  });

  it("refuses on a desk below desk contract version 3", () => {
    expect(
      terminalStepRefusal(
        { steps: [ENTER] },
        { ...TERMINAL, deskContractVersion: 2 },
      )?.reason,
    ).toBe("CONTRACT_VERSION");
  });

  it("refuses an action the terminal provider does not run", () => {
    const read = { id: "r", action: "terminal.read" };
    expect(
      terminalStepRefusal({ steps: [CONNECT, read] }, TERMINAL),
    ).toMatchObject({
      path: "1",
      action: "terminal.read",
      reason: "ACTION_MISSING",
    });
    expect(
      terminalStepRefusal({ steps: [CONNECT, ENTER] }, TERMINAL),
    ).toBeNull();
  });

  it("keeps the step's own fields and leaves out how the step runs", () => {
    const step = {
      ...ENTER,
      intent: "Submit",
      note: "n",
      saveAs: "s",
      disabled: false,
      breakpoint: false,
      retry: { attempts: 1 },
      onError: "fail",
      screenshot: "never",
      inputMethod: "auto",
      safeToRepeat: true,
      fingerprint: "f",
    };
    expect(terminalStepRefusal({ steps: [step] }, TERMINAL)).toBeNull();
  });

  it("refuses a terminal step that is not a valid terminal action", () => {
    const bad = { id: "k", action: "terminal.key", key: "rm -rf /" };
    expect(terminalStepRefusal({ steps: [bad] }, TERMINAL)).toEqual({
      path: "0",
      action: "terminal.key",
      reason: "INVALID_STEP",
      message: "step 0 is not a valid terminal.key step",
    });
  });

  it("finds terminal steps in nested blocks and the clean-up, in document order", () => {
    const nested = {
      steps: [
        WAIT,
        {
          id: "if",
          action: "if",
          then: [WAIT, { id: "loop", action: "while", steps: [WAIT, ENTER] }],
          else: [CONNECT],
        },
        CONNECT,
      ],
    };
    expect(terminalStepRefusal(nested, DESKTOP)).toMatchObject({
      path: "1.then.1.steps.1",
      action: "terminal.key",
    });
    const cleanup = { steps: [WAIT], cleanup: [WAIT, ENTER] };
    expect(terminalStepRefusal(cleanup, DESKTOP)?.path).toBe("cleanup.1");
    const elseOnly = {
      steps: [{ id: "if", action: "if", then: [WAIT], else: [CONNECT] }],
    };
    expect(terminalStepRefusal(elseOnly, DESKTOP)?.path).toBe("0.else.0");
  });

  it("stops after a bounded number of steps", () => {
    const many = Array.from({ length: TERMINAL_GATE_MAX_STEPS }, () => WAIT);
    expect(
      terminalStepRefusal({ steps: [...many, ENTER] }, DESKTOP),
    ).toBeNull();
    expect(
      terminalStepRefusal({ steps: [...many.slice(1), ENTER] }, DESKTOP)?.path,
    ).toBe(String(TERMINAL_GATE_MAX_STEPS - 1));
  });

  it("walks a deeply nested script without overflowing the stack", () => {
    let inner: Record<string, unknown> = ENTER;
    for (let depth = 0; depth < 5_000; depth += 1) {
      inner = { id: `w${depth}`, action: "while", steps: [inner] };
    }
    const found = terminalStepRefusal({ steps: [inner] }, DESKTOP);
    expect(found?.action).toBe("terminal.key");
    expect(found?.path.split(".steps.").length).toBe(5_001);
  });
});
