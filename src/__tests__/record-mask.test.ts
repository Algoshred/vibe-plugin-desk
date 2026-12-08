/**
 * Recorder masking (P2-04b, threat review DR10). The expected values are the
 * UI engine's own answers (`captureRecording`, `redactCredentials`), so these
 * goldens fail if the desk ever drifts from the engine's capture rules.
 */
import { describe, expect, it } from "bun:test";

import {
  captureRecording,
  REDACTED,
  redactCredentials,
} from "@burdenoff/ui-engine/capture";
import type { DeskMatch } from "@vibecontrols/plugin-sdk/desk";

import { isSecretField, RecordingMask } from "../record-mask.js";

const field = (name: string, extra: Partial<DeskMatch> = {}): DeskMatch => ({
  ref: "r1",
  role: "Edit",
  name,
  enabled: true,
  visible: true,
  bounds: { x: 1, y: 2, w: 3, h: 4 },
  ...extra,
});

/** What the engine itself decides for one typed text. */
function engineMasks(text: string, name?: string): boolean {
  const { recording } = captureRecording([
    {
      type: "type",
      ...(name ? { element: { role: "Edit", name } } : {}),
      text,
    },
  ]);
  const step = recording.steps[0]!;
  return step.action === "type" && step.masked;
}

describe("typed text, by the engine's capture rules", () => {
  const goldens: Array<[string, string | undefined]> = [
    ["hunter2!", "Password"],
    ["482913", "Search"],
    ["4829 1301", undefined],
    ["key sk-abcdefghijklmnopqrstuvwxyz123456", "Notes"],
    ["123", "One-time code"],
    ["hello world", "Search"],
    ["Invoice 42 paid", undefined],
  ];
  for (const [text, name] of goldens) {
    it(`matches the engine for ${JSON.stringify(text)} in ${name ?? "no field"}`, () => {
      const mask = new RecordingMask();
      const result = mask.text(text, name ? field(name) : null);
      // Without a field the desk cannot tell a password apart: it masks.
      expect(result.masked).toBe(name ? engineMasks(text, name) : true);
      if (result.masked) expect(result.text).toBeUndefined();
      else expect(result.text).toBe(text);
    });
  }

  it("sends text without a field only when the provider says the field is plain", () => {
    const mask = new RecordingMask();
    expect(mask.text("Invoice 42 paid", null, "plain")).toEqual({
      text: "Invoice 42 paid",
      masked: false,
    });
    expect(mask.text("Invoice 42 paid", null, "unknown")).toEqual({
      masked: true,
    });
    expect(mask.text("482913", null, "plain")).toEqual({ masked: true });
    expect(mask.text("Invoice", field("", { automationId: "notes" }))).toEqual({
      text: "Invoice",
      masked: false,
    });
    expect(mask.text("Invoice", field(""))).toEqual({ masked: true });
  });

  it("never sends text typed into a desktop password field", () => {
    const mask = new RecordingMask();
    for (const target of [
      field("Account", { className: "PasswordBox" }),
      field("Account", { role: "AXSecureTextField" }),
      field("Account", { role: "password text" }),
    ]) {
      expect(isSecretField(target)).toBe(true);
      expect(mask.text("plain words", target)).toEqual({ masked: true });
    }
    expect(mask.text("other words", field("Account"), "secret")).toEqual({
      masked: true,
    });
    expect(isSecretField(field("Account"))).toBe(false);
    expect(isSecretField(null)).toBe(false);
  });

  it("removes a masked value from everything recorded after it", () => {
    const mask = new RecordingMask();
    expect(mask.text("Tr0ub4dor&3", field("Password")).masked).toBe(true);
    expect(mask.scrub("Welcome Tr0ub4dor&3 - Mail")).toBe(
      `Welcome ${REDACTED} - Mail`,
    );
    expect(mask.text("my Tr0ub4dor&3 again", field("Notes"))).toEqual({
      text: `my ${REDACTED} again`,
      masked: false,
    });
    // Short values are not searched for: they would blank ordinary words.
    mask.text("ab", field("Password"));
    expect(mask.scrub("tab")).toBe("tab");
  });

  it("forgets the oldest values past its limit, and keeps a value once", () => {
    const mask = new RecordingMask();
    for (let i = 0; i < 260; i++)
      mask.text(`secret-value-${1000 + i}`, field("Password"));
    mask.text("secret-value-1259", field("Password"));
    expect(mask.scrub("secret-value-1000")).toBe("secret-value-1000");
    expect(mask.scrub("secret-value-1259")).toBe(REDACTED);
  });
});

describe("elements", () => {
  it("masks labels as the engine does and never keeps a value", () => {
    const mask = new RecordingMask();
    // Built at run time so secret scanners do not flag these made-up values.
    const label = ["token", "=", "abcdef0123456789", "abcdef"].join("");
    const fakeKey = ["api_key=", "AKIA", "ABCDEFGHIJKLMNOP"].join("");
    const out = mask.match(
      field(label, {
        value: "s3cret",
        automationId: fakeKey,
        className: "Edit",
      }),
    );
    const { recording } = captureRecording([
      { type: "click", element: { role: "Edit", name: label } },
    ]);
    const step = recording.steps[0]!;
    expect(step.action === "click" && out.name === step.target.name).toBe(true);
    expect(out.name).toContain(REDACTED);
    expect(out.value).toBeUndefined();
    expect(out.automationId).toBe(redactCredentials(fakeKey));
    expect(out.automationId).not.toBe(fakeKey);
    expect(out.className).toBe("Edit");
    expect(out.bounds).toEqual({ x: 1, y: 2, w: 3, h: 4 });
  });

  it("keeps empty and missing names as they are", () => {
    const mask = new RecordingMask();
    expect(mask.label("Button", undefined)).toBeUndefined();
    expect(mask.label("Button", "  ")).toBe("");
    expect(mask.label("", "Save")).toBe("Save");
  });

  it("masks every text of a selector", () => {
    const mask = new RecordingMask();
    mask.text("Tr0ub4dor&3", field("Password"));
    const out = mask.match(
      field("Save", {
        selector: {
          by: "selector",
          platform: "uia",
          app: "notepad.exe",
          window: {
            title: "Tr0ub4dor&3 - Notepad",
            titleMatch: "exact",
            class: "Notepad",
            processName: "notepad",
          },
          path: [
            { role: "Window", name: "Tr0ub4dor&3 - Notepad" },
            {
              role: "Button",
              name: "Save",
              automationId: "1",
              className: "Button",
              index: 0,
              css: "#save",
            },
          ],
        },
      }),
    );
    expect(out.selector?.window?.title).toBe(`${REDACTED} - Notepad`);
    expect(out.selector?.window?.titleMatch).toBe("exact");
    expect(out.selector?.path[0]?.name).toBe(`${REDACTED} - Notepad`);
    expect(out.selector?.path[1]).toEqual({
      role: "Button",
      name: "Save",
      automationId: "1",
      className: "Button",
      index: 0,
      css: "#save",
    });
    expect(out.selector?.app).toBe("notepad.exe");
    const bare = mask.selector({
      by: "selector",
      platform: "css",
      path: [{ role: "button" }],
    });
    expect(bare).toEqual({
      by: "selector",
      platform: "css",
      path: [{ role: "button" }],
    });
  });
});
