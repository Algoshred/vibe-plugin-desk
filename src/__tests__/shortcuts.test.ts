/**
 * System shortcuts a Steward may not press on a person's own machine
 * (BOFF-18641): the denylist per platform, and the refusal through the
 * desk meta's own-machine path.
 */
import { afterAll, afterEach, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";

import type { DeskAction } from "@vibecontrols/plugin-sdk/desk";

import { ConsentStore } from "../consent.js";
import { DESK_CONFIG, DeskManager } from "../manager.js";
import { DeskRemote } from "../remote.js";
import { DeskSafety, SESSION_FILE } from "../safety.js";
import {
  firstSystemShortcut,
  parseCombo,
  printableCombo,
  shortcutPlatform,
  systemShortcut,
} from "../shortcuts.js";
import { fakeBackend, fakeHost, tempDir } from "./helpers.js";

describe("parseCombo", () => {
  it("reads every modifier spelling, in any order, the last key too", () => {
    expect(parseCombo("Control+Alt+t")).toEqual({
      ctrl: true,
      alt: true,
      shift: false,
      super: false,
      main: "t",
    });
    expect(parseCombo("Alt+Control+T")).toMatchObject({
      ctrl: true,
      alt: true,
    });
    expect(parseCombo("Super")).toMatchObject({ super: true, main: "super" });
    expect(parseCombo("cmd+space")).toMatchObject({
      super: true,
      main: "space",
    });
    expect(parseCombo("Option+Shift+x")).toMatchObject({
      alt: true,
      shift: true,
    });
    expect(parseCombo("Control++")).toMatchObject({ ctrl: true, main: "+" });
    expect(parseCombo("+")).toMatchObject({ main: "+" });
    expect(parseCombo("++")).toMatchObject({ main: "+" });
  });
});

describe("Linux (X11) shortcuts", () => {
  const refused = [
    "Super",
    "Super_L",
    "Super+t",
    "Meta+e",
    "Hyper_L+a",
    "Win+r",
    "Control+Super+Left",
    "Control+Alt+t",
    "Control+Alt+Delete",
    "Control+Alt+F2",
    "Control+Alt+Left",
    "Alt+Tab",
    "Alt+Shift+Tab",
    "Alt+Escape",
    "Alt+`",
    "Alt+grave",
    "Control+Escape",
    "Control+Shift+Escape",
    "Control+Escape+a",
    "Alt+Tab+x",
    "Alt+ISO_Left_Tab",
    "Alt+\t",
    "Alt+F1",
    "Alt+F2",
    "Alt+F3",
    "Print",
    "Alt+Print",
    "XF86Terminal",
    "XF86WWW",
    "LaunchApp1",
    "BrowserHome",
    "LaunchMail",
    "AudioVolumeUp",
  ];
  const allowed = [
    "Enter",
    "a",
    "Control+c",
    "Control+Shift+t",
    "Control+Tab",
    "Alt+F4",
    "Alt+F",
    "Shift+Tab",
    "Escape",
    "F5",
    "Control+Alt",
    "ContextMenu",
    "+",
  ];
  for (const combo of refused) {
    it(`refuses ${combo}`, () => {
      expect(systemShortcut(combo, "linux")).not.toBeNull();
    });
  }
  for (const combo of allowed) {
    it(`allows ${combo}`, () => {
      expect(systemShortcut(combo, "linux")).toBeNull();
    });
  }
});

describe("Windows shortcuts", () => {
  const refused = [
    "Win",
    "Meta+r",
    "Win+e",
    "Super+d",
    "Control+Win+Right",
    "Alt+Tab",
    "Control+Alt+Tab",
    "Control+Escape",
    "Control+Shift+Escape",
    "Control+Escape+a",
    "Control+Alt+Delete",
    "Control+Alt+n",
    "PrintScreen",
    "LaunchApp2",
  ];
  const allowed = [
    "Control+c",
    "Alt+F4",
    "Alt+Space",
    "Alt+`",
    "Control+Shift+n",
    "Alt+F2",
    "F11",
    "Tab",
  ];
  for (const combo of refused) {
    it(`refuses ${combo}`, () => {
      expect(systemShortcut(combo, "windows")).not.toBeNull();
    });
  }
  for (const combo of allowed) {
    it(`allows ${combo}`, () => {
      expect(systemShortcut(combo, "windows")).toBeNull();
    });
  }
  it("names the Windows key", () => {
    expect(systemShortcut("Win+r", "windows")).toBe("a Windows key shortcut");
    expect(systemShortcut("Super+t", "linux")).toBe("a Super key shortcut");
  });
});

describe("macOS shortcuts", () => {
  const refused = [
    "Meta+Space",
    "Cmd+Space",
    "Control+Space",
    "Cmd+Alt+Space",
    "Control+Cmd+Space",
    "Cmd+Tab",
    "Cmd+Shift+Tab",
    "Cmd+Option+Escape",
    "Cmd+Shift+3",
    "Cmd+Shift+5",
    "Control+Cmd+q",
    "Cmd+Shift+q",
    "Cmd+Option+d",
    "Control+Up",
    "Control+ArrowLeft",
    "Control+F2",
    "Control+F3",
    "F3",
    "F4",
    "F11",
    "Cmd+F5",
    "Cmd+Option+F5",
    "Fn",
    "Globe",
    "Print",
  ];
  const allowed = [
    "Cmd+c",
    "Meta+v",
    "Cmd+s",
    "Cmd+w",
    "Cmd+q",
    "Cmd+`",
    "Cmd+Shift+t",
    "Cmd+Alt+i",
    "Control+Alt+t",
    "Alt+Tab",
    "Control+Tab",
    "Control+F9",
    "Shift+F3",
    "Alt+F11",
    "Space",
    "Enter",
    "Cmd",
  ];
  for (const combo of refused) {
    it(`refuses ${combo}`, () => {
      expect(systemShortcut(combo, "macos")).not.toBeNull();
    });
  }
  for (const combo of allowed) {
    it(`allows ${combo}`, () => {
      expect(systemShortcut(combo, "macos")).toBeNull();
    });
  }
});

describe("shortcutPlatform and firstSystemShortcut", () => {
  it("maps provider kinds, and falls back to the host platform", () => {
    expect(shortcutPlatform("x11")).toBe("linux");
    expect(shortcutPlatform("linux")).toBe("linux");
    expect(shortcutPlatform("windows")).toBe("windows");
    expect(shortcutPlatform("macos")).toBe("macos");
    expect(shortcutPlatform(undefined, "win32")).toBe("windows");
    expect(shortcutPlatform("other", "darwin")).toBe("macos");
    expect(shortcutPlatform(undefined, "linux")).toBe("linux");
  });

  it("reads the macOS key array as one chord, as the macOS helper does", () => {
    expect(firstSystemShortcut(["cmd", "space"], "macos")).toEqual({
      combo: "cmd space",
      reason: "a macOS system shortcut",
    });
    expect(firstSystemShortcut(["Meta", "Tab"], "macos")).not.toBeNull();
    expect(firstSystemShortcut(["ctrl", "up"], "macos")).not.toBeNull();
    expect(firstSystemShortcut(["cmd", "shift", "5"], "macos")).not.toBeNull();
    expect(firstSystemShortcut(["cmd", "c"], "macos")).toBeNull();
    expect(firstSystemShortcut(["cmd", "shift", "t"], "macos")).toBeNull();
    // Elsewhere each entry is its own combination.
    expect(firstSystemShortcut(["Alt", "Tab"], "windows")).toBeNull();
  });

  it("shows control characters of a combination as ?", () => {
    expect(printableCombo("Super+\n[ok]\u001b[2K\u202e")).toBe(
      "Super+?[ok]?[2K?",
    );
    expect(printableCombo("Control+é")).toBe("Control+é");
  });

  it("finds the first system combination in a sequence", () => {
    expect(firstSystemShortcut(["a", "Enter"], "linux")).toBeNull();
    expect(firstSystemShortcut(["a", "Super+t", "Alt+Tab"], "linux")).toEqual({
      combo: "Super+t",
      reason: "a Super key shortcut",
    });
  });
});

const dirs: string[] = [];
const running: DeskSafety[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});
afterEach(() => {
  for (const s of running.splice(0)) s.stop();
});

const STEWARD = {
  id: "stw-1",
  name: "Ada",
  grantId: "grant-1",
  grantVersion: "1",
  apps: ["Mousepad"],
};

async function setup(kind: string) {
  const dataDir = tempDir();
  dirs.push(dataDir);
  const h = fakeHost({ [DESK_CONFIG.remoteControl]: "on" });
  const fake = fakeBackend(kind);
  const backend = Object.assign(fake.backend, {
    activeApp: async () => ({ name: "Mousepad" }),
    enforcesAppScope: true,
  });
  h.host.serviceRegistry?.registerProvider?.("desk", backend, `desk-${kind}`);
  const manager = new DeskManager({ dataDir });
  await manager.init(h.host);
  const store = new ConsentStore(dataDir);
  const safety = new DeskSafety({
    store,
    manager,
    sessionFile: join(dataDir, SESSION_FILE),
    pollMs: 20,
  });
  safety.start(h.host);
  running.push(safety);
  const remote = new DeskRemote(manager, safety);
  let n = 0;
  const act = (action: DeskAction) =>
    remote.act(
      {
        steward: STEWARD,
        deskId: "desk-1",
        fencingToken: "1",
        idempotencyKey: `k${++n}`,
        timeoutMs: 5000,
        action,
      },
      { signal: new AbortController().signal },
    );
  await act({ type: "screenshot" });
  safety.approve(STEWARD.id);
  return { ...h, fake, act };
}

describe("the desk meta refuses system shortcuts on own-machine desks", () => {
  it("refuses and audits Super+t on an X11 desk, and runs app-local keys", async () => {
    const t = await setup("x11");
    const before = t.fake.calls.length;
    const result = await t.act({ type: "key", keys: ["Enter", "Super+t"] });
    expect(result).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    expect((result as { error: { message: string } }).error.message).toContain(
      "key combination 'Super+t' is a Super key shortcut",
    );
    expect(t.fake.calls.length).toBe(before);
    expect(
      t.audit.find((a) => a.event === "desk.key.refused")?.payload,
    ).toEqual({
      stewardId: "stw-1",
      provider: "desk-x11",
      action: "key",
      combo: "Super+t",
    });
    expect(await t.act({ type: "key", keys: ["Control+s"] })).toMatchObject({
      ok: true,
    });
  });

  it("refuses Win+r on a Windows desk and Cmd+Space on a macOS desk", async () => {
    const win = await setup("windows");
    expect(await win.act({ type: "key", keys: ["Win+r"] })).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    const mac = await setup("macos");
    expect(await mac.act({ type: "key", keys: ["Cmd+Space"] })).toMatchObject({
      ok: false,
      error: { code: "LOCAL_CONSENT_OFF" },
    });
    // The macOS helper's own format: the array is one chord.
    expect(
      await mac.act({ type: "key", keys: ["cmd", "space"] }),
    ).toMatchObject({ ok: false, error: { code: "LOCAL_CONSENT_OFF" } });
    // Cmd is the ordinary app modifier on macOS.
    expect(await mac.act({ type: "key", keys: ["Cmd+s"] })).toMatchObject({
      ok: true,
    });
  });

  it("logs and audits a refused combination without control characters", async () => {
    const t = await setup("x11");
    await t.act({ type: "key", keys: ["Super+\nforged"] });
    const payload = t.audit.find((a) => a.event === "desk.key.refused")
      ?.payload as { combo: string };
    expect(payload.combo).toBe("Super+?forged");
  });

  it("leaves the managed browser desk alone: its URL policy applies there", async () => {
    const t = await setup("browser");
    expect(await t.act({ type: "key", keys: ["Control+Alt+t"] })).toMatchObject(
      { ok: true },
    );
    expect(t.audit.some((a) => a.event === "desk.key.refused")).toBe(false);
  });
});
