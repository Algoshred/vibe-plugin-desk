/**
 * System shortcuts a Steward may not press on a person's own machine
 * (BOFF-18641).
 *
 * The app allow list checks the app in front before a `key` action, but some
 * key combinations never reach that app: the operating system or the window
 * manager handles them first. Super+T, Ctrl+Alt+T, Win+R, Cmd+Space or
 * Alt+Tab can open or switch to an app outside the approved list with one
 * action. This module names those combinations per platform so the desk meta
 * (and each provider that holds an app scope) refuses them.
 *
 * The rule per platform:
 *
 * - Linux (X11) and Windows: every combination that holds or taps the
 *   Super / Win / Meta / Hyper key, since desktops bind that key to
 *   launchers, app switching and window management.
 * - macOS: Cmd is the ordinary app modifier (Cmd+C, Cmd+S), so only the
 *   known system chords are refused: Spotlight, the app switcher, Force
 *   Quit, the screenshot tools, Mission Control, keyboard access to the Dock
 *   and menu bar, log out and lock.
 * - Linux and Windows also: Ctrl+Alt with any other key (terminal
 *   launchers, virtual terminal switches, Windows shortcut-key hotkeys), the
 *   app and window switchers (Alt+Tab, Alt+Esc, Ctrl+Esc, Ctrl+Shift+Esc),
 *   and on Linux the launcher chords Alt+F1, Alt+F2 and Alt+F3. On macOS,
 *   Ctrl+Option chords belong to the app in front (or to VoiceOver, which
 *   the person turns on) and are not refused.
 * - Everywhere: Print Screen (it opens a screenshot app on Windows 11 and
 *   Xfce), and launcher, browser, media and power keys (XF86*, LaunchApp1,
 *   BrowserHome, Fn/Globe …).
 *
 * Residual risk, recorded in spec 13 section 3.1: shortcuts a person binds
 * themselves (a custom window-manager binding, a third-party launcher, a
 * Windows shortcut-key hotkey on Ctrl+Shift) cannot be listed. The meta
 * checks the app in front again before the next action, so such a shortcut
 * reaches at most its own side effect.
 */

export type ShortcutPlatform = "linux" | "windows" | "macos";

/** A key combination split into its modifiers and its last key. */
export interface ParsedCombo {
  ctrl: boolean;
  alt: boolean;
  shift: boolean;
  /** Super, Win, Meta, Hyper or Cmd, held or tapped. */
  super: boolean;
  /** The last key, lower case, with a modifier's side suffix removed. */
  main: string;
}

const CTRL = new Set([
  "control",
  "ctrl",
  "controlleft",
  "controlright",
  "control_l",
  "control_r",
  "lcontrol",
  "rcontrol",
  "lctrl",
  "rctrl",
]);
const ALT = new Set([
  "alt",
  "altleft",
  "altright",
  "alt_l",
  "alt_r",
  "lalt",
  "ralt",
  "option",
  "opt",
  "optionleft",
  "optionright",
  "lmenu",
  "rmenu",
]);
const SHIFT = new Set([
  "shift",
  "shiftleft",
  "shiftright",
  "shift_l",
  "shift_r",
  "lshift",
  "rshift",
]);
const SUPER = new Set([
  "meta",
  "metaleft",
  "metaright",
  "meta_l",
  "meta_r",
  "super",
  "superleft",
  "superright",
  "super_l",
  "super_r",
  "hyper",
  "hyper_l",
  "hyper_r",
  "win",
  "windows",
  "lwin",
  "rwin",
  "winleft",
  "winright",
  "os",
  "osleft",
  "osright",
  "cmd",
  "command",
  "cmdleft",
  "cmdright",
  "commandleft",
  "commandright",
]);

/** `Control+Shift+a` -> [Control, Shift, a]; a literal `+` key is kept. */
function splitCombo(combo: string): string[] {
  if (combo === "+") return ["+"];
  if (combo.endsWith("++")) {
    const head = combo.slice(0, -2);
    return [...(head ? head.split("+") : []), "+"];
  }
  return combo.split("+");
}

/**
 * Spellings the providers accept for the same key, mapped to one name. A
 * literal tab character is Tab, so it is kept before trimming.
 */
const KEY_SPELLINGS: Readonly<Record<string, string>> = {
  "\t": "tab",
  iso_left_tab: "tab",
  kp_tab: "tab",
  kp_space: "space",
};

const norm = (part: string) => {
  const lower = part.toLowerCase();
  const key = KEY_SPELLINGS[lower] ?? lower.trim();
  return KEY_SPELLINGS[key] ?? key;
};

/**
 * `value` with control and invisible formatting characters shown as `?`, so
 * a refused combination cannot forge a log line or a terminal screen.
 */
export function printableCombo(value: string): string {
  return [...value]
    .map((ch) => {
      const c = ch.codePointAt(0) ?? 0;
      const unsafe =
        c < 0x20 ||
        (c >= 0x7f && c <= 0x9f) ||
        (c >= 0x200b && c <= 0x200f) ||
        (c >= 0x2028 && c <= 0x202e) ||
        (c >= 0x2060 && c <= 0x2069) ||
        c === 0xfeff;
      return unsafe ? "?" : ch;
    })
    .join("");
}

/** The chord made by holding `held` and pressing `main`. */
function chord(held: readonly string[], main: string): ParsedCombo {
  const parsed: ParsedCombo = {
    ctrl: false,
    alt: false,
    shift: false,
    super: false,
    main,
  };
  // The pressed key counts too: tapping Super on its own opens the
  // launcher, and `Alt+Control` is the same chord as `Control+Alt`.
  for (const part of [...held, main]) {
    if (CTRL.has(part)) parsed.ctrl = true;
    else if (ALT.has(part)) parsed.alt = true;
    else if (SHIFT.has(part)) parsed.shift = true;
    else if (SUPER.has(part)) parsed.super = true;
  }
  return parsed;
}

/** Parse a Playwright-style combination such as `Control+Alt+t`. */
export function parseCombo(combo: string): ParsedCombo {
  const parts = splitCombo(combo).map(norm);
  return chord(parts.slice(0, -1), parts.at(-1) ?? "");
}

const isModifier = (name: string) =>
  CTRL.has(name) || ALT.has(name) || SHIFT.has(name) || SUPER.has(name);

/** Launcher, browser, mail, media and power keys: never app-local. */
const LAUNCHER_KEY =
  /^(xf86|launch|browser|mail|media|audio|volume|power|sleep|wake|eject|search$|calculator$|mycomputer$|explorer$|globe$|fn$)/;

const PRINT_KEYS = new Set(["print", "printscreen", "sys_req", "sysreq"]);

const ESCAPE_KEYS = new Set(["escape", "esc"]);
/** The key above Tab, in the spellings the desks accept. */
const GRAVE_KEYS = new Set(["`", "grave", "backquote", "dead_grave"]);

const FUNCTION_KEY = /^f([1-9]|1[0-9]|2[0-4])$/;

const ARROW_KEYS = new Set([
  "up",
  "down",
  "left",
  "right",
  "arrowup",
  "arrowdown",
  "arrowleft",
  "arrowright",
]);

/** macOS chords the system handles before the app in front. */
function macosShortcut(c: ParsedCombo): boolean {
  const { ctrl, alt, shift, main } = c;
  const cmd = c.super;
  // Spotlight, Finder search, input sources, the emoji and symbols panel.
  if (main === "space" || main === " ") return cmd || ctrl;
  // The app switcher. Cmd+` cycles the front app's own windows and stays.
  if (cmd && main === "tab") return true;
  // Force Quit.
  if (cmd && alt && ESCAPE_KEYS.has(main)) return true;
  // Screenshot tools (Cmd+Shift+5 opens the Screenshot app).
  if (cmd && shift && ["3", "4", "5", "6"].includes(main)) return true;
  // Lock the screen, log out.
  if (cmd && ctrl && main === "q") return true;
  if (cmd && shift && main === "q") return true;
  // Show or hide the Dock.
  if (cmd && alt && main === "d") return true;
  // Mission Control, App Exposé and Spaces.
  if (ctrl && ARROW_KEYS.has(main)) return true;
  // Keyboard access to the menu bar, Dock, windows, toolbar and status
  // menus (Ctrl+F1 to Ctrl+F8), from where Return opens any app.
  const fn = FUNCTION_KEY.exec(main);
  if (fn && ctrl && Number(fn[1]) <= 8) return true;
  // Mission Control, Launchpad and Show Desktop on the function keys, and
  // VoiceOver and the accessibility panel (Cmd+F5, Cmd+Option+F5).
  // Shift+F3 and the like stay with the app.
  if (["f3", "f4", "f11"].includes(main) && !shift && !alt && !ctrl) {
    return true;
  }
  if (cmd && main === "f5") return true;
  return false;
}

/** The reason the system handles chord `c` on `platform`, or null. */
function chordReason(
  c: ParsedCombo,
  platform: ShortcutPlatform,
): string | null {
  const main = c.main;
  if (LAUNCHER_KEY.test(main)) return "a launcher or system key";
  if (PRINT_KEYS.has(main)) return "the screenshot key";
  if (platform === "macos") {
    return macosShortcut(c) ? "a macOS system shortcut" : null;
  }
  if (c.super) {
    return platform === "windows"
      ? "a Windows key shortcut"
      : "a Super key shortcut";
  }
  if (c.ctrl && c.alt && !isModifier(main)) {
    return "a Ctrl+Alt shortcut";
  }
  if (c.alt && !c.ctrl && (main === "tab" || ESCAPE_KEYS.has(main))) {
    return "the window switcher";
  }
  if (c.ctrl && ESCAPE_KEYS.has(main)) {
    return c.shift ? "the task manager shortcut" : "the start menu shortcut";
  }
  if (platform === "linux" && c.alt && !c.ctrl) {
    // GNOME switches between the front app's windows on Alt+`.
    if (GRAVE_KEYS.has(main)) return "the window switcher";
    // Xfce and GNOME open the app menu, the run dialog and the app finder.
    if (main === "f1" || main === "f2" || main === "f3") {
      return "a launcher shortcut";
    }
  }
  return null;
}

/**
 * If the operating system or window manager handles `combo` on `platform`
 * instead of the app in front, a short reason; otherwise null.
 *
 * The X11 and Windows desks hold every key of a combination but the last
 * down, in order, and then press the last. A shortcut fires on the key-down
 * that completes it, so every prefix is a chord of its own: `Control+Escape+a`
 * opens the start menu before `a` is pressed.
 */
export function systemShortcut(
  combo: string,
  platform: ShortcutPlatform,
): string | null {
  const parts = splitCombo(combo).map(norm);
  for (let i = 0; i < parts.length; i++) {
    const reason = chordReason(chord(parts.slice(0, i), parts[i]!), platform);
    if (reason) return reason;
  }
  return null;
}

/** The platform whose shortcuts apply to a desk provider of `kind`. */
export function shortcutPlatform(
  kind: string | undefined,
  host: NodeJS.Platform = process.platform,
): ShortcutPlatform {
  switch (kind) {
    case "x11":
    case "linux":
      return "linux";
    case "windows":
      return "windows";
    case "macos":
      return "macos";
    default:
      return host === "win32"
        ? "windows"
        : host === "darwin"
          ? "macos"
          : "linux";
  }
}

/**
 * The first combination of a `key` action that the system handles, with
 * its reason, or null when every combination stays with the app in front.
 *
 * The macOS desk reads the whole `keys` array as one chord: it holds every
 * modifier in the array and presses every other key with all of them
 * (`["cmd", "space"]` is Cmd+Space). So on macOS each key is also checked
 * with every modifier the array names.
 */
export function firstSystemShortcut(
  keys: readonly string[],
  platform: ShortcutPlatform,
): { combo: string; reason: string } | null {
  for (const combo of keys) {
    const reason = systemShortcut(combo, platform);
    if (reason) return { combo, reason };
  }
  if (platform === "macos" && keys.length > 1) {
    const parts = keys.flatMap((k) => splitCombo(k).map(norm));
    const held = parts.filter(isModifier);
    for (const main of parts) {
      const reason = chordReason(chord(held, main), platform);
      if (reason) return { combo: keys.join(" "), reason };
    }
  }
  return null;
}
