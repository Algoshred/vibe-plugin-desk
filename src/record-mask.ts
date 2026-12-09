/**
 * Masking for the recorder and the picker (P2-04b; threat review DR10;
 * document 18 section 6): what a recorded event says about the screen is
 * masked here, on the machine, before it leaves.
 *
 * The rules are the UI engine's capture rules, not a second set: every typed
 * text and every element label goes through `captureRecording` from
 * `@burdenoff/ui-engine/capture`, the function Stewards teach mode and the
 * phase 1 recorder use. So
 *
 * - text typed into a password, one-time-code, card or similar field is never
 *   sent, nor is text that looks like a credential or a one-time code;
 * - credential-like fragments in an element's name are replaced;
 * - a value masked once is also removed from everything recorded after it in
 *   the same recording (window titles, names, later text), because the
 *   engine's patterns cannot recognise an arbitrary password by its shape.
 *
 * On top of the engine's rules, two desktop facts mark a field as secret:
 * the provider says so (UI Automation `IsPassword`, a secure text field), or
 * the element's role or class names one (`PasswordBox`, `AXSecureTextField`,
 * AT-SPI `password text`). An element's `value` is never recorded.
 */
import {
  captureRecording,
  REDACTED,
  redactCredentials,
} from "@burdenoff/ui-engine/capture";
import type {
  DeskMatch,
  DeskSelectorNode,
  DeskSelectorTarget,
} from "@vibecontrols/plugin-sdk/desk";

/** Roles and classes of password fields on the desktop platforms. */
const SECRET_ROLE = /password|secure\s*text/i;

/** Roles that represent editable text-entry controls (non-secret). */
const TEXT_ENTRY_ROLE =
  /^(?:ax)?(?:edit|text(?:\s*field|\s*area|\s*box)?|entry|document|combo\s*box|search\s*(?:box|field)|spin\s*button|input)$/i;

/** At most this many masked values are remembered per recording. */
const MAX_REMEMBERED = 256;

/** Masked values shorter than this are not searched for in later text. */
const MIN_REMEMBERED_LENGTH = 3;

function ownString(obj: object, key: string): string | undefined {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc !== undefined && "value" in desc && typeof desc.value === "string"
    ? desc.value
    : undefined;
}

function ownFiniteNumber(obj: object, key: string): number {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc !== undefined &&
    "value" in desc &&
    typeof desc.value === "number" &&
    Number.isFinite(desc.value)
    ? desc.value
    : 0;
}

/** Whether an element is a field whose content must never be recorded. */
export function isSecretField(match: DeskMatch | null | undefined): boolean {
  if (!match) return false;
  return (
    SECRET_ROLE.test(match.role) ||
    (match.className !== undefined && SECRET_ROLE.test(match.className))
  );
}

/** Whether an element is an editable non-secret text-entry control. */
export function isTextEntryField(match: DeskMatch | null | undefined): boolean {
  if (!match || isSecretField(match)) return false;
  return TEXT_ENTRY_ROLE.test(match.role.trim());
}

/** What the provider says about the field text was typed into. */
export type TypedField = "secret" | "plain" | "unknown";

/** What masking typed text decided. */
export interface MaskedText {
  /** The text that may be sent; absent when it was masked. */
  text?: string;
  masked: boolean;
}

/**
 * The masks of one recording: the engine's rules plus the values masked
 * earlier in it. Lives in memory only and is dropped when the recording ends.
 */
export class RecordingMask {
  private readonly remembered: string[] = [];

  constructor(
    private readonly externalScrubber?: { scrubText(text: string): string },
  ) {}

  /**
   * Every value masked so far is replaced, then credential-like fragments.
   * Text the engine already masked keeps its markers as they are: the
   * engine's patterns would otherwise mask a marker again.
   */
  scrub(text: string): string {
    const pre = this.externalScrubber
      ? this.externalScrubber.scrubText(text)
      : text;
    return this.forget(pre)
      .split(REDACTED)
      .map((part) => redactCredentials(part))
      .join(REDACTED);
  }

  /** Replace every value masked so far in this recording. */
  private forget(text: string): string {
    let out = text;
    for (const value of this.remembered) {
      if (out.includes(value)) out = out.split(value).join(REDACTED);
    }
    return out;
  }

  private remember(values: readonly string[]): void {
    for (const raw of values) {
      const value = raw.trim();
      if (value.length < MIN_REMEMBERED_LENGTH) continue;
      if (this.remembered.includes(value)) continue;
      this.remembered.push(value);
      if (this.remembered.length > MAX_REMEMBERED) this.remembered.shift();
    }
    // Longest first, so a value that contains another is replaced whole.
    this.remembered.sort((a, b) => b.length - a.length);
  }

  /** An element label through the engine's label rules; empty stays empty. */
  label(role: string, name: string | undefined): string | undefined {
    if (name === undefined) return undefined;
    const trimmed = name.trim();
    if (trimmed.length === 0) return trimmed;
    const scrubbed = this.externalScrubber
      ? this.externalScrubber.scrubText(trimmed)
      : trimmed;
    try {
      const { recording } = captureRecording([
        {
          type: "click",
          element: { role: role || "element", name: scrubbed },
        },
      ]);
      const step = recording.steps[0];
      if (step?.action === "click") {
        const forgotten = this.forget(step.target.name);
        if (!this.externalScrubber) return forgotten;
        return forgotten
          .split(REDACTED)
          .map((part) =>
            part.length > 0 ? this.externalScrubber!.scrubText(part) : part,
          )
          .join(REDACTED);
      }
    } catch {
      // The engine refused the label outright: send none of it.
    }
    return REDACTED;
  }

  /**
   * Typed text, masked with the engine's capture rules for a `type` step
   * into `target`. `field` is the provider's own word about the field in
   * focus: "secret" (a password field), "plain" (checked, not one), or
   * "unknown".
   *
   * The desktop rule is stricter than the web's in one way: text is sent
   * only when something tells what it was typed into, either a named
   * element or the provider's "plain". Without that, a password could reach
   * the recording just because the desk cannot see the field (DR10).
   */
  text(
    text: string,
    target: DeskMatch | null | undefined,
    field: TypedField = "unknown",
    extraRemember: readonly string[] = [],
  ): MaskedText {
    const secret = field === "secret" || isSecretField(target);
    const name = target?.name?.trim() || target?.automationId?.trim() || "";
    const known =
      field === "plain" ||
      (target !== null &&
        target !== undefined &&
        isTextEntryField(target) &&
        name.length > 0);
    const rememberMasked = () => {
      this.remember([text, ...extraRemember]);
    };
    try {
      const result = captureRecording([
        {
          type: "type",
          ...(target && name
            ? {
                element: {
                  role: target.role || "element",
                  name,
                  ...(secret ? { inputType: "password" } : {}),
                },
              }
            : {}),
          text,
        },
      ]);
      this.remember(result.capturedSecrets);
      const step = result.recording.steps[0];
      if (step?.action !== "type" || step.masked || step.text === undefined) {
        rememberMasked();
        return { masked: true };
      }
      if (secret || !known) {
        // The engine keeps text without a secret-looking field name; the
        // desktop knows better, or cannot tell.
        rememberMasked();
        return { masked: true };
      }
      return { text: this.scrub(step.text), masked: false };
    } catch {
      rememberMasked();
      return { masked: true };
    }
  }

  /** A matched element as it may leave the machine: labels masked, no value. */
  match(match: DeskMatch): DeskMatch {
    const name = this.label(match.role, match.name);
    const rawBounds = match.bounds;
    const out: DeskMatch = {
      ref: match.ref,
      role: this.scrub(match.role),
      enabled: match.enabled,
      visible: match.visible,
      bounds: {
        x: ownFiniteNumber(rawBounds, "x"),
        y: ownFiniteNumber(rawBounds, "y"),
        w: ownFiniteNumber(rawBounds, "w"),
        h: ownFiniteNumber(rawBounds, "h"),
      },
      ...(name !== undefined ? { name } : {}),
      ...(match.automationId !== undefined
        ? { automationId: this.scrub(match.automationId) }
        : {}),
      ...(match.className !== undefined
        ? { className: this.scrub(match.className) }
        : {}),
    };
    if (match.selector) out.selector = this.selector(match.selector);
    if (match.window && typeof match.window === "object") {
      const app = ownString(match.window, "app");
      const title = ownString(match.window, "title");
      const processName = ownString(match.window, "processName");
      const className = ownString(match.window, "className");
      out.window = {
        ...(app !== undefined ? { app: this.scrub(app) } : {}),
        ...(title !== undefined ? { title: this.scrub(title) } : {}),
        ...(processName !== undefined
          ? { processName: this.scrub(processName) }
          : {}),
        ...(className !== undefined
          ? { className: this.scrub(className) }
          : {}),
      };
    }
    return out;
  }

  /** A selector with every text in it masked. */
  selector(selector: DeskSelectorTarget): DeskSelectorTarget {
    const node = (n: DeskSelectorNode): DeskSelectorNode => {
      const name = this.label(n.role, n.name);
      return {
        role: this.scrub(n.role),
        ...(name !== undefined ? { name } : {}),
        ...(n.automationId !== undefined
          ? { automationId: this.scrub(n.automationId) }
          : {}),
        ...(n.className !== undefined
          ? { className: this.scrub(n.className) }
          : {}),
        ...(n.index !== undefined ? { index: n.index } : {}),
        ...(n.css !== undefined ? { css: this.scrub(n.css) } : {}),
      };
    };
    const window = selector.window;
    return {
      by: "selector",
      platform: selector.platform,
      path: selector.path.map(node),
      ...(selector.app !== undefined ? { app: this.scrub(selector.app) } : {}),
      ...(window
        ? {
            window: {
              ...(window.title !== undefined
                ? { title: this.scrub(window.title) }
                : {}),
              ...(window.titleMatch !== undefined
                ? { titleMatch: window.titleMatch }
                : {}),
              ...(window.class !== undefined
                ? { class: this.scrub(window.class) }
                : {}),
              ...(window.processName !== undefined
                ? { processName: this.scrub(window.processName) }
                : {}),
            },
          }
        : {}),
    };
  }
}
