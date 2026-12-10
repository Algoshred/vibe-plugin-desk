/**
 * On-machine credential retrieval adapters (RPA plan package P5-09b,
 * BOFF-16845; contracts/README.md §44.4 & §52.2; threat review document 28
 * OV1–OV6).
 *
 * Supported local vault kinds (matching `wspace-integrations-svc` P5-09a):
 * - `hashicorp_vault_agent`: direct no-proxy HTTP(S) GET to local Vault Agent
 *   ONLY (loopback `127.0.0.1`, `[::1]`, or loopback-verified `localhost`),
 *   pinned to the validated loopback IP, no redirects, no token sent by the
 *   desk, KV-only mounts (refuses `auth/*`, `sys/*`, `identity/*`, etc.),
 *   bounded streaming response size, KV v1/v2 `path` + `field`.
 * - `cyberark_cp`: `execFile` with `shell: false` and minimal child env
 *   invoking a machine-owner-configured, platform-native, non-symlink,
 *   allowlisted `CLIPasswordSDK` binary with a strict argument array and
 *   validated `AppID`/`Safe`/`Folder`/`Object` fields, bounded stdout.
 * - `conjur`: local Conjur identity / loopback or CA-verified Conjur endpoint
 *   over direct no-proxy, DNS-pinned HTTP(S), non-symlink/non-FIFO bounded
 *   file reads, exact origin-bound `.netrc` stanza, short-lived authn token
 *   zeroed immediately in `finally`, no redirects, strict `path` + `field`.
 * - `windows_credential_manager`: Windows `CredReadW` (`CRED_TYPE_GENERIC`
 *   only) via verified full-path `powershell.exe` C# P/Invoke (or injected
 *   native helper) with target passed over stdin (never argv), minimal child
 *   env, strict target prefix validation, clean `UNSUPPORTED_PLATFORM` failure
 *   on non-Windows.
 *
 * Security invariants:
 * - Zero shell execution (`shell: false` everywhere).
 * - Zero ambient proxy inheritance (direct `node:http`/`node:https` sockets).
 * - Zero control-plane fallback: local failures return `LOCAL_VAULT_UNAVAILABLE`
 *   or `LOCAL_VAULT_REF_NOT_ALLOWED` and never call `desk.secret.redeem`.
 * - Fail-closed machine-owner allow-list (`desk.local-vault.allow`): explicit
 *   `<kind>:<prefix>` required, adapter-canonical matching, optional destination
 *   pinning (`|origin=...` / `|app=...`).
 * - Mutable `Uint8Array` secret buffers and intermediate raw response/stdout/
 *   file buffers are zeroed (`fill(0)`) in `finally` blocks.
 */
import { execFile as nodeExecFile } from "node:child_process";
import { lookup as dnsLookup } from "node:dns/promises";
import { constants as fsConstants, lstatSync } from "node:fs";
import { open as fsOpen } from "node:fs/promises";
import * as http from "node:http";
import * as https from "node:https";
import { isIPv4, isIPv6 } from "node:net";
import {
  basename,
  dirname,
  isAbsolute,
  resolve as resolvePath,
} from "node:path";

/** Maximum decoded secret byte length accepted from a local vault (16 KiB). */
export const MAX_LOCAL_SECRET_BYTES = 16 * 1024;

function zeroBuffer(buffer: Uint8Array | null | undefined): void {
  if (!buffer) return;
  buffer.fill(0);
}

/** Vault kinds supported for on-machine retrieval (parity with P5-09a). */
export const MACHINE_VAULT_KINDS = [
  "hashicorp_vault_agent",
  "cyberark_cp",
  "conjur",
  "windows_credential_manager",
] as const;

export type MachineVaultKind = (typeof MACHINE_VAULT_KINDS)[number];

/** `$defs/machineVaultRef` of the RPA phase 5 contract. Holds no secret. */
export interface MachineVaultRef {
  kind: MachineVaultKind;
  path: string;
  field?: string;
}

/** Optional destination context verified against owner-pinned allow-list rules. */
export interface LocalVaultDestination {
  /** Browser page origin (e.g. `https://erp.example.com`). */
  origin?: string;
  /** Desktop target application / process name (e.g. `notepad.exe`). */
  app?: string;
  processName?: string;
}

/** Local vault error codes (contract §50 & §52.2). */
export type LocalVaultErrorCode =
  "LOCAL_VAULT_UNAVAILABLE" | "LOCAL_VAULT_REF_NOT_ALLOWED";

/** Structured reason codes for local vault failures. */
export type LocalVaultFailureReason =
  | "invalid_ref"
  | "ref_not_allowed"
  | "destination_not_allowed"
  | "vault_kind_not_enabled"
  | "UNSUPPORTED_PLATFORM"
  | "invalid_endpoint"
  | "invalid_binary"
  | "invalid_query"
  | "invalid_identity"
  | "redirect_refused"
  | "request_failed"
  | "timeout"
  | "aborted"
  | "response_too_large"
  | "malformed_response"
  | "field_not_found"
  | "empty_secret"
  | "secret_too_large";

/** Result of resolving a `MachineVaultRef` locally on this machine. */
export type LocalVaultResolveResult =
  | {
      ok: true;
      /** Mutable UTF-8 secret bytes. Caller MUST call `zero()` in `finally`. */
      bytes: Uint8Array;
      /** Immediately zeroes `bytes`. */
      zero: () => void;
    }
  | {
      ok: false;
      code: LocalVaultErrorCode;
      reason: LocalVaultFailureReason;
      message: string;
    };

/** Machine-owner-only local vault configuration keys (`vibe config --set`). */
export const LOCAL_VAULT_CONFIG = {
  /** Comma- or newline-separated allow-list of `<kind>:<prefix>[|origin=...][|app=...]`. */
  allow: "desk.local-vault.allow",
  /** Loopback Vault Agent address (overrides `VAULT_AGENT_ADDR`). */
  vaultAgentAddr: "desk.local-vault.vault-agent-addr",
  /** Machine-owner-configured absolute path to `CLIPasswordSDK`. */
  cyberarkCliPath: "desk.local-vault.cyberark-cli-path",
  /** Conjur appliance/agent URL (overrides `CONJUR_APPLIANCE_URL`). */
  conjurUrl: "desk.local-vault.conjur-url",
  /** Conjur account name (overrides `CONJUR_ACCOUNT`). */
  conjurAccount: "desk.local-vault.conjur-account",
  /** Conjur `.netrc` / identity file path (overrides `CONJUR_NETRC_PATH`). */
  conjurIdentityFile: "desk.local-vault.conjur-identity-file",
  /** Short-lived Conjur authn token file path (overrides `CONJUR_AUTHN_TOKEN_FILE`). */
  conjurTokenFile: "desk.local-vault.conjur-token-file",
  /** PEM CA bundle path for a non-loopback HTTPS Conjur endpoint (overrides `CONJUR_CERT_FILE`). */
  conjurCaFile: "desk.local-vault.conjur-ca",
  /** Optional dedicated Windows Credential Manager target prefix (OV5). */
  windowsTargetPrefix: "desk.local-vault.windows-prefix",
} as const;

export const MAX_VAULT_PATH = 512;
export const MAX_VAULT_FIELD = 128;
/** Maximum bytes accepted from a local vault HTTP response or CLI stdout (256 KiB). */
export const MAX_VAULT_RESPONSE_BYTES = 256 * 1024;
/** Maximum bytes read from a local identity, token, or CA file (64 KiB). */
export const MAX_VAULT_FILE_BYTES = 64 * 1024;
/** Default per-request local vault timeout (10 s). */
export const DEFAULT_VAULT_TIMEOUT_MS = 10_000;
/** Default loopback HashiCorp Vault Agent address. */
export const DEFAULT_VAULT_AGENT_ADDR = "http://127.0.0.1:8200";

const MACHINE_VAULT_KIND_SET: ReadonlySet<string> = new Set(
  MACHINE_VAULT_KINDS,
);
const MACHINE_VAULT_REF_KEYS: ReadonlySet<string> = new Set([
  "kind",
  "path",
  "field",
]);
const FORBIDDEN_FIELD_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

/**
 * Reserved Vault non-KV mounts/endpoints refused on Vault Agent reads (P5-05):
 * prevents reading Vault Agent's own auto-auth token (`auth/token/lookup-self`)
 * or control/dynamic-secret mounts (`sys/*`, `identity/*`, etc.).
 */
const FORBIDDEN_VAULT_AGENT_MOUNTS: ReadonlySet<string> = new Set([
  "auth",
  "sys",
  "identity",
  "cubbyhole",
  "pki",
  "transit",
  "aws",
  "gcp",
  "azure",
  "database",
  "ssh",
  "totp",
  "consul",
  "nomad",
  "terraform",
  "rabbitmq",
  "kmip",
]);

/** `$defs/machineVaultRef` path pattern: strict chars, no leading `-`, no `..`, no `//`. */
const MACHINE_VAULT_PATH_RE =
  /^(?!-)(?!.*(^|\/)\.\.(\/|$))(?!.*\/\/)[A-Za-z0-9_./:@=;+-]+$/;
/** `;` and `=` are permitted ONLY for `cyberark_cp` (OV3). */
const MACHINE_VAULT_PATH_NO_SEMI_EQ_RE = /^[^;=]+$/;
/** `$defs/machineVaultRef` field pattern: strict chars, no leading `-`. */
const MACHINE_VAULT_FIELD_RE = /^(?!-)[A-Za-z0-9_.-]+$/;

/** Strict character set for CyberArk AppID, Safe, Folder, and Object values (OV3). */
const CYBERARK_VALUE_RE = /^(?!-)[A-Za-z0-9_.@:+-]{1,128}$/;
const CYBERARK_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "AppID",
  "Safe",
  "Folder",
  "Object",
]);

/** Allowed basenames for the CyberArk CLI binary (never a shell or script). */
const CYBERARK_ALLOWED_BASENAMES: ReadonlySet<string> = new Set([
  "clipasswordsdk",
  "clipasswordsdk.exe",
]);

/** Raw authority regex to reject obfuscated IPv4 encodings (octal/hex/decimal/shorthand). */
const RAW_AUTHORITY_HOST_RE = /^https?:\/\/(\[[^\]]+\]|[^/:?#]+)/i;
const DOTTED_DECIMAL_IPV4_RE =
  /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const METADATA_HOSTS: ReadonlySet<string> = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "fd00:ec2::254",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

/** Custom `execFile` runner signature for testing or native invocation. */
export type ExecFileRunner = (
  file: string,
  args: readonly string[],
  options: {
    shell: false;
    timeoutMs: number;
    maxBuffer: number;
    signal?: AbortSignal;
    stdin?: string;
    env?: Readonly<Record<string, string>>;
    cwd?: string;
  },
) => Promise<{ stdout: Uint8Array; stderr: Uint8Array }>;

/** Custom `fetch` signature (supports TLS CA + pinned address for direct transport). */
export type LocalVaultFetch = (
  url: string,
  init: RequestInit & {
    tls?: { ca?: string };
    pinnedIp?: string;
    pinnedFamily?: 4 | 6;
  },
) => Promise<Response>;

/** Custom DNS lookup signature returning resolved IP strings for a hostname. */
export type HostLookup = (hostname: string) => Promise<readonly string[]>;

/** Custom file reader returning bounded bytes (used for Conjur identity/token/CA). */
export type BoundedFileReader = (
  filePath: string,
  maxBytes: number,
  signal?: AbortSignal,
) => Promise<Uint8Array>;

/** Custom file existence / trusted regular-file check (used for capability & binary checks). */
export type FileStatChecker = (filePath: string) => boolean;

/** Optional direct native Windows `CredReadW` hook (for tests or native addon). */
export type WindowsCredReadFn = (
  target: string,
  signal: AbortSignal,
) => Promise<{ username?: string; passwordBytes: Uint8Array } | null>;

/** Machine-owner local vault configuration (from local config / env / options). */
export interface LocalVaultConfig {
  /** Machine owner's allow-list of `<kind>:<prefix>[|origin=...][|app=...]` rules (`desk.local-vault.allow`). */
  allowPrefixes?: readonly string[];
  /** Loopback HashiCorp Vault Agent URL (`VAULT_AGENT_ADDR`). */
  vaultAgentAddr?: string;
  /** Machine-owner-configured absolute path to CyberArk `CLIPasswordSDK`. */
  cyberarkCliPath?: string;
  /** Optional explicit allowlist of approved CyberArk CLI absolute paths. */
  cyberarkAllowedBinaries?: readonly string[];
  /** Conjur appliance/agent URL (`CONJUR_APPLIANCE_URL`). */
  conjurUrl?: string;
  /** Conjur account name (`CONJUR_ACCOUNT`). */
  conjurAccount?: string;
  /** Conjur identity / `.netrc` file path (`CONJUR_NETRC_PATH`). */
  conjurIdentityFile?: string;
  /** Short-lived Conjur authn token file path (`CONJUR_AUTHN_TOKEN_FILE`). */
  conjurTokenFile?: string;
  /** PEM CA bundle file path for non-loopback HTTPS Conjur (`CONJUR_CERT_FILE`). */
  conjurCaFile?: string;
  /** Optional dedicated Windows Credential Manager target prefix (OV5). */
  windowsTargetPrefix?: string;
  /** Default per-request timeout in ms. */
  timeoutMs?: number;
}

/** Dependency injection hooks for unit testing without spawning real processes or network. */
export interface LocalVaultDependencies {
  fetch?: LocalVaultFetch;
  execFile?: ExecFileRunner;
  lookupHost?: HostLookup;
  readFile?: BoundedFileReader;
  isRegularFile?: FileStatChecker;
  windowsCredRead?: WindowsCredReadFn;
  platform?: NodeJS.Platform;
  env?: Readonly<Record<string, string | undefined>>;
}

export interface LocalVaultResolverOptions extends LocalVaultConfig {
  deps?: LocalVaultDependencies;
}

/** Parsed allow-list rule strictly scoped to one vault kind, with optional destination pin. */
export interface LocalVaultAllowRule {
  kind: MachineVaultKind;
  prefix: string;
  /** Optional machine-owner-pinned browser origin (`origin=https://...`). */
  allowedOrigin?: string;
  /** Optional machine-owner-pinned desktop app/process (`app=notepad.exe`). */
  allowedApp?: string;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function ownString(
  record: Record<string, unknown>,
  key: string,
): string | undefined {
  if (FORBIDDEN_FIELD_KEYS.has(key)) return undefined;
  const desc = Object.getOwnPropertyDescriptor(record, key);
  return desc !== undefined && "value" in desc && typeof desc.value === "string"
    ? desc.value
    : undefined;
}

function ownRecord(
  record: Record<string, unknown>,
  key: string,
): Record<string, unknown> | undefined {
  if (FORBIDDEN_FIELD_KEYS.has(key)) return undefined;
  const desc = Object.getOwnPropertyDescriptor(record, key);
  return desc !== undefined && "value" in desc && isPlainRecord(desc.value)
    ? desc.value
    : undefined;
}

/** Type guard for the four supported on-machine vault kinds. */
export function isMachineVaultKind(value: unknown): value is MachineVaultKind {
  return typeof value === "string" && MACHINE_VAULT_KIND_SET.has(value);
}

/**
 * Validate a `MachineVaultRef` against `$defs/machineVaultRef` (P5-09a parity,
 * OV2, OV3). Rejects unknown fields, traversal, control chars, leading `-`,
 * shell metacharacters, and `;`/`=` outside `cyberark_cp`.
 */
export function parseMachineVaultRef(
  value: unknown,
):
  | { ok: true; value: MachineVaultRef }
  | { ok: false; code: "LOCAL_VAULT_REF_NOT_ALLOWED"; message: string } {
  const fail = (message: string) => ({
    ok: false as const,
    code: "LOCAL_VAULT_REF_NOT_ALLOWED" as const,
    message,
  });
  if (!isPlainRecord(value)) {
    return fail("machineVaultRef must be a plain object");
  }
  for (const key of Object.keys(value)) {
    if (!MACHINE_VAULT_REF_KEYS.has(key)) {
      return fail("machineVaultRef contains an unsupported field");
    }
  }
  const kind = value["kind"];
  if (!isMachineVaultKind(kind)) {
    return fail("machineVaultRef.kind is not a supported local vault kind");
  }
  const path = value["path"];
  if (
    typeof path !== "string" ||
    path.length === 0 ||
    path.length > MAX_VAULT_PATH ||
    hasControlChars(path) ||
    !MACHINE_VAULT_PATH_RE.test(path) ||
    (kind !== "cyberark_cp" && !MACHINE_VAULT_PATH_NO_SEMI_EQ_RE.test(path))
  ) {
    return fail(
      "machineVaultRef.path is invalid or contains disallowed characters",
    );
  }
  const field = value["field"];
  if (field !== undefined) {
    if (
      typeof field !== "string" ||
      field.length === 0 ||
      field.length > MAX_VAULT_FIELD ||
      hasControlChars(field) ||
      FORBIDDEN_FIELD_KEYS.has(field) ||
      !MACHINE_VAULT_FIELD_RE.test(field)
    ) {
      return fail("machineVaultRef.field is invalid");
    }
    return { ok: true, value: { kind, path, field } };
  }
  return { ok: true, value: { kind, path } };
}

/**
 * Parse machine-owner allow-list entries (`desk.local-vault.allow`).
 *
 * Every rule MUST declare an explicit `<kind>:<prefix>` (P5-04: never allows
 * cross-kind bare rules). Optional destination pinning suffixes are supported:
 * `<kind>:<prefix>|origin=https://erp.example.com` or `<kind>:<prefix>|app=notepad.exe`
 * (P5-01). Invalid, empty, wildcard (`*`), root-only (`/`), reserved Vault
 * control mount (`auth/`, `sys/`, `identity/`), or traversal (`..`) entries
 * are dropped fail-closed.
 */
export function parseLocalVaultAllowList(
  input: string | readonly string[] | undefined | null,
): LocalVaultAllowRule[] {
  if (!input) return [];
  const rawEntries =
    typeof input === "string"
      ? input.split(/[\r\n,]+/)
      : Array.isArray(input)
        ? input
        : [];
  const rules: LocalVaultAllowRule[] = [];
  for (const raw of rawEntries) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_VAULT_PATH + 256) continue;
    if (hasControlChars(trimmed)) continue;

    const parts = trimmed.split("|");
    const main = parts[0]?.trim() ?? "";
    const colonIdx = main.indexOf(":");
    if (colonIdx <= 0) continue;
    const candidateKind = main.slice(0, colonIdx);
    if (!isMachineVaultKind(candidateKind)) continue;
    const prefix = main.slice(colonIdx + 1);
    if (!isValidAllowPrefix(prefix, candidateKind)) continue;

    let allowedOrigin: string | undefined;
    let allowedApp: string | undefined;
    let constraintValid = true;
    for (let i = 1; i < parts.length; i += 1) {
      const constraint = parts[i]?.trim() ?? "";
      if (constraint.startsWith("origin=")) {
        const rawOrigin = constraint.slice(7).trim();
        try {
          const parsed = new URL(rawOrigin);
          if (
            (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
            parsed.origin !== rawOrigin
          ) {
            constraintValid = false;
            break;
          }
          allowedOrigin = parsed.origin;
        } catch {
          constraintValid = false;
          break;
        }
      } else if (constraint.startsWith("app=")) {
        const rawApp = constraint.slice(4).trim();
        if (
          rawApp.length === 0 ||
          rawApp.length > 256 ||
          hasControlChars(rawApp)
        ) {
          constraintValid = false;
          break;
        }
        allowedApp = rawApp;
      } else {
        constraintValid = false;
        break;
      }
    }
    if (!constraintValid) continue;

    rules.push({
      kind: candidateKind,
      prefix,
      ...(allowedOrigin !== undefined ? { allowedOrigin } : {}),
      ...(allowedApp !== undefined ? { allowedApp } : {}),
    });
  }
  return rules;
}

function isVaultAgentMountAllowed(rawPath: string): boolean {
  const clean = rawPath.replace(/^\/+/, "");
  const firstSegment = clean.split("/")[0]?.toLowerCase() ?? "";
  return (
    firstSegment.length > 0 && !FORBIDDEN_VAULT_AGENT_MOUNTS.has(firstSegment)
  );
}

function isValidAllowPrefix(prefix: string, kind: MachineVaultKind): boolean {
  if (prefix.length === 0 || prefix.length > MAX_VAULT_PATH) return false;
  if (prefix === "*" || prefix === "/" || prefix === "." || prefix === "..") {
    return false;
  }
  if (hasControlChars(prefix) || prefix.includes("*")) return false;
  if (!MACHINE_VAULT_PATH_RE.test(prefix)) return false;
  if (
    kind !== "cyberark_cp" &&
    !MACHINE_VAULT_PATH_NO_SEMI_EQ_RE.test(prefix)
  ) {
    return false;
  }
  if (kind === "hashicorp_vault_agent" && !isVaultAgentMountAllowed(prefix)) {
    return false;
  }
  if (kind === "cyberark_cp") {
    const parsed = parseCyberarkRulePrefix(prefix);
    if (!parsed.ok) return false;
  }
  return true;
}

function parseConjurPathParts(raw: string): {
  qualified: boolean;
  account?: string;
  variable: string;
} | null {
  const firstColon = raw.indexOf(":");
  if (firstColon > 0) {
    const secondColon = raw.indexOf(":", firstColon + 1);
    if (secondColon <= firstColon + 1) return null;
    const account = raw.slice(0, firstColon);
    const resourceKind = raw.slice(firstColon + 1, secondColon);
    const variable = raw.slice(secondColon + 1);
    if (resourceKind !== "variable" || variable.length === 0) return null;
    return { qualified: true, account, variable };
  }
  if (raw.includes(":")) return null;
  return { qualified: false, variable: raw };
}

function parseCyberarkRulePrefix(rawPrefix: string):
  | {
      ok: true;
      appId: string;
      safe: string;
      folder?: string;
      object?: string;
    }
  | { ok: false } {
  const trimmed = rawPrefix.replace(/;+$/, "");
  if (trimmed.length === 0) return { ok: false };
  const parts = trimmed.split(";");
  const seen = new Map<string, string>();
  for (const part of parts) {
    if (part.length === 0) return { ok: false };
    const eq = part.indexOf("=");
    if (eq <= 0 || eq !== part.lastIndexOf("=")) return { ok: false };
    const key = part.slice(0, eq);
    const value = part.slice(eq + 1);
    if (!CYBERARK_ALLOWED_KEYS.has(key) || seen.has(key)) return { ok: false };
    if (!CYBERARK_VALUE_RE.test(value)) return { ok: false };
    seen.set(key, value);
  }
  const appId = seen.get("AppID");
  const safe = seen.get("Safe");
  if (!appId || !safe) return { ok: false };
  const folder = seen.get("Folder");
  const object = seen.get("Object");
  return {
    ok: true,
    appId,
    safe,
    ...(folder !== undefined ? { folder } : {}),
    ...(object !== undefined ? { object } : {}),
  };
}

function matchesSlashSegmentPrefix(path: string, prefix: string): boolean {
  if (path === prefix) return true;
  if (prefix.endsWith("/")) {
    return path.startsWith(prefix);
  }
  return path.startsWith(`${prefix}/`);
}

function normalizeAppToken(value: string | undefined): string {
  if (!value) return "";
  const lower = value.trim().toLowerCase();
  if (lower.endsWith(".exe") || lower.endsWith(".app")) {
    return lower.slice(0, -4);
  }
  return lower;
}

function ruleMatchesDestination(
  rule: LocalVaultAllowRule,
  destination?: LocalVaultDestination,
): boolean {
  if (rule.allowedOrigin !== undefined) {
    if (!destination?.origin || destination.origin !== rule.allowedOrigin) {
      return false;
    }
  }
  if (rule.allowedApp !== undefined) {
    const expected = normalizeAppToken(rule.allowedApp);
    const actualApp = normalizeAppToken(destination?.app);
    const actualProc = normalizeAppToken(destination?.processName);
    if (
      expected.length === 0 ||
      (actualApp !== expected && actualProc !== expected)
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Adapter-canonical allow-list matcher (P5-04, P5-01):
 * - Strictly matches `rule.kind === ref.kind` (never cross-kind).
 * - Vault Agent & Windows Credential Manager: strict `/` segment boundary.
 * - Conjur: parses `{ account?, variable }`; bare prefixes NEVER match a
 *   qualified reference's account; qualified prefixes match exact account +
 *   strict `/` segment boundary on variable.
 * - CyberArk: parses canonical `AppID`/`Safe`/`Folder`/`Object`; when rule
 *   names an `Object`, `Folder` is also matched strictly so an extra folder
 *   selector cannot redirect to a different account.
 * - Optional destination pin (`allowedOrigin` / `allowedApp`) enforced when
 *   present on the rule.
 */
export function matchesVaultAllowPrefix(
  ref: MachineVaultRef,
  rules: readonly LocalVaultAllowRule[],
  options: {
    conjurAccount?: string;
    destination?: LocalVaultDestination;
  } = {},
): boolean {
  if (rules.length === 0) return false;
  for (const rule of rules) {
    if (rule.kind !== ref.kind) continue;
    if (!matchesCanonicalPrefix(ref, rule.prefix, options.conjurAccount)) {
      continue;
    }
    if (!ruleMatchesDestination(rule, options.destination)) continue;
    return true;
  }
  return false;
}

function matchesCanonicalPrefix(
  ref: MachineVaultRef,
  prefix: string,
  configuredConjurAccount?: string,
): boolean {
  switch (ref.kind) {
    case "hashicorp_vault_agent":
    case "windows_credential_manager":
      return matchesSlashSegmentPrefix(ref.path, prefix);

    case "conjur": {
      const ruleParts = parseConjurPathParts(prefix);
      const refParts = parseConjurPathParts(ref.path);
      if (!ruleParts || !refParts) return false;
      // Never let a bare variable prefix match a qualified ref's account, and
      // require matching accounts when either side specifies one.
      if (ruleParts.qualified !== refParts.qualified) {
        if (ruleParts.qualified && !refParts.qualified) {
          if (
            !configuredConjurAccount ||
            ruleParts.account !== configuredConjurAccount
          ) {
            return false;
          }
        } else {
          // Rule is bare (no account), ref is qualified -> refuse to avoid
          // confusing an account prefix with a variable namespace (P5-04).
          return false;
        }
      } else if (
        ruleParts.qualified &&
        ruleParts.account !== refParts.account
      ) {
        return false;
      }
      return matchesSlashSegmentPrefix(refParts.variable, ruleParts.variable);
    }

    case "cyberark_cp": {
      const ruleParsed = parseCyberarkRulePrefix(prefix);
      const refParsed = parseCyberarkQuery(ref.path);
      if (!ruleParsed.ok || !refParsed.ok) return false;
      if (ruleParsed.appId !== refParsed.appId) return false;
      if (ruleParsed.safe !== refParsed.safe) return false;
      if (ruleParsed.folder !== undefined) {
        if (ruleParsed.folder !== refParsed.folder) return false;
      } else if (
        ruleParsed.object !== undefined &&
        refParsed.folder !== undefined
      ) {
        // Rule pinned exact Object without Folder; adding Folder changes target (P5-04).
        return false;
      }
      if (
        ruleParsed.object !== undefined &&
        ruleParsed.object !== refParsed.object
      ) {
        return false;
      }
      return true;
    }
  }
}

function parseMappedIpv4FromIpv6(normalizedV6: string): string | null {
  if (!normalizedV6.startsWith("::ffff:")) return null;
  const tail = normalizedV6.slice(7);
  if (isIPv4(tail)) return tail;
  // Handle canonical hex IPv4-mapped form `::ffff:7f00:0001` or `::ffff:a9fe:a9fe`.
  const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
  if (!hexMatch) return null;
  const hi = Number.parseInt(hexMatch[1]!, 16);
  const lo = Number.parseInt(hexMatch[2]!, 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isLoopbackIp(ip: string): boolean {
  const normalized = ip
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (normalized === "::1" || normalized === "0:0:0:0:0:0:0:1") return true;
  const mappedV4 = parseMappedIpv4FromIpv6(normalized);
  if (mappedV4 !== null) {
    return mappedV4.startsWith("127.");
  }
  if (isIPv4(normalized)) {
    return normalized.startsWith("127.");
  }
  return false;
}

function isMetadataOrUnspecifiedIp(ip: string): boolean {
  const normalized = ip
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (METADATA_HOSTS.has(normalized)) return true;
  if (
    normalized === "0.0.0.0" ||
    normalized === "::" ||
    normalized === "0:0:0:0:0:0:0:0"
  ) {
    return true;
  }
  const mappedV4 = parseMappedIpv4FromIpv6(normalized);
  if (mappedV4 !== null) {
    return isMetadataOrUnspecifiedIp(mappedV4);
  }
  if (normalized.startsWith("169.254.") || normalized.startsWith("0.")) {
    return true;
  }
  // Full IPv6 link-local `fe80::/10` (fe80..febf) and AWS EC2 metadata `fd00:ec2::254` (P5-07).
  const firstGroup = normalized.split(":")[0] ?? "";
  if (/^[0-9a-f]{1,4}$/.test(firstGroup) && normalized.includes(":")) {
    const val = Number.parseInt(firstGroup, 16);
    if ((val & 0xffc0) === 0xfe80) return true;
  }
  if (normalized.startsWith("fd00:ec2:")) return true;
  return false;
}

async function lookupWithSignal(
  lookupHost: HostLookup,
  hostname: string,
  signal?: AbortSignal,
): Promise<readonly string[]> {
  if (signal?.aborted) {
    throw new Error("DNS lookup aborted");
  }
  if (!signal) {
    return lookupHost(hostname);
  }
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      lookupHost(hostname),
      new Promise<never>((_resolve, reject) => {
        onAbort = () => reject(new Error("DNS lookup aborted"));
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

/**
 * Strictly validate a loopback-only HTTP(S) base URL (for Vault Agent, OV4).
 * Rejects non-loopback hosts, embedded credentials, queries, hashes, non-root
 * paths, obfuscated IPv4 literals (hex/octal/decimal/shorthand), and DNS
 * rebinding of `localhost` to non-loopback addresses. Returns the exact pinned
 * IP address to dial so no second DNS resolution occurs (P5-07).
 */
export async function validateLoopbackEndpoint(
  rawUrl: string,
  lookupHost: HostLookup = defaultLookupHost,
  signal?: AbortSignal,
): Promise<
  | { ok: true; url: URL; pinnedIp: string; pinnedFamily: 4 | 6 }
  | { ok: false; reason: "invalid_endpoint"; message: string }
> {
  const fail = (message: string) => ({
    ok: false as const,
    reason: "invalid_endpoint" as const,
    message,
  });
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) {
    return fail("local vault endpoint URL is empty or invalid");
  }
  const authorityMatch = RAW_AUTHORITY_HOST_RE.exec(trimmed);
  if (!authorityMatch?.[1]) {
    return fail("local vault endpoint must be an http:// or https:// URL");
  }
  const rawHost = authorityMatch[1].toLowerCase();
  if (rawHost.includes("@")) {
    return fail("local vault endpoint must not contain credentials");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return fail("local vault endpoint URL is malformed");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return fail("local vault endpoint must use http or https");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return fail("local vault endpoint must not contain credentials");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return fail("local vault endpoint must not contain a query or fragment");
  }
  if (parsed.pathname !== "" && parsed.pathname !== "/") {
    return fail("local vault endpoint must not include a base path");
  }

  if (rawHost === "[::1]") {
    const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "");
    if (cleanHost !== "::1") {
      return fail("local vault endpoint must be a loopback address");
    }
    return { ok: true, url: parsed, pinnedIp: "::1", pinnedFamily: 6 };
  }
  if (DOTTED_DECIMAL_IPV4_RE.test(rawHost)) {
    if (!isIPv4(rawHost) || !rawHost.startsWith("127.")) {
      return fail("local vault endpoint must be a loopback address");
    }
    return { ok: true, url: parsed, pinnedIp: rawHost, pinnedFamily: 4 };
  }
  if (rawHost === "localhost") {
    let addresses: readonly string[];
    try {
      addresses = await lookupWithSignal(lookupHost, "localhost", signal);
    } catch {
      return fail("could not resolve localhost for local vault endpoint");
    }
    if (
      addresses.length === 0 ||
      !addresses.every((addr) => isLoopbackIp(addr))
    ) {
      return fail(
        "localhost did not resolve exclusively to a loopback address",
      );
    }
    const pinnedIp = addresses[0]!;
    return {
      ok: true,
      url: parsed,
      pinnedIp,
      pinnedFamily: isIPv6(pinnedIp) ? 6 : 4,
    };
  }

  return fail(
    "local vault endpoint must be a loopback address (127.0.0.1, [::1], or localhost)",
  );
}

/**
 * Validate a Conjur endpoint URL:
 * - Rejects non-root base paths (P5-08), embedded credentials, queries, hashes.
 * - Loopback (`127.0.0.1`, `[::1]`, loopback-verified `localhost`) allows `http:` or `https:`.
 * - Non-loopback requires `https:` AND a machine-owner-configured CA bundle
 *   (`conjurCaFile`) AND rejects cloud metadata / unspecified / link-local hosts.
 * - Returns the exact validated IP address to dial (P5-07, zero DNS rebinding).
 */
export async function validateConjurEndpoint(
  rawUrl: string,
  options: {
    conjurCaFile?: string;
    lookupHost?: HostLookup;
    signal?: AbortSignal;
  } = {},
): Promise<
  | {
      ok: true;
      url: URL;
      isLoopback: boolean;
      pinnedIp: string;
      pinnedFamily: 4 | 6;
    }
  | { ok: false; reason: "invalid_endpoint"; message: string }
> {
  const fail = (message: string) => ({
    ok: false as const,
    reason: "invalid_endpoint" as const,
    message,
  });
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) {
    return fail("Conjur endpoint URL is empty or invalid");
  }
  const lookup = options.lookupHost ?? defaultLookupHost;
  const loopbackCheck = await validateLoopbackEndpoint(
    trimmed,
    lookup,
    options.signal,
  );
  if (loopbackCheck.ok) {
    return {
      ok: true,
      url: loopbackCheck.url,
      isLoopback: true,
      pinnedIp: loopbackCheck.pinnedIp,
      pinnedFamily: loopbackCheck.pinnedFamily,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return fail("Conjur endpoint URL is malformed");
  }
  if (parsed.protocol !== "https:") {
    return fail("non-loopback Conjur endpoint must use https://");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return fail("Conjur endpoint must not contain credentials");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return fail("Conjur endpoint must not contain a query or fragment");
  }
  // P5-08: forbid subpath base URLs so authn/secret requests never route to a sibling app.
  if (parsed.pathname !== "" && parsed.pathname !== "/") {
    return fail("Conjur endpoint must not include a base path");
  }
  if (!options.conjurCaFile || options.conjurCaFile.trim().length === 0) {
    return fail(
      "non-loopback Conjur endpoint requires a machine-owner-configured CA bundle",
    );
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (METADATA_HOSTS.has(host) || isMetadataOrUnspecifiedIp(host)) {
    return fail("Conjur endpoint host is not allowed");
  }
  if (isIPv4(host)) {
    return {
      ok: true,
      url: parsed,
      isLoopback: false,
      pinnedIp: host,
      pinnedFamily: 4,
    };
  }
  if (isIPv6(host)) {
    return {
      ok: true,
      url: parsed,
      isLoopback: false,
      pinnedIp: host,
      pinnedFamily: 6,
    };
  }
  let resolved: readonly string[];
  try {
    resolved = await lookupWithSignal(lookup, host, options.signal);
  } catch {
    return fail("could not resolve Conjur endpoint host");
  }
  if (
    resolved.length === 0 ||
    resolved.some((addr) => isMetadataOrUnspecifiedIp(addr))
  ) {
    return fail("Conjur endpoint resolved to a disallowed address");
  }
  const pinnedIp = resolved[0]!;
  return {
    ok: true,
    url: parsed,
    isLoopback: false,
    pinnedIp,
    pinnedFamily: isIPv6(pinnedIp) ? 6 : 4,
  };
}

/**
 * Validate a machine-owner-configured CyberArk `CLIPasswordSDK` binary path (P5-03).
 * - Enforces platform-native absolute paths (Windows `C:\...` ONLY on win32;
 *   POSIX `/...` ONLY on POSIX).
 * - Rejects `..`, control chars, non-allowlisted basenames, symlinks, and
 *   group/world-writable or untrusted-owner binaries on POSIX.
 */
export function validateCyberarkCliPath(
  rawPath: string | undefined,
  options: {
    allowedBinaries?: readonly string[];
    isRegularFile?: FileStatChecker;
    skipStatCheck?: boolean;
    platform?: NodeJS.Platform;
  } = {},
):
  | { ok: true; path: string }
  | { ok: false; reason: "invalid_binary"; message: string } {
  const fail = (message: string) => ({
    ok: false as const,
    reason: "invalid_binary" as const,
    message,
  });
  const trimmed = rawPath?.trim() ?? "";
  if (
    trimmed.length === 0 ||
    hasControlChars(trimmed) ||
    trimmed.includes("\0")
  ) {
    return fail("CyberArk CLIPasswordSDK binary path is not configured");
  }
  const plat = options.platform ?? process.platform;
  const isWinAbs = /^[A-Za-z]:\\/.test(trimmed);
  if (plat === "win32") {
    if (!isWinAbs) {
      return fail(
        "CyberArk CLIPasswordSDK binary path must be an absolute Windows path",
      );
    }
  } else {
    if (isWinAbs || !isAbsolute(trimmed)) {
      return fail(
        "CyberArk CLIPasswordSDK binary path must be a POSIX absolute path",
      );
    }
  }
  const segments = trimmed.split(/[/\\]/);
  if (segments.some((seg) => seg === "..")) {
    return fail("CyberArk CLIPasswordSDK binary path must not contain '..'");
  }
  const fileName = isWinAbs
    ? trimmed.slice(trimmed.lastIndexOf("\\") + 1)
    : basename(trimmed);
  if (!CYBERARK_ALLOWED_BASENAMES.has(fileName.toLowerCase())) {
    return fail("CyberArk binary must be CLIPasswordSDK or CLIPasswordSDK.exe");
  }
  if (options.allowedBinaries && options.allowedBinaries.length > 0) {
    const normalizedAllowed = new Set(
      options.allowedBinaries.map((entry) =>
        isWinAbs ? entry.trim().toLowerCase() : resolvePath(entry.trim()),
      ),
    );
    const candidate = isWinAbs ? trimmed.toLowerCase() : resolvePath(trimmed);
    if (!normalizedAllowed.has(candidate)) {
      return fail("CyberArk CLIPasswordSDK binary path is not allowlisted");
    }
  }
  if (!options.skipStatCheck) {
    const checkFile = options.isRegularFile ?? defaultIsTrustedRegularFile;
    if (!checkFile(trimmed)) {
      return fail(
        "CyberArk CLIPasswordSDK binary is missing, a symlink, or has unsafe permissions",
      );
    }
  }
  return { ok: true, path: trimmed };
}

/**
 * Parse and strictly validate a CyberArk `machineVaultRef.path` query:
 * `AppID=<id>;Safe=<safe>;[Folder=<folder>;]Object=<object>` (OV3).
 * Rejects unknown keys, duplicate keys, missing required fields, leading `-`,
 * or any character outside `[A-Za-z0-9_.@:+-]`.
 */
export function parseCyberarkQuery(rawPath: string):
  | {
      ok: true;
      appId: string;
      safe: string;
      folder?: string;
      object: string;
      queryArg: string;
    }
  | { ok: false; reason: "invalid_query"; message: string } {
  const fail = (message: string) => ({
    ok: false as const,
    reason: "invalid_query" as const,
    message,
  });
  const parts = rawPath.split(";");
  const seen = new Map<string, string>();
  for (const part of parts) {
    if (part.length === 0) {
      return fail("CyberArk query contains an empty segment");
    }
    const eq = part.indexOf("=");
    if (eq <= 0 || eq !== part.lastIndexOf("=")) {
      return fail("CyberArk query segments must be key=value pairs");
    }
    const key = part.slice(0, eq);
    const value = part.slice(eq + 1);
    if (!CYBERARK_ALLOWED_KEYS.has(key)) {
      return fail("CyberArk query contains an unsupported key");
    }
    if (seen.has(key)) {
      return fail("CyberArk query contains a duplicate key");
    }
    if (!CYBERARK_VALUE_RE.test(value)) {
      return fail("CyberArk query field value contains disallowed characters");
    }
    seen.set(key, value);
  }
  const appId = seen.get("AppID");
  const safe = seen.get("Safe");
  const folder = seen.get("Folder");
  const object = seen.get("Object");
  if (!appId || !safe || !object) {
    return fail("CyberArk query requires AppID, Safe, and Object");
  }
  const querySegments = [
    `Safe=${safe}`,
    ...(folder !== undefined ? [`Folder=${folder}`] : []),
    `Object=${object}`,
  ];
  return {
    ok: true,
    appId,
    safe,
    ...(folder !== undefined ? { folder } : {}),
    object,
    queryArg: querySegments.join(";"),
  };
}

/**
 * Parse a Conjur `.netrc` / identity file matching ONLY the exact canonical
 * appliance origin (`scheme://host[:port]` or `<origin>/authn`) so credentials
 * are never sent across ports or schemes (P5-08).
 */
function parseConjurIdentity(
  rawBytes: Uint8Array,
  targetUrl: URL,
): { login: string; apiKeyBytes: Uint8Array } | null {
  const text = textDecoder.decode(rawBytes);
  const tokens: string[] = [];
  const tokenRe = /"([^"\r\n]*)"|(\S+)/g;
  let match: RegExpExecArray | null = tokenRe.exec(text);
  while (match !== null) {
    tokens.push(match[1] ?? match[2] ?? "");
    match = tokenRe.exec(text);
  }

  const normalizedOrigin = targetUrl.origin.toLowerCase();
  const normalizedAuthn = `${normalizedOrigin}/authn`;

  let currentMachine = "";
  let login = "";
  let password = "";

  const matchesTarget = (machine: string): boolean => {
    const clean = machine.trim().toLowerCase().replace(/\/+$/, "");
    if (!clean) return false;
    if (clean === normalizedOrigin || clean === normalizedAuthn) {
      return true;
    }
    try {
      const mUrl = new URL(clean);
      return (
        mUrl.origin.toLowerCase() === normalizedOrigin &&
        (mUrl.pathname === "" ||
          mUrl.pathname === "/" ||
          mUrl.pathname === "/authn")
      );
    } catch {
      return false;
    }
  };

  const validLogin = (id: string): boolean =>
    id.length > 0 &&
    id.length <= 256 &&
    id !== "." &&
    id !== ".." &&
    !hasControlChars(id) &&
    !id.includes("..") &&
    !id.includes("?") &&
    !id.includes("#") &&
    !id.split("/").some((s) => s === "." || s === "..");

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === "machine" && i + 1 < tokens.length) {
      if (matchesTarget(currentMachine) && validLogin(login) && password) {
        return { login, apiKeyBytes: textEncoder.encode(password) };
      }
      currentMachine = tokens[i + 1] ?? "";
      login = "";
      password = "";
      i += 1;
    } else if (tok === "login" && i + 1 < tokens.length) {
      login = tokens[i + 1] ?? "";
      i += 1;
    } else if (tok === "password" && i + 1 < tokens.length) {
      password = tokens[i + 1] ?? "";
      i += 1;
    }
  }
  if (matchesTarget(currentMachine) && validLogin(login) && password) {
    return { login, apiKeyBytes: textEncoder.encode(password) };
  }
  return null;
}

/** Validate a short-lived Conjur authn token before sending it over HTTP (P5-09). */
function isPlausibleConjurAuthnToken(bytes: Uint8Array): boolean {
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_LOCAL_SECRET_BYTES) {
    return false;
  }
  for (let i = 0; i < bytes.byteLength; i += 1) {
    if (bytes[i] === 0x00) return false;
  }
  const text = textDecoder.decode(bytes).trim();
  if (text.length === 0) return false;
  if (text.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(text);
      return (
        isPlainRecord(parsed) &&
        typeof parsed["protected"] === "string" &&
        typeof parsed["payload"] === "string"
      );
    } catch {
      return false;
    }
  }
  return !hasControlChars(text) && !/\s/.test(text);
}

/** Cancel/drain an unused HTTP response body (3xx or non-2xx) safely (P5-13). */
async function cancelResponseBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    /* ignore cancel errors */
  }
}

/**
 * Read a Fetch `Response` body up to `maxBytes` into a single mutable
 * `Uint8Array`. Cancels the stream and zeroes partial buffers immediately on
 * overflow or abort.
 */
async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<
  | { ok: true; bytes: Uint8Array }
  | { ok: false; reason: "response_too_large" | "request_failed" | "timeout" }
> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelResponseBody(response);
      return { ok: false, reason: "response_too_large" };
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    const onAbort = () => {
      void reader.cancel().catch(() => undefined);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      while (true) {
        if (signal?.aborted) {
          return { ok: false, reason: "timeout" };
        }
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          zeroBuffer(value);
          for (const chunk of chunks) zeroBuffer(chunk);
          chunks.length = 0;
          try {
            await reader.cancel();
          } catch {
            /* ignore cancel errors */
          }
          return { ok: false, reason: "response_too_large" };
        }
        chunks.push(value);
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.byteLength;
        zeroBuffer(chunk);
      }
      return { ok: true, bytes: out };
    } catch {
      for (const chunk of chunks) zeroBuffer(chunk);
      return {
        ok: false,
        reason: signal?.aborted ? "timeout" : "request_failed",
      };
    } finally {
      signal?.removeEventListener("abort", onAbort);
      for (const chunk of chunks) zeroBuffer(chunk);
    }
  }

  try {
    const ab = await response.arrayBuffer();
    const view = new Uint8Array(ab);
    if (view.byteLength > maxBytes) {
      zeroBuffer(view);
      return { ok: false, reason: "response_too_large" };
    }
    const copy = new Uint8Array(view);
    zeroBuffer(view);
    return { ok: true, bytes: copy };
  } catch {
    return {
      ok: false,
      reason: signal?.aborted ? "timeout" : "request_failed",
    };
  }
}

/**
 * Direct zero-proxy HTTP(S) transport built on `node:http`/`node:https` (P5-02,
 * P5-07, P5-13):
 * - Completely ignores ambient `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`.
 * - Connects ONLY to the pre-validated `pinnedIp` via custom `lookup` while
 *   preserving the `Host` header, TLS SNI (`servername`), and strict cert
 *   verification (`rejectUnauthorized: true`, optional owner CA bundle).
 * - Streams response chunks up to `MAX_VAULT_RESPONSE_BYTES` and destroys the
 *   socket immediately on overflow, redirect, or abort signal.
 */
export function defaultDirectFetch(
  url: string,
  init: RequestInit & {
    tls?: { ca?: string };
    pinnedIp?: string;
    pinnedFamily?: 4 | 6;
  },
): Promise<Response> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const isHttps = parsed.protocol === "https:";
    const headers: Record<string, string> = {};
    if (init.headers) {
      new Headers(init.headers).forEach((value, key) => {
        headers[key] = value;
      });
    }
    if (!("host" in headers) && !("Host" in headers)) {
      headers["Host"] = parsed.host;
    }

    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
    const pinnedIp = init.pinnedIp;
    const pinnedFamily = init.pinnedFamily;
    const lookupOption =
      pinnedIp !== undefined
        ? {
            lookup: (
              _host: string,
              opts: unknown,
              cb: (
                err: NodeJS.ErrnoException | null,
                address: string | Array<{ address: string; family: number }>,
                family?: number,
              ) => void,
            ) => {
              const family = pinnedFamily ?? (isIPv6(pinnedIp) ? 6 : 4);
              const wantsAll =
                typeof opts === "object" &&
                opts !== null &&
                (opts as { all?: boolean }).all === true;
              if (wantsAll) {
                cb(null, [{ address: pinnedIp, family }]);
              } else {
                cb(null, pinnedIp, family);
              }
            },
          }
        : {};

    const commonOpts: http.RequestOptions = {
      protocol: parsed.protocol,
      hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: init.method ?? "GET",
      headers,
      agent: false,
      ...(init.signal ? { signal: init.signal } : {}),
      ...lookupOption,
    };

    const onResponse = (res: http.IncomingMessage) => {
      try {
        const status = res.statusCode ?? 500;
        const respHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (Array.isArray(v)) {
            for (const item of v) respHeaders.append(k, item);
          } else if (v !== undefined) {
            respHeaders.set(k, v);
          }
        }
        // P5-17: handle redirect & Fetch null-body statuses (204, 205, 304) without a stream body.
        if (
          (status >= 300 && status < 400) ||
          status === 204 ||
          status === 205 ||
          status === 304
        ) {
          res.destroy();
          resolve(new Response(null, { status, headers: respHeaders }));
          return;
        }
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            res.on("data", (chunk: Buffer) => {
              const copy = new Uint8Array(chunk);
              zeroBuffer(chunk);
              try {
                controller.enqueue(copy);
              } catch {
                zeroBuffer(copy);
                res.destroy();
              }
            });
            res.on("end", () => {
              try {
                controller.close();
              } catch {
                /* already closed */
              }
            });
            res.on("error", (err) => {
              try {
                controller.error(err);
              } catch {
                /* already closed */
              }
            });
          },
          cancel() {
            res.destroy();
          },
        });
        resolve(new Response(stream, { status, headers: respHeaders }));
      } catch (err) {
        res.destroy();
        reject(err);
      }
    };

    const req = isHttps
      ? https.request(
          {
            ...commonOpts,
            servername:
              isIPv4(hostname) || isIPv6(hostname) ? undefined : hostname,
            rejectUnauthorized: true,
            ...(init.tls?.ca !== undefined ? { ca: init.tls.ca } : {}),
          },
          onResponse,
        )
      : http.request(commonOpts, onResponse);

    req.on("error", (err) => {
      reject(err);
    });

    if (init.body instanceof Uint8Array) {
      req.end(Buffer.from(init.body));
    } else if (typeof init.body === "string") {
      req.end(init.body, "utf8");
    } else {
      req.end();
    }
  });
}

async function defaultLookupHost(hostname: string): Promise<readonly string[]> {
  const entries = await dnsLookup(hostname, { all: true });
  return entries.map((entry) => entry.address);
}

/**
 * Verify a file exists, is a regular file (NOT a symlink), and on POSIX is
 * owned by root or the current user and not group/world writable (P5-03, P5-09).
 */
function defaultIsTrustedRegularFile(filePath: string): boolean {
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (process.platform !== "win32") {
      if ((st.mode & 0o022) !== 0) return false;
      const uid = process.getuid?.();
      if (uid !== undefined && st.uid !== 0 && st.uid !== uid) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Bounded, symlink-safe, non-blocking regular-file reader (P5-09, P5-13, P5-16).
 * Uses `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` on POSIX so FIFOs never hang and
 * symlinks are rejected atomically at `open(2)`. Zeroes `buf` in `finally`.
 */
async function defaultReadBoundedFile(
  filePath: string,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (signal?.aborted) {
    throw new Error("file read aborted");
  }
  const flags =
    fsConstants.O_RDONLY |
    (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0) |
    (typeof fsConstants.O_NONBLOCK === "number" ? fsConstants.O_NONBLOCK : 0);
  const handle = await fsOpen(filePath, flags);
  let buf: Uint8Array | null = null;
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new Error("not a regular file");
    }
    if (process.platform !== "win32") {
      if ((st.mode & 0o022) !== 0) {
        throw new Error("file has unsafe group or world write permissions");
      }
      const uid = process.getuid?.();
      if (uid !== undefined && st.uid !== 0 && st.uid !== uid) {
        throw new Error("file is not owned by the current user or root");
      }
    }
    if (st.size > maxBytes) {
      throw new Error("file exceeds maximum allowed size");
    }
    buf = new Uint8Array(Math.min(st.size, maxBytes) + 1);
    let total = 0;
    while (total < buf.byteLength) {
      if (signal?.aborted) {
        throw new Error("file read aborted");
      }
      const { bytesRead } = await handle.read(
        buf,
        total,
        buf.byteLength - total,
        total,
      );
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error("file exceeds maximum allowed size");
      }
    }
    return buf.slice(0, total);
  } finally {
    if (buf) zeroBuffer(buf);
    await handle.close();
  }
}

/** Minimal child environment for helper binaries (P5-03: strips proxy/LD_PRELOAD/NODE_OPTIONS). */
function minimalChildEnv(
  env: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform,
): Record<string, string> {
  const allowKeys =
    platform === "win32"
      ? [
          "SystemRoot",
          "SYSTEMROOT",
          "WINDIR",
          "TEMP",
          "TMP",
          "USERPROFILE",
          "LOCALAPPDATA",
        ]
      : ["HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"];
  const clean: Record<string, string> = {};
  for (const key of allowKeys) {
    const val = env[key];
    if (typeof val === "string" && val.length > 0 && !hasControlChars(val)) {
      clean[key] = val;
    }
  }
  return clean;
}

function defaultExecFile(
  file: string,
  args: readonly string[],
  options: {
    shell: false;
    timeoutMs: number;
    maxBuffer: number;
    signal?: AbortSignal;
    stdin?: string;
    env?: Readonly<Record<string, string>>;
    cwd?: string;
  },
): Promise<{ stdout: Uint8Array; stderr: Uint8Array }> {
  return new Promise((resolve, reject) => {
    const child = nodeExecFile(
      file,
      [...args],
      {
        shell: false,
        windowsHide: true,
        windowsVerbatimArguments: false,
        timeout: options.timeoutMs,
        maxBuffer: options.maxBuffer,
        encoding: "buffer",
        ...(options.env ? { env: { ...options.env } } : {}),
        ...(options.cwd ? { cwd: options.cwd } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
      },
      (err, stdout, stderr) => {
        const outBuf =
          stdout instanceof Uint8Array
            ? new Uint8Array(stdout)
            : new Uint8Array(0);
        const errBuf =
          stderr instanceof Uint8Array
            ? new Uint8Array(stderr)
            : new Uint8Array(0);
        if (stdout instanceof Uint8Array) zeroBuffer(stdout);
        if (stderr instanceof Uint8Array) zeroBuffer(stderr);
        if (err) {
          zeroBuffer(outBuf);
          zeroBuffer(errBuf);
          reject(err);
          return;
        }
        resolve({ stdout: outBuf, stderr: errBuf });
      },
    );
    if (options.stdin !== undefined && child.stdin) {
      child.stdin.on("error", () => {
        /* ignore EPIPE if process exits early */
      });
      child.stdin.end(options.stdin, "utf8");
    }
  });
}

/**
 * Static PowerShell + C# P/Invoke script for Windows `CredReadW`
 * (`CRED_TYPE_GENERIC = 1`). Reads the credential target name from stdin
 * (never argv!), zeroes managed buffers, calls `CredFree` in `finally`, and
 * writes UTF-8 JSON `{"u":<username>,"p":<password>}` to stdout without
 * logging or echoing to argv.
 */
const WINDOWS_CRED_READ_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "$target = [Console]::In.ReadToEnd().Trim()",
  "if ([string]::IsNullOrEmpty($target)) { exit 2 }",
  "$code = @'",
  "using System;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "public static class VibeCredReader {",
  "  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]",
  "  private struct CREDENTIAL {",
  "    public uint Flags; public uint Type; public string TargetName; public string Comment;",
  "    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;",
  "    public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist;",
  "    public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;",
  "  }",
  '  [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]',
  "  private static extern bool CredReadW(string target, uint type, uint flags, out IntPtr credentialPtr);",
  '  [DllImport("advapi32.dll", SetLastError = true)]',
  "  private static extern void CredFree(IntPtr buffer);",
  "  public static string[] ReadGeneric(string target) {",
  "    IntPtr ptr = IntPtr.Zero;",
  "    if (!CredReadW(target, 1u, 0u, out ptr) || ptr == IntPtr.Zero) return null;",
  "    byte[] raw = null;",
  "    try {",
  "      CREDENTIAL cred = Marshal.PtrToStructure<CREDENTIAL>(ptr);",
  '      if (cred.CredentialBlobSize > 32768u) throw new InvalidOperationException("too_large");',
  '      string secret = "";',
  "      if (cred.CredentialBlob != IntPtr.Zero && cred.CredentialBlobSize > 0u) {",
  "        raw = new byte[cred.CredentialBlobSize];",
  "        Marshal.Copy(cred.CredentialBlob, raw, 0, (int)cred.CredentialBlobSize);",
  "        secret = (raw.Length % 2 == 0) ? Encoding.Unicode.GetString(raw) : Encoding.UTF8.GetString(raw);",
  "      }",
  '      return new string[] { cred.UserName ?? "", secret };',
  "    } finally {",
  "      if (raw != null) Array.Clear(raw, 0, raw.Length);",
  "      if (ptr != IntPtr.Zero) CredFree(ptr);",
  "    }",
  "  }",
  "}",
  "'@",
  "Add-Type -TypeDefinition $code -Language CSharp | Out-Null",
  "$res = [VibeCredReader]::ReadGeneric($target)",
  "if ($null -eq $res) { exit 3 }",
  "$json = ConvertTo-Json -Compress -InputObject @{ u = $res[0]; p = $res[1] }",
  "$bytes = [System.Text.Encoding]::UTF8.GetBytes($json)",
  "[Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)",
  "[Array]::Clear($bytes, 0, $bytes.Length)",
].join("\n");

const WINDOWS_CRED_READ_ENCODED_COMMAND = Buffer.from(
  WINDOWS_CRED_READ_PS_SCRIPT,
  "utf16le",
).toString("base64");

function resolveWindowsPowerShellPath(
  env: Readonly<Record<string, string | undefined>>,
  options: { isRegularFile?: FileStatChecker; skipStatCheck?: boolean } = {},
): string | null {
  const sysRoot = (env["SystemRoot"] ?? env["SYSTEMROOT"] ?? "").trim();
  if (
    !sysRoot ||
    !/^[A-Za-z]:\\[A-Za-z0-9_. \\-]+$/.test(sysRoot) ||
    sysRoot.includes("..")
  ) {
    return null;
  }
  const cleanRoot = sysRoot.replace(/\\+$/, "");
  const fullPath = `${cleanRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  if (!options.skipStatCheck) {
    const check = options.isRegularFile ?? defaultIsTrustedRegularFile;
    if (!check(fullPath)) return null;
  }
  return fullPath;
}

function finalizeSecretBytes(rawBytes: Uint8Array): LocalVaultResolveResult {
  if (rawBytes.byteLength === 0) {
    zeroBuffer(rawBytes);
    return {
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "empty_secret",
      message: "local vault returned an empty secret value",
    };
  }
  if (rawBytes.byteLength > MAX_LOCAL_SECRET_BYTES) {
    zeroBuffer(rawBytes);
    return {
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "secret_too_large",
      message: "local vault secret exceeds maximum allowed byte length",
    };
  }
  let zeroed = false;
  return {
    ok: true,
    bytes: rawBytes,
    zero: () => {
      if (zeroed) return;
      zeroed = true;
      zeroBuffer(rawBytes);
    },
  };
}

function extractStringFieldFromMap(
  map: Record<string, unknown>,
  field: string | undefined,
):
  | { ok: true; bytes: Uint8Array }
  | {
      ok: false;
      reason: "field_not_found" | "empty_secret" | "secret_too_large";
      message: string;
    } {
  let chosen: string | undefined;
  if (field !== undefined) {
    chosen = ownString(map, field);
    if (chosen === undefined) {
      return {
        ok: false,
        reason: "field_not_found",
        message: "requested secret field was not found in local vault payload",
      };
    }
  } else {
    const keys = Object.keys(map).filter((k) => !FORBIDDEN_FIELD_KEYS.has(k));
    if (keys.length === 1) {
      chosen = ownString(map, keys[0]!);
    } else {
      chosen =
        ownString(map, "password") ??
        ownString(map, "value") ??
        ownString(map, "secret");
    }
    if (chosen === undefined) {
      return {
        ok: false,
        reason: "field_not_found",
        message:
          "local vault payload did not contain an unambiguous secret field",
      };
    }
  }
  const bytes = textEncoder.encode(chosen);
  if (bytes.byteLength === 0) {
    zeroBuffer(bytes);
    return {
      ok: false,
      reason: "empty_secret",
      message: "local vault returned an empty secret value",
    };
  }
  if (bytes.byteLength > MAX_LOCAL_SECRET_BYTES) {
    zeroBuffer(bytes);
    return {
      ok: false,
      reason: "secret_too_large",
      message: "local vault secret exceeds maximum allowed byte length",
    };
  }
  return { ok: true, bytes };
}

function trimSingleTrailingNewline(buf: Uint8Array): Uint8Array {
  let end = buf.byteLength;
  if (end > 0 && buf[end - 1] === 0x0a) {
    end -= 1;
    if (end > 0 && buf[end - 1] === 0x0d) {
      end -= 1;
    }
  }
  if (end === buf.byteLength) return new Uint8Array(buf);
  return buf.slice(0, end);
}

/**
 * On-machine credential resolver routing `MachineVaultRef` across the 4 local
 * vault adapters (`hashicorp_vault_agent`, `cyberark_cp`, `conjur`,
 * `windows_credential_manager`) with fail-closed allow-list enforcement,
 * direct no-proxy DNS-pinned transport, and dynamic capability detection.
 */
export class LocalVaultResolver {
  private readonly allowRules: readonly LocalVaultAllowRule[];
  private readonly vaultAgentAddr: string | undefined;
  private readonly cyberarkCliPath: string | undefined;
  private readonly cyberarkAllowedBinaries: readonly string[] | undefined;
  private readonly conjurUrl: string | undefined;
  private readonly conjurAccount: string | undefined;
  private readonly conjurIdentityFile: string | undefined;
  private readonly conjurTokenFile: string | undefined;
  private readonly conjurCaFile: string | undefined;
  private readonly windowsTargetPrefix: string | undefined;
  private readonly defaultTimeoutMs: number;
  private readonly fetchImpl: LocalVaultFetch;
  private readonly execFileImpl: ExecFileRunner;
  private readonly lookupHostImpl: HostLookup;
  private readonly readFileImpl: BoundedFileReader;
  private readonly isRegularFileImpl: FileStatChecker;
  private readonly windowsCredReadImpl: WindowsCredReadFn | undefined;
  private readonly platform: NodeJS.Platform;
  private readonly env: Readonly<Record<string, string | undefined>>;
  private readonly hasCustomExecFile: boolean;
  private readonly hasCustomReadFile: boolean;

  constructor(options: LocalVaultResolverOptions = {}) {
    const deps = options.deps ?? {};
    this.env = deps.env ?? process.env;
    this.platform = deps.platform ?? process.platform;
    // P5-02 & P5-07: default transport uses direct node:http/node:https sockets
    // with zero ambient proxy inheritance and pinned IP dialing.
    this.fetchImpl = deps.fetch ?? defaultDirectFetch;
    this.hasCustomExecFile = deps.execFile !== undefined;
    this.execFileImpl = deps.execFile ?? defaultExecFile;
    this.lookupHostImpl = deps.lookupHost ?? defaultLookupHost;
    this.hasCustomReadFile = deps.readFile !== undefined;
    this.readFileImpl = deps.readFile ?? defaultReadBoundedFile;
    this.isRegularFileImpl = deps.isRegularFile ?? defaultIsTrustedRegularFile;
    this.windowsCredReadImpl = deps.windowsCredRead;

    this.allowRules = parseLocalVaultAllowList(options.allowPrefixes);
    this.vaultAgentAddr =
      options.vaultAgentAddr?.trim() ||
      this.env["VAULT_AGENT_ADDR"]?.trim() ||
      undefined;
    this.cyberarkCliPath =
      options.cyberarkCliPath?.trim() ||
      this.env["CYBERARK_CLI_PATH"]?.trim() ||
      undefined;
    this.cyberarkAllowedBinaries = options.cyberarkAllowedBinaries;
    this.conjurUrl =
      options.conjurUrl?.trim() ||
      this.env["CONJUR_APPLIANCE_URL"]?.trim() ||
      undefined;
    this.conjurAccount =
      options.conjurAccount?.trim() ||
      this.env["CONJUR_ACCOUNT"]?.trim() ||
      undefined;
    this.conjurIdentityFile =
      options.conjurIdentityFile?.trim() ||
      this.env["CONJUR_NETRC_PATH"]?.trim() ||
      undefined;
    this.conjurTokenFile =
      options.conjurTokenFile?.trim() ||
      this.env["CONJUR_AUTHN_TOKEN_FILE"]?.trim() ||
      undefined;
    this.conjurCaFile =
      options.conjurCaFile?.trim() ||
      this.env["CONJUR_CERT_FILE"]?.trim() ||
      undefined;
    this.windowsTargetPrefix = options.windowsTargetPrefix?.trim() || undefined;
    this.defaultTimeoutMs = Math.max(
      1,
      Math.min(options.timeoutMs ?? DEFAULT_VAULT_TIMEOUT_MS, 60_000),
    );
  }

  /**
   * Dynamically determine which local vault kinds are enabled and usable on
   * this machine (for `capabilities.localVaultKinds` / `capabilities.localVaults`,
   * OV6). A kind is advertised ONLY when the machine owner's allow-list has at
   * least one explicit rule for it AND its local adapter prerequisites are met.
   */
  supportedKinds(): MachineVaultKind[] {
    if (this.allowRules.length === 0) return [];
    const hasRuleFor = (kind: MachineVaultKind): boolean =>
      this.allowRules.some((r) => r.kind === kind);

    const supported: MachineVaultKind[] = [];

    // 1. hashicorp_vault_agent
    if (hasRuleFor("hashicorp_vault_agent")) {
      const addr = this.vaultAgentAddr ?? DEFAULT_VAULT_AGENT_ADDR;
      if (this.isSyncLoopbackCandidate(addr)) {
        supported.push("hashicorp_vault_agent");
      }
    }

    // 2. cyberark_cp
    if (hasRuleFor("cyberark_cp") && this.cyberarkCliPath) {
      const check = validateCyberarkCliPath(this.cyberarkCliPath, {
        allowedBinaries: this.cyberarkAllowedBinaries,
        isRegularFile: this.isRegularFileImpl,
        skipStatCheck: this.hasCustomExecFile,
        platform: this.platform,
      });
      if (check.ok) {
        supported.push("cyberark_cp");
      }
    }

    // 3. conjur
    if (
      hasRuleFor("conjur") &&
      this.conjurUrl &&
      (this.conjurIdentityFile || this.conjurTokenFile) &&
      this.isSyncConjurEndpointCandidate(this.conjurUrl)
    ) {
      const authSourceReady =
        this.hasCustomReadFile ||
        (this.conjurTokenFile !== undefined &&
          this.isRegularFileImpl(this.conjurTokenFile)) ||
        (this.conjurIdentityFile !== undefined &&
          this.isRegularFileImpl(this.conjurIdentityFile));
      const caReady =
        this.conjurCaFile === undefined ||
        this.hasCustomReadFile ||
        this.isRegularFileImpl(this.conjurCaFile);
      if (authSourceReady && caReady) {
        supported.push("conjur");
      }
    }

    // 4. windows_credential_manager
    if (
      this.platform === "win32" &&
      hasRuleFor("windows_credential_manager") &&
      (this.windowsTargetPrefix === undefined ||
        isValidAllowPrefix(
          this.windowsTargetPrefix,
          "windows_credential_manager",
        ))
    ) {
      const hasPs =
        this.windowsCredReadImpl !== undefined ||
        resolveWindowsPowerShellPath(this.env, {
          isRegularFile: this.isRegularFileImpl,
          skipStatCheck: this.hasCustomExecFile,
        }) !== null;
      if (hasPs) {
        supported.push("windows_credential_manager");
      }
    }

    return supported;
  }

  /** Check whether `ref` is authorized under the current machine-owner policy & destination. */
  isAuthorized(
    rawRef: unknown,
    destination?: LocalVaultDestination,
  ):
    | { ok: true; ref: MachineVaultRef }
    | {
        ok: false;
        code: "LOCAL_VAULT_REF_NOT_ALLOWED";
        reason: "invalid_ref" | "ref_not_allowed" | "destination_not_allowed";
        message: string;
      } {
    const parsed = parseMachineVaultRef(rawRef);
    if (!parsed.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "invalid_ref",
        message: parsed.message,
      };
    }
    const ref = parsed.value;

    // P5-05: refuse non-KV Vault mounts before even checking rules.
    if (
      ref.kind === "hashicorp_vault_agent" &&
      !isVaultAgentMountAllowed(ref.path)
    ) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "ref_not_allowed",
        message:
          "Vault Agent reads are restricted to KV secret mounts (system and auth mounts are refused)",
      };
    }

    // First check path authorization without destination, then with destination
    // so callers get a clear refusal reason when a destination pin fails (P5-01).
    const pathMatches = this.allowRules.some(
      (rule) =>
        rule.kind === ref.kind &&
        matchesCanonicalPrefix(ref, rule.prefix, this.conjurAccount),
    );
    if (!pathMatches) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "ref_not_allowed",
        message:
          "the requested local vault reference is outside this machine's allow-list",
      };
    }
    const destMatches = matchesVaultAllowPrefix(ref, this.allowRules, {
      conjurAccount: this.conjurAccount,
      destination,
    });
    if (!destMatches) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "destination_not_allowed",
        message:
          "the target origin or application is not permitted for this local vault reference",
      };
    }

    // OV5: dedicated Windows target prefix check when configured.
    if (
      ref.kind === "windows_credential_manager" &&
      this.windowsTargetPrefix !== undefined
    ) {
      if (
        !isValidAllowPrefix(
          this.windowsTargetPrefix,
          "windows_credential_manager",
        ) ||
        !matchesSlashSegmentPrefix(ref.path, this.windowsTargetPrefix)
      ) {
        return {
          ok: false,
          code: "LOCAL_VAULT_REF_NOT_ALLOWED",
          reason: "ref_not_allowed",
          message:
            "Windows Credential Manager target is outside the allowed prefix",
        };
      }
    }

    return { ok: true, ref };
  }

  /**
   * Resolve a `MachineVaultRef` strictly on this machine. Never logs secret
   * bytes or falls back to the control plane.
   */
  async resolve(
    rawRef: unknown,
    options: {
      signal?: AbortSignal;
      timeoutMs?: number;
      destination?: LocalVaultDestination;
    } = {},
  ): Promise<LocalVaultResolveResult> {
    const auth = this.isAuthorized(rawRef, options.destination);
    if (!auth.ok) {
      return auth;
    }
    const ref = auth.ref;

    if (options.signal?.aborted) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "aborted",
        message: "local vault retrieval was aborted",
      };
    }

    const timeoutMs = Math.max(
      1,
      Math.min(options.timeoutMs ?? this.defaultTimeoutMs, 60_000),
    );
    const timer = AbortSignal.timeout(timeoutMs);
    const signal = options.signal
      ? AbortSignal.any([options.signal, timer])
      : timer;

    switch (ref.kind) {
      case "hashicorp_vault_agent":
        return this.resolveHashicorpVaultAgent(ref, signal);
      case "cyberark_cp":
        return this.resolveCyberarkCp(ref, signal, timeoutMs);
      case "conjur":
        return this.resolveConjur(ref, signal);
      case "windows_credential_manager":
        return this.resolveWindowsCredentialManager(ref, signal, timeoutMs);
    }
  }

  private isSyncLoopbackCandidate(rawUrl: string): boolean {
    const trimmed = rawUrl.trim();
    const match = RAW_AUTHORITY_HOST_RE.exec(trimmed);
    if (!match?.[1]) return false;
    const rawHost = match[1].toLowerCase();
    if (rawHost.includes("@")) return false;
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return false;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      (parsed.pathname !== "" && parsed.pathname !== "/")
    ) {
      return false;
    }
    if (rawHost === "[::1]" || rawHost === "localhost") return true;
    return (
      DOTTED_DECIMAL_IPV4_RE.test(rawHost) &&
      isIPv4(rawHost) &&
      rawHost.startsWith("127.")
    );
  }

  private isSyncConjurEndpointCandidate(rawUrl: string): boolean {
    if (this.isSyncLoopbackCandidate(rawUrl)) return true;
    let parsed: URL;
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      return false;
    }
    if (parsed.protocol !== "https:") return false;
    if (
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      (parsed.pathname !== "" && parsed.pathname !== "/")
    ) {
      return false;
    }
    if (!this.conjurCaFile) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    return !METADATA_HOSTS.has(host) && !isMetadataOrUnspecifiedIp(host);
  }

  // Adapter 1: HashiCorp Vault Agent (loopback-only direct HTTP GET, KV only)

  private async resolveHashicorpVaultAgent(
    ref: MachineVaultRef,
    signal: AbortSignal,
  ): Promise<LocalVaultResolveResult> {
    const rawAddr = this.vaultAgentAddr ?? DEFAULT_VAULT_AGENT_ADDR;
    const endpoint = await validateLoopbackEndpoint(
      rawAddr,
      this.lookupHostImpl,
      signal,
    );
    if (!endpoint.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "invalid_endpoint",
        message: endpoint.message,
      };
    }

    const strippedPath = ref.path.replace(/^\/+/, "");
    const segments = strippedPath.split("/");
    if (
      segments.length < 2 ||
      segments.some((s) => s.length === 0 || s === "." || s === "..") ||
      !isVaultAgentMountAllowed(strippedPath)
    ) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "invalid_ref",
        message: "Vault Agent path must target a valid KV secret path",
      };
    }
    const encodedPath = segments.map((s) => encodeURIComponent(s)).join("/");
    const targetUrl = new URL(`/v1/${encodedPath}`, endpoint.url);
    if (
      targetUrl.origin !== endpoint.url.origin ||
      !targetUrl.pathname.startsWith("/v1/")
    ) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "invalid_endpoint",
        message: "constructed Vault Agent URL escaped loopback origin",
      };
    }

    let response: Response;
    try {
      // OV4: never send X-Vault-Token or Authorization; Vault Agent authenticates itself.
      // P5-02 & P5-07: pinned direct no-proxy transport.
      response = await this.fetchImpl(targetUrl.toString(), {
        method: "GET",
        redirect: "manual",
        headers: { Accept: "application/json" },
        signal,
        pinnedIp: endpoint.pinnedIp,
        pinnedFamily: endpoint.pinnedFamily,
      });
    } catch {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: signal.aborted ? "timeout" : "request_failed",
        message: "could not reach local HashiCorp Vault Agent",
      };
    }

    if (response.status >= 300 && response.status < 400) {
      await cancelResponseBody(response);
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "redirect_refused",
        message: "Vault Agent redirect responses are refused",
      };
    }
    if (!response.ok) {
      await cancelResponseBody(response);
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "request_failed",
        message: `Vault Agent returned HTTP ${response.status}`,
      };
    }

    const body = await readBoundedResponseBytes(
      response,
      MAX_VAULT_RESPONSE_BYTES,
      signal,
    );
    if (!body.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: body.reason,
        message:
          body.reason === "response_too_large"
            ? "Vault Agent response exceeded maximum allowed size"
            : "failed to read Vault Agent response",
      };
    }

    const rawBytes = body.bytes;
    try {
      let parsed: unknown;
      try {
        parsed = JSON.parse(textDecoder.decode(rawBytes));
      } catch {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "malformed_response",
          message: "Vault Agent returned malformed JSON",
        };
      }
      if (!isPlainRecord(parsed)) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "malformed_response",
          message: "Vault Agent payload must be a JSON object",
        };
      }
      const outerData = ownRecord(parsed, "data");
      if (!outerData) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "malformed_response",
          message: "Vault Agent payload is missing data object",
        };
      }
      // KV v2 wraps fields in `data.data` alongside `data.metadata` (or `/data/` path).
      const innerData = ownRecord(outerData, "data");
      const hasMetadata = ownRecord(outerData, "metadata") !== undefined;
      const isKv2 =
        innerData !== undefined &&
        (hasMetadata ||
          strippedPath.includes("/data/") ||
          (ref.field !== undefined &&
            ownString(outerData, ref.field) === undefined));
      const secretMap = isKv2 ? innerData : outerData;
      const extracted = extractStringFieldFromMap(secretMap, ref.field);
      if (!extracted.ok) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: extracted.reason,
          message: extracted.message,
        };
      }
      return finalizeSecretBytes(extracted.bytes);
    } finally {
      zeroBuffer(rawBytes);
    }
  }

  // Adapter 2: CyberArk Credential Provider (`CLIPasswordSDK`, no shell) ----

  private async resolveCyberarkCp(
    ref: MachineVaultRef,
    signal: AbortSignal,
    timeoutMs: number,
  ): Promise<LocalVaultResolveResult> {
    const cli = validateCyberarkCliPath(this.cyberarkCliPath, {
      allowedBinaries: this.cyberarkAllowedBinaries,
      isRegularFile: this.isRegularFileImpl,
      skipStatCheck: this.hasCustomExecFile,
      platform: this.platform,
    });
    if (!cli.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: cli.reason,
        message: cli.message,
      };
    }

    const query = parseCyberarkQuery(ref.path);
    if (!query.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: query.reason,
        message: query.message,
      };
    }

    let outputField = "Password";
    if (ref.field !== undefined) {
      const lower = ref.field.toLowerCase();
      if (lower === "password") {
        outputField = "Password";
      } else if (lower === "username") {
        outputField = "PassProps.UserName";
      } else {
        outputField = `PassProps.${ref.field}`;
      }
    }

    // OV3 & P5-03: strict discrete argv array, shell: false, minimal env & cwd.
    const args: readonly string[] = [
      "GetPassword",
      "-p",
      `AppDescs.AppID=${query.appId}`,
      "-p",
      `Query=${query.queryArg}`,
      "-o",
      outputField,
    ];

    let stdout: Uint8Array | null = null;
    let stderr: Uint8Array | null = null;
    try {
      const result = await this.execFileImpl(cli.path, args, {
        shell: false,
        timeoutMs,
        maxBuffer: MAX_VAULT_RESPONSE_BYTES,
        signal,
        env: minimalChildEnv(this.env, this.platform),
        cwd: dirname(cli.path),
      });
      stdout = result.stdout;
      stderr = result.stderr;
      const secretBytes = trimSingleTrailingNewline(stdout);
      return finalizeSecretBytes(secretBytes);
    } catch {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: signal.aborted ? "timeout" : "request_failed",
        message: "CyberArk CLIPasswordSDK failed to retrieve the credential",
      };
    } finally {
      if (stdout) zeroBuffer(stdout);
      if (stderr) zeroBuffer(stderr);
    }
  }

  // Adapter 3: CyberArk Conjur (local identity/token, short-lived authn) ----

  private async resolveConjur(
    ref: MachineVaultRef,
    signal: AbortSignal,
  ): Promise<LocalVaultResolveResult> {
    if (!this.conjurUrl) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "vault_kind_not_enabled",
        message: "Conjur endpoint is not configured on this machine",
      };
    }
    const endpoint = await validateConjurEndpoint(this.conjurUrl, {
      conjurCaFile: this.conjurCaFile,
      lookupHost: this.lookupHostImpl,
      signal,
    });
    if (!endpoint.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: endpoint.reason,
        message: endpoint.message,
      };
    }

    let caPem: string | undefined;
    if (this.conjurCaFile) {
      let caBytes: Uint8Array | null = null;
      try {
        caBytes = await this.readFileImpl(
          this.conjurCaFile,
          MAX_VAULT_FILE_BYTES,
          signal,
        );
        caPem = textDecoder.decode(caBytes);
      } catch {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "invalid_endpoint",
          message: "could not read configured Conjur CA bundle",
        };
      } finally {
        if (caBytes) zeroBuffer(caBytes);
      }
    }

    const parsedTarget = this.parseConjurVariableTarget(ref.path);
    if (!parsedTarget.ok) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "invalid_ref",
        message: parsedTarget.message,
      };
    }
    const { account, variableId } = parsedTarget;
    if (
      account === "." ||
      account === ".." ||
      variableId === "." ||
      variableId === ".."
    ) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "invalid_ref",
        message:
          "Conjur account or variable identifier must not be a dot segment",
      };
    }

    const transportOpts = {
      ...(caPem !== undefined ? { tls: { ca: caPem } } : {}),
      pinnedIp: endpoint.pinnedIp,
      pinnedFamily: endpoint.pinnedFamily,
    };

    let authnTokenBytes: Uint8Array | null = null;
    try {
      const tokenRes = await this.obtainConjurAuthnToken(
        endpoint.url,
        account,
        signal,
        transportOpts,
      );
      if (!tokenRes.ok) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: tokenRes.reason,
          message: tokenRes.message,
        };
      }
      authnTokenBytes = tokenRes.tokenBytes;

      const secretUrl = new URL(
        `/secrets/${encodeURIComponent(account)}/variable/${encodeURIComponent(variableId)}`,
        endpoint.url,
      );
      if (secretUrl.origin !== endpoint.url.origin) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "invalid_endpoint",
          message: "constructed Conjur secret URL escaped configured origin",
        };
      }

      const tokenB64 = Buffer.from(authnTokenBytes).toString("base64");
      let response: Response;
      try {
        response = await this.fetchImpl(secretUrl.toString(), {
          method: "GET",
          redirect: "manual",
          headers: {
            Authorization: `Token token="${tokenB64}"`,
            Accept: "application/octet-stream, text/plain, application/json",
          },
          signal,
          ...transportOpts,
        });
      } catch {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: signal.aborted ? "timeout" : "request_failed",
          message: "could not reach local Conjur endpoint",
        };
      }

      if (response.status >= 300 && response.status < 400) {
        await cancelResponseBody(response);
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "redirect_refused",
          message: "Conjur redirect responses are refused",
        };
      }
      if (!response.ok) {
        await cancelResponseBody(response);
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "request_failed",
          message: `Conjur returned HTTP ${response.status}`,
        };
      }

      const body = await readBoundedResponseBytes(
        response,
        MAX_VAULT_RESPONSE_BYTES,
        signal,
      );
      if (!body.ok) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: body.reason,
          message:
            body.reason === "response_too_large"
              ? "Conjur response exceeded maximum allowed size"
              : "failed to read Conjur response",
        };
      }

      const rawBytes = body.bytes;
      if (ref.field === undefined) {
        return finalizeSecretBytes(rawBytes);
      }
      try {
        let parsed: unknown;
        try {
          parsed = JSON.parse(textDecoder.decode(rawBytes));
        } catch {
          return {
            ok: false,
            code: "LOCAL_VAULT_UNAVAILABLE",
            reason: "malformed_response",
            message:
              "Conjur secret payload is not valid JSON for field extraction",
          };
        }
        if (!isPlainRecord(parsed)) {
          return {
            ok: false,
            code: "LOCAL_VAULT_UNAVAILABLE",
            reason: "malformed_response",
            message: "Conjur JSON payload must be an object",
          };
        }
        const extracted = extractStringFieldFromMap(parsed, ref.field);
        if (!extracted.ok) {
          return {
            ok: false,
            code: "LOCAL_VAULT_UNAVAILABLE",
            reason: extracted.reason,
            message: extracted.message,
          };
        }
        return finalizeSecretBytes(extracted.bytes);
      } finally {
        zeroBuffer(rawBytes);
      }
    } finally {
      if (authnTokenBytes) zeroBuffer(authnTokenBytes);
    }
  }

  private parseConjurVariableTarget(
    rawPath: string,
  ):
    | { ok: true; account: string; variableId: string }
    | { ok: false; message: string } {
    const parts = parseConjurPathParts(rawPath);
    if (!parts) {
      return {
        ok: false,
        message: "Conjur reference must target a variable resource",
      };
    }
    if (parts.qualified && parts.account) {
      if (
        this.conjurAccount !== undefined &&
        this.conjurAccount !== parts.account
      ) {
        return {
          ok: false,
          message: "Conjur reference account does not match configured account",
        };
      }
      return { ok: true, account: parts.account, variableId: parts.variable };
    }
    if (!this.conjurAccount) {
      return {
        ok: false,
        message: "Conjur account is not configured for bare variable path",
      };
    }
    return {
      ok: true,
      account: this.conjurAccount,
      variableId: parts.variable,
    };
  }

  private async obtainConjurAuthnToken(
    baseUrl: URL,
    account: string,
    signal: AbortSignal,
    transportOpts: {
      tls?: { ca?: string };
      pinnedIp: string;
      pinnedFamily: 4 | 6;
    },
  ): Promise<
    | { ok: true; tokenBytes: Uint8Array }
    | { ok: false; reason: LocalVaultFailureReason; message: string }
  > {
    if (this.conjurTokenFile) {
      let tokenBytes: Uint8Array | null = null;
      try {
        tokenBytes = await this.readFileImpl(
          this.conjurTokenFile,
          MAX_VAULT_FILE_BYTES,
          signal,
        );
        const trimmed = trimSingleTrailingNewline(tokenBytes);
        if (!isPlausibleConjurAuthnToken(trimmed)) {
          zeroBuffer(trimmed);
          return {
            ok: false,
            reason: "invalid_identity",
            message: "Conjur authn token file is empty or invalid",
          };
        }
        return { ok: true, tokenBytes: trimmed };
      } catch {
        return {
          ok: false,
          reason: "invalid_identity",
          message: "could not read Conjur authn token file",
        };
      } finally {
        if (tokenBytes) zeroBuffer(tokenBytes);
      }
    }

    if (!this.conjurIdentityFile) {
      return {
        ok: false,
        reason: "invalid_identity",
        message: "Conjur local identity file or token file is not configured",
      };
    }

    let idFileBytes: Uint8Array | null = null;
    let apiKeyBytes: Uint8Array | null = null;
    try {
      try {
        idFileBytes = await this.readFileImpl(
          this.conjurIdentityFile,
          MAX_VAULT_FILE_BYTES,
          signal,
        );
      } catch {
        return {
          ok: false,
          reason: "invalid_identity",
          message: "could not read Conjur local identity file",
        };
      }
      const identity = parseConjurIdentity(idFileBytes, baseUrl);
      if (!identity) {
        return {
          ok: false,
          reason: "invalid_identity",
          message: "no matching machine entry in Conjur identity file",
        };
      }
      apiKeyBytes = identity.apiKeyBytes;

      const authnUrl = new URL(
        `/authn/${encodeURIComponent(account)}/${encodeURIComponent(identity.login)}/authenticate`,
        baseUrl,
      );
      if (authnUrl.origin !== baseUrl.origin) {
        return {
          ok: false,
          reason: "invalid_endpoint",
          message: "constructed Conjur authn URL escaped configured origin",
        };
      }

      let response: Response;
      const authBody = new Uint8Array(apiKeyBytes);
      try {
        response = await this.fetchImpl(authnUrl.toString(), {
          method: "POST",
          redirect: "manual",
          headers: { "Content-Type": "text/plain" },
          body: authBody,
          signal,
          ...transportOpts,
        });
      } catch {
        return {
          ok: false,
          reason: signal.aborted ? "timeout" : "request_failed",
          message: "Conjur authentication request failed",
        };
      } finally {
        zeroBuffer(authBody);
      }

      if (response.status >= 300 && response.status < 400) {
        await cancelResponseBody(response);
        return {
          ok: false,
          reason: "redirect_refused",
          message: "Conjur authentication redirect responses are refused",
        };
      }
      if (!response.ok) {
        await cancelResponseBody(response);
        return {
          ok: false,
          reason: "request_failed",
          message: `Conjur authentication returned HTTP ${response.status}`,
        };
      }
      const tokenBody = await readBoundedResponseBytes(
        response,
        MAX_VAULT_RESPONSE_BYTES,
        signal,
      );
      if (!tokenBody.ok) {
        return {
          ok: false,
          reason: tokenBody.reason,
          message: "failed to read Conjur authn token",
        };
      }
      if (!isPlausibleConjurAuthnToken(tokenBody.bytes)) {
        zeroBuffer(tokenBody.bytes);
        return {
          ok: false,
          reason: "malformed_response",
          message: "Conjur returned an empty or malformed authn token",
        };
      }
      return { ok: true, tokenBytes: tokenBody.bytes };
    } finally {
      if (idFileBytes) zeroBuffer(idFileBytes);
      if (apiKeyBytes) zeroBuffer(apiKeyBytes);
    }
  }

  // Adapter 4: Windows Credential Manager (`CredReadW`, CRED_TYPE_GENERIC) --

  private async resolveWindowsCredentialManager(
    ref: MachineVaultRef,
    signal: AbortSignal,
    timeoutMs: number,
  ): Promise<LocalVaultResolveResult> {
    if (this.platform !== "win32") {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "UNSUPPORTED_PLATFORM",
        message: "Windows Credential Manager is only available on Windows",
      };
    }

    if (this.windowsCredReadImpl) {
      let cred: { username?: string; passwordBytes: Uint8Array } | null;
      try {
        cred = await this.windowsCredReadImpl(ref.path, signal);
      } catch {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: signal.aborted ? "timeout" : "request_failed",
          message: "Windows Credential Manager lookup failed",
        };
      }
      if (!cred) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "request_failed",
          message: "Windows generic credential was not found",
        };
      }
      return this.extractWindowsCredentialField(
        cred.username,
        cred.passwordBytes,
        ref.field,
      );
    }

    const psPath = resolveWindowsPowerShellPath(this.env, {
      isRegularFile: this.isRegularFileImpl,
      skipStatCheck: this.hasCustomExecFile,
    });
    if (!psPath) {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "invalid_binary",
        message: "Windows PowerShell system path is unavailable",
      };
    }

    // Static argv — target name is passed strictly over stdin, never argv,
    // and zero credential values ever appear in argv or logs.
    const args: readonly string[] = [
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      WINDOWS_CRED_READ_ENCODED_COMMAND,
    ];

    let stdout: Uint8Array | null = null;
    let stderr: Uint8Array | null = null;
    try {
      const result = await this.execFileImpl(psPath, args, {
        shell: false,
        timeoutMs,
        maxBuffer: MAX_VAULT_RESPONSE_BYTES,
        signal,
        stdin: ref.path,
        env: minimalChildEnv(this.env, this.platform),
      });
      stdout = result.stdout;
      stderr = result.stderr;
      let parsed: unknown;
      try {
        parsed = JSON.parse(textDecoder.decode(stdout));
      } catch {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "malformed_response",
          message:
            "Windows Credential Manager helper returned malformed output",
        };
      }
      if (!isPlainRecord(parsed)) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "malformed_response",
          message: "Windows Credential Manager helper returned invalid payload",
        };
      }
      const username = ownString(parsed, "u");
      const password = ownString(parsed, "p");
      if (password === undefined) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "malformed_response",
          message: "Windows Credential Manager payload missing password field",
        };
      }
      const passwordBytes = textEncoder.encode(password);
      return this.extractWindowsCredentialField(
        username,
        passwordBytes,
        ref.field,
      );
    } catch {
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: signal.aborted ? "timeout" : "request_failed",
        message: "Windows Credential Manager lookup failed",
      };
    } finally {
      if (stdout) zeroBuffer(stdout);
      if (stderr) zeroBuffer(stderr);
    }
  }

  private extractWindowsCredentialField(
    username: string | undefined,
    passwordBytes: Uint8Array,
    field: string | undefined,
  ): LocalVaultResolveResult {
    if (field === undefined || field.toLowerCase() === "password") {
      return finalizeSecretBytes(passwordBytes);
    }
    try {
      if (field.toLowerCase() === "username") {
        if (!username) {
          return {
            ok: false,
            code: "LOCAL_VAULT_UNAVAILABLE",
            reason: "field_not_found",
            message: "Windows credential did not contain a username",
          };
        }
        return finalizeSecretBytes(textEncoder.encode(username));
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(textDecoder.decode(passwordBytes));
      } catch {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "field_not_found",
          message: "requested field was not found in Windows credential blob",
        };
      }
      if (!isPlainRecord(parsed)) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "field_not_found",
          message: "requested field was not found in Windows credential blob",
        };
      }
      const extracted = extractStringFieldFromMap(parsed, field);
      if (!extracted.ok) {
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: extracted.reason,
          message: extracted.message,
        };
      }
      return finalizeSecretBytes(extracted.bytes);
    } finally {
      zeroBuffer(passwordBytes);
    }
  }
}
