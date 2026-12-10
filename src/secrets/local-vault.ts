/**
 * On-machine credential retrieval adapters (RPA plan package P5-09b,
 * BOFF-16845; contracts/README.md §44.4 & §52.2; threat review document 28
 * OV1–OV6).
 *
 * Supported local vault kinds (matching `wspace-integrations-svc` P5-09a):
 * - `hashicorp_vault_agent`: HTTP GET to local Vault Agent ONLY (loopback
 *   `127.0.0.1`, `[::1]`, or loopback-verified `localhost`), no redirects,
 *   no token sent by the desk, bounded response size, KV v1/v2 `path` + `field`.
 * - `cyberark_cp`: `execFile` with `shell: false` invoking a machine-owner-
 *   configured, allowlisted `CLIPasswordSDK` binary with a strict argument
 *   array and validated `AppID`/`Safe`/`Folder`/`Object` fields, bounded stdout.
 * - `conjur`: local Conjur identity / loopback or CA-verified Conjur endpoint
 *   with short-lived authn token (zeroed immediately in `finally`), no
 *   redirects, bounded response size, strict `path` + `field` extraction.
 * - `windows_credential_manager`: Windows `CredReadW` (`CRED_TYPE_GENERIC`
 *   only) via full-path `powershell.exe` C# P/Invoke (or injected native
 *   helper) with target passed over stdin (never argv), strict target prefix
 *   validation, clean `UNSUPPORTED_PLATFORM` failure on non-Windows.
 *
 * Security invariants:
 * - Zero shell execution (`shell: false` everywhere).
 * - Zero control-plane fallback: local failures return `LOCAL_VAULT_UNAVAILABLE`
 *   or `LOCAL_VAULT_REF_NOT_ALLOWED` and never call `desk.secret.redeem`.
 * - Fail-closed machine-owner allow-list (`desk.local-vault.allow`): empty or
 *   unmatched prefixes are refused with `LOCAL_VAULT_REF_NOT_ALLOWED`.
 * - Mutable `Uint8Array` secret buffers and intermediate raw response/stdout
 *   buffers are zeroed (`fill(0)`) in `finally` blocks.
 * - Zero secret values, tokens, stderr, or response bodies are logged or
 *   included in error messages.
 */
import { execFile as nodeExecFile } from "node:child_process";
import { lookup as dnsLookup } from "node:dns/promises";
import { statSync } from "node:fs";
import { open as fsOpen } from "node:fs/promises";
import { isIPv4, isIPv6 } from "node:net";
import { basename, isAbsolute, resolve as resolvePath } from "node:path";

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

/** Local vault error codes (contract §50 & §52.2). */
export type LocalVaultErrorCode =
  "LOCAL_VAULT_UNAVAILABLE" | "LOCAL_VAULT_REF_NOT_ALLOWED";

/** Structured reason codes for local vault failures. */
export type LocalVaultFailureReason =
  | "invalid_ref"
  | "ref_not_allowed"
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
  /** Comma- or newline-separated allow-list of `<kind>:<prefix>` or `<prefix>`. */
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
  },
) => Promise<{ stdout: Uint8Array; stderr: Uint8Array }>;

/** Custom `fetch` signature (supports Bun TLS CA option when provided). */
export type LocalVaultFetch = (
  url: string,
  init: RequestInit & { tls?: { ca?: string } },
) => Promise<Response>;

/** Custom DNS lookup signature returning resolved IP strings for a hostname. */
export type HostLookup = (hostname: string) => Promise<readonly string[]>;

/** Custom file reader returning bounded bytes (used for Conjur identity/token/CA). */
export type BoundedFileReader = (
  filePath: string,
  maxBytes: number,
) => Promise<Uint8Array>;

/** Custom file existence / regular-file check (used for capability detection). */
export type FileStatChecker = (filePath: string) => boolean;

/** Optional direct native Windows `CredReadW` hook (for tests or native addon). */
export type WindowsCredReadFn = (
  target: string,
  signal: AbortSignal,
) => Promise<{ username?: string; passwordBytes: Uint8Array } | null>;

/** Machine-owner local vault configuration (from local config / env / options). */
export interface LocalVaultConfig {
  /** Machine owner's allow-list of vault path prefixes (`desk.local-vault.allow`). */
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

/** Parsed allow-list rule scoped either to one vault kind or any vault kind. */
export interface LocalVaultAllowRule {
  kind?: MachineVaultKind;
  prefix: string;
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
 * Accepts either a comma/newline-delimited string or an array of strings.
 * Each entry is either `<kind>:<prefix>` (scoped to one vault kind) or a bare
 * `<prefix>` (applies to any vault kind). Invalid, empty, wildcard (`*`),
 * root-only (`/`), or traversal (`..`) entries are ignored fail-closed.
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
    if (trimmed.length === 0 || trimmed.length > MAX_VAULT_PATH + 40) continue;
    if (hasControlChars(trimmed)) continue;

    let kind: MachineVaultKind | undefined;
    let prefix = trimmed;
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx > 0) {
      const candidateKind = trimmed.slice(0, colonIdx);
      if (isMachineVaultKind(candidateKind)) {
        kind = candidateKind;
        prefix = trimmed.slice(colonIdx + 1);
      }
    }
    if (!isValidAllowPrefix(prefix, kind)) continue;
    rules.push(kind ? { kind, prefix } : { prefix });
  }
  return rules;
}

function isValidAllowPrefix(
  prefix: string,
  kind: MachineVaultKind | undefined,
): boolean {
  if (prefix.length === 0 || prefix.length > MAX_VAULT_PATH) return false;
  if (prefix === "*" || prefix === "/" || prefix === "." || prefix === "..") {
    return false;
  }
  if (hasControlChars(prefix) || prefix.includes("*")) return false;
  if (!MACHINE_VAULT_PATH_RE.test(prefix)) return false;
  if (
    kind !== undefined &&
    kind !== "cyberark_cp" &&
    !MACHINE_VAULT_PATH_NO_SEMI_EQ_RE.test(prefix)
  ) {
    return false;
  }
  return true;
}

/**
 * Boundary-aware prefix check so `secret/data/erp` matches `secret/data/erp`
 * and `secret/data/erp/bot1`, NEVER `secret/data/erp-admin/bot1`.
 */
export function matchesVaultAllowPrefix(
  ref: MachineVaultRef,
  rules: readonly LocalVaultAllowRule[],
): boolean {
  if (rules.length === 0) return false;
  for (const rule of rules) {
    if (rule.kind !== undefined && rule.kind !== ref.kind) continue;
    if (matchesSinglePrefix(ref.kind, ref.path, rule.prefix)) return true;
  }
  return false;
}

function matchesSinglePrefix(
  kind: MachineVaultKind,
  path: string,
  prefix: string,
): boolean {
  if (path === prefix) return true;
  const last = prefix[prefix.length - 1];
  if (
    last === "/" ||
    last === ":" ||
    last === ";" ||
    last === "-" ||
    last === "_" ||
    last === "."
  ) {
    return path.startsWith(prefix);
  }
  if (kind === "cyberark_cp") {
    return path.startsWith(`${prefix};`);
  }
  if (kind === "conjur") {
    return path.startsWith(`${prefix}/`) || path.startsWith(`${prefix}:`);
  }
  return path.startsWith(`${prefix}/`);
}

function isLoopbackIp(ip: string): boolean {
  const normalized = ip
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (normalized === "::1" || normalized === "0:0:0:0:0:0:0:1") return true;
  if (normalized.startsWith("::ffff:")) {
    const mapped = normalized.slice(7);
    return isIPv4(mapped) && mapped.startsWith("127.");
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
  if (normalized.startsWith("169.254.") || normalized.startsWith("0.")) {
    return true;
  }
  if (normalized.startsWith("fe80:") || normalized.startsWith("fd00:ec2:")) {
    return true;
  }
  if (normalized.startsWith("::ffff:")) {
    return isMetadataOrUnspecifiedIp(normalized.slice(7));
  }
  return false;
}

/**
 * Strictly validate a loopback-only HTTP(S) base URL (for Vault Agent, OV4).
 * Rejects non-loopback hosts, embedded credentials, queries, hashes, non-root
 * paths, obfuscated IPv4 literals (hex/octal/decimal/shorthand), and DNS
 * rebinding of `localhost` to non-loopback addresses.
 */
export async function validateLoopbackEndpoint(
  rawUrl: string,
  lookupHost: HostLookup = defaultLookupHost,
): Promise<
  | { ok: true; url: URL }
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

  // Strictly accept only canonical loopback IPv4 literal (127.0.0.1 or
  // 127.x.y.z dotted decimal without octal/hex/shorthand tricks), [::1], or
  // exact `localhost` verified via lookupHost to resolve exclusively to loopback.
  if (rawHost === "[::1]") {
    const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "");
    if (cleanHost !== "::1") {
      return fail("local vault endpoint must be a loopback address");
    }
    return { ok: true, url: parsed };
  }
  if (DOTTED_DECIMAL_IPV4_RE.test(rawHost)) {
    if (!isIPv4(rawHost) || !rawHost.startsWith("127.")) {
      return fail("local vault endpoint must be a loopback address");
    }
    return { ok: true, url: parsed };
  }
  if (rawHost === "localhost") {
    let addresses: readonly string[];
    try {
      addresses = await lookupHost("localhost");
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
    return { ok: true, url: parsed };
  }

  return fail(
    "local vault endpoint must be a loopback address (127.0.0.1, [::1], or localhost)",
  );
}

/**
 * Validate a Conjur endpoint URL:
 * - Loopback (`127.0.0.1`, `[::1]`, loopback-verified `localhost`) allows `http:` or `https:`.
 * - Non-loopback requires `https:` AND a machine-owner-configured CA bundle
 *   (`conjurCaFile`) AND rejects cloud metadata / unspecified / link-local hosts.
 */
export async function validateConjurEndpoint(
  rawUrl: string,
  options: { conjurCaFile?: string; lookupHost?: HostLookup } = {},
): Promise<
  | { ok: true; url: URL; isLoopback: boolean }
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
  const loopbackCheck = await validateLoopbackEndpoint(trimmed, lookup);
  if (loopbackCheck.ok) {
    return { ok: true, url: loopbackCheck.url, isLoopback: true };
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
  if (!options.conjurCaFile || options.conjurCaFile.trim().length === 0) {
    return fail(
      "non-loopback Conjur endpoint requires a machine-owner-configured CA bundle",
    );
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (METADATA_HOSTS.has(host) || isMetadataOrUnspecifiedIp(host)) {
    return fail("Conjur endpoint host is not allowed");
  }
  if (!isIPv4(host) && !isIPv6(host)) {
    try {
      const resolved = await lookup(host);
      if (
        resolved.length === 0 ||
        resolved.some((addr) => isMetadataOrUnspecifiedIp(addr))
      ) {
        return fail("Conjur endpoint resolved to a disallowed address");
      }
    } catch {
      return fail("could not resolve Conjur endpoint host");
    }
  }
  return { ok: true, url: parsed, isLoopback: false };
}

/**
 * Validate a machine-owner-configured CyberArk `CLIPasswordSDK` binary path.
 * Must be absolute, free of traversal/control chars, have an allowlisted
 * basename (`CLIPasswordSDK` or `CLIPasswordSDK.exe`), and if
 * `allowedBinaries` is provided, match an entry in that allowlist.
 */
export function validateCyberarkCliPath(
  rawPath: string | undefined,
  options: {
    allowedBinaries?: readonly string[];
    isRegularFile?: FileStatChecker;
    skipStatCheck?: boolean;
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
  const isWinAbs = /^[A-Za-z]:\\/.test(trimmed);
  if (!isAbsolute(trimmed) && !isWinAbs) {
    return fail("CyberArk CLIPasswordSDK binary path must be absolute");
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
    const checkFile = options.isRegularFile ?? defaultIsRegularFile;
    if (!checkFile(trimmed)) {
      return fail("CyberArk CLIPasswordSDK binary does not exist");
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
 * Parse a Conjur `.netrc` / identity file matching the configured appliance
 * URL or host, returning mutable UTF-8 bytes for `password` so the caller can
 * zero them in `finally`.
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
  const normalizedHost = targetUrl.hostname.toLowerCase();
  const normalizedAuthn = `${normalizedOrigin}/authn`;

  let currentMachine = "";
  let login = "";
  let password = "";

  const matchesTarget = (machine: string): boolean => {
    const clean = machine.trim().toLowerCase().replace(/\/+$/, "");
    if (!clean) return false;
    if (
      clean === normalizedHost ||
      clean === normalizedOrigin ||
      clean === normalizedAuthn
    ) {
      return true;
    }
    try {
      const mUrl = new URL(clean);
      return mUrl.origin.toLowerCase() === normalizedOrigin;
    } catch {
      return false;
    }
  };

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === "machine" && i + 1 < tokens.length) {
      if (matchesTarget(currentMachine) && login && password) {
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
  if (matchesTarget(currentMachine) && login && password) {
    return { login, apiKeyBytes: textEncoder.encode(password) };
  }
  return null;
}

/**
 * Read a Fetch `Response` body up to `maxBytes` into a single mutable
 * `Uint8Array`. Cancels the stream and zeroes partial buffers immediately on
 * overflow.
 */
async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
): Promise<
  | { ok: true; bytes: Uint8Array }
  | { ok: false; reason: "response_too_large" | "request_failed" }
> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await response.body?.cancel();
      } catch {
        /* ignore cancel errors */
      }
      return { ok: false, reason: "response_too_large" };
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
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
      return { ok: false, reason: "request_failed" };
    } finally {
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
    return { ok: false, reason: "request_failed" };
  }
}

async function defaultLookupHost(hostname: string): Promise<readonly string[]> {
  const entries = await dnsLookup(hostname, { all: true });
  return entries.map((entry) => entry.address);
}

function defaultIsRegularFile(filePath: string): boolean {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

async function defaultReadBoundedFile(
  filePath: string,
  maxBytes: number,
): Promise<Uint8Array> {
  const handle = await fsOpen(filePath, "r");
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new Error("not a regular file");
    }
    if (st.size > maxBytes) {
      throw new Error("file exceeds maximum allowed size");
    }
    const buf = new Uint8Array(Math.min(st.size, maxBytes) + 1);
    let total = 0;
    while (total < buf.byteLength) {
      const { bytesRead } = await handle.read(
        buf,
        total,
        buf.byteLength - total,
        total,
      );
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        zeroBuffer(buf);
        throw new Error("file exceeds maximum allowed size");
      }
    }
    const exact = buf.slice(0, total);
    zeroBuffer(buf);
    return exact;
  } finally {
    await handle.close();
  }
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
): string | null {
  const sysRoot = (env["SystemRoot"] ?? env["SYSTEMROOT"] ?? "").trim();
  if (!sysRoot || !/^[A-Za-z]:\\[A-Za-z0-9_. \\-]+$/.test(sysRoot)) {
    return null;
  }
  const cleanRoot = sysRoot.replace(/\\+$/, "");
  return `${cleanRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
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
 * `windows_credential_manager`) with fail-closed allow-list enforcement and
 * dynamic capability detection.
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
    this.fetchImpl =
      deps.fetch ?? ((url, init) => fetch(url, init as RequestInit));
    this.hasCustomExecFile = deps.execFile !== undefined;
    this.execFileImpl = deps.execFile ?? defaultExecFile;
    this.lookupHostImpl = deps.lookupHost ?? defaultLookupHost;
    this.hasCustomReadFile = deps.readFile !== undefined;
    this.readFileImpl = deps.readFile ?? defaultReadBoundedFile;
    this.isRegularFileImpl = deps.isRegularFile ?? defaultIsRegularFile;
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
   * OV6). A kind is advertised ONLY when the machine owner's allow-list permits
   * at least one prefix for it AND its local adapter prerequisites are met.
   */
  supportedKinds(): MachineVaultKind[] {
    if (this.allowRules.length === 0) return [];
    const hasRuleFor = (kind: MachineVaultKind): boolean =>
      this.allowRules.some((r) => r.kind === undefined || r.kind === kind);
    const hasExplicitRuleFor = (kind: MachineVaultKind): boolean =>
      this.allowRules.some((r) => r.kind === kind);

    const supported: MachineVaultKind[] = [];

    // 1. hashicorp_vault_agent
    if (hasRuleFor("hashicorp_vault_agent")) {
      const addr =
        this.vaultAgentAddr ??
        (hasExplicitRuleFor("hashicorp_vault_agent")
          ? DEFAULT_VAULT_AGENT_ADDR
          : undefined);
      if (addr && this.isSyncLoopbackCandidate(addr)) {
        supported.push("hashicorp_vault_agent");
      }
    }

    // 2. cyberark_cp
    if (hasRuleFor("cyberark_cp") && this.cyberarkCliPath) {
      const check = validateCyberarkCliPath(this.cyberarkCliPath, {
        allowedBinaries: this.cyberarkAllowedBinaries,
        isRegularFile: this.isRegularFileImpl,
        skipStatCheck: this.hasCustomExecFile,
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
        this.hasCustomExecFile ||
        resolveWindowsPowerShellPath(this.env) !== null;
      if (hasPs) {
        supported.push("windows_credential_manager");
      }
    }

    return supported;
  }

  /**
   * Resolve a `MachineVaultRef` strictly on this machine. Never logs secret
   * bytes or falls back to the control plane.
   */
  async resolve(
    rawRef: unknown,
    options: { signal?: AbortSignal; timeoutMs?: number } = {},
  ): Promise<LocalVaultResolveResult> {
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

    // OV2: fail-closed machine-owner allow-list check before touching any vault.
    if (!matchesVaultAllowPrefix(ref, this.allowRules)) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "ref_not_allowed",
        message:
          "the requested local vault reference is outside this machine's allow-list",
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
        !matchesSinglePrefix(
          "windows_credential_manager",
          ref.path,
          this.windowsTargetPrefix,
        )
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
      parsed.hash !== ""
    ) {
      return false;
    }
    if (!this.conjurCaFile) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    return !METADATA_HOSTS.has(host) && !isMetadataOrUnspecifiedIp(host);
  }

  // Adapter 1: HashiCorp Vault Agent (loopback-only HTTP GET, no token) -----

  private async resolveHashicorpVaultAgent(
    ref: MachineVaultRef,
    signal: AbortSignal,
  ): Promise<LocalVaultResolveResult> {
    const rawAddr = this.vaultAgentAddr ?? DEFAULT_VAULT_AGENT_ADDR;
    const endpoint = await validateLoopbackEndpoint(
      rawAddr,
      this.lookupHostImpl,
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
      segments.length === 0 ||
      segments.some((s) => s.length === 0 || s === "." || s === "..")
    ) {
      return {
        ok: false,
        code: "LOCAL_VAULT_REF_NOT_ALLOWED",
        reason: "invalid_ref",
        message: "Vault Agent path contains invalid segments",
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
      response = await this.fetchImpl(targetUrl.toString(), {
        method: "GET",
        redirect: "manual",
        headers: { Accept: "application/json" },
        signal,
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
      return {
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "redirect_refused",
        message: "Vault Agent redirect responses are refused",
      };
    }
    if (!response.ok) {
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

    // OV3: strict discrete argv array, shell: false.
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

    // Parse `<account>:variable:<id>` or bare `<id>` with configured account.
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

    const tlsOption = caPem !== undefined ? { tls: { ca: caPem } } : {};

    let authnTokenBytes: Uint8Array | null = null;
    try {
      const tokenRes = await this.obtainConjurAuthnToken(
        endpoint.url,
        account,
        signal,
        tlsOption,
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
          ...tlsOption,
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
        return {
          ok: false,
          code: "LOCAL_VAULT_UNAVAILABLE",
          reason: "redirect_refused",
          message: "Conjur redirect responses are refused",
        };
      }
      if (!response.ok) {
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
    const firstColon = rawPath.indexOf(":");
    if (firstColon > 0) {
      const secondColon = rawPath.indexOf(":", firstColon + 1);
      if (secondColon <= firstColon + 1) {
        return {
          ok: false,
          message: "Conjur resource identifier is malformed",
        };
      }
      const account = rawPath.slice(0, firstColon);
      const resourceKind = rawPath.slice(firstColon + 1, secondColon);
      const variableId = rawPath.slice(secondColon + 1);
      if (resourceKind !== "variable" || variableId.length === 0) {
        return {
          ok: false,
          message: "Conjur reference must target a variable resource",
        };
      }
      if (this.conjurAccount !== undefined && this.conjurAccount !== account) {
        return {
          ok: false,
          message: "Conjur reference account does not match configured account",
        };
      }
      return { ok: true, account, variableId };
    }
    if (!this.conjurAccount) {
      return {
        ok: false,
        message: "Conjur account is not configured for bare variable path",
      };
    }
    return { ok: true, account: this.conjurAccount, variableId: rawPath };
  }

  private async obtainConjurAuthnToken(
    baseUrl: URL,
    account: string,
    signal: AbortSignal,
    tlsOption: { tls?: { ca?: string } },
  ): Promise<
    | { ok: true; tokenBytes: Uint8Array }
    | { ok: false; reason: LocalVaultFailureReason; message: string }
  > {
    // Prefer a short-lived rotated token file from a local Conjur Authenticator
    // sidecar/agent when configured.
    if (this.conjurTokenFile) {
      let tokenBytes: Uint8Array | null = null;
      try {
        tokenBytes = await this.readFileImpl(
          this.conjurTokenFile,
          MAX_VAULT_FILE_BYTES,
        );
        const trimmed = trimSingleTrailingNewline(tokenBytes);
        if (trimmed.byteLength === 0) {
          zeroBuffer(trimmed);
          return {
            ok: false,
            reason: "invalid_identity",
            message: "Conjur authn token file is empty",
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
          ...tlsOption,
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
        return {
          ok: false,
          reason: "redirect_refused",
          message: "Conjur authentication redirect responses are refused",
        };
      }
      if (!response.ok) {
        return {
          ok: false,
          reason: "request_failed",
          message: `Conjur authentication returned HTTP ${response.status}`,
        };
      }
      const tokenBody = await readBoundedResponseBytes(
        response,
        MAX_VAULT_RESPONSE_BYTES,
      );
      if (!tokenBody.ok) {
        return {
          ok: false,
          reason: tokenBody.reason,
          message: "failed to read Conjur authn token",
        };
      }
      if (tokenBody.bytes.byteLength === 0) {
        zeroBuffer(tokenBody.bytes);
        return {
          ok: false,
          reason: "malformed_response",
          message: "Conjur returned an empty authn token",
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

    // Native/injected CredReadW path.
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

    const psPath = resolveWindowsPowerShellPath(this.env);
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
