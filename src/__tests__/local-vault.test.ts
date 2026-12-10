/**
 * On-machine credential retrieval adapters (`src/secrets/local-vault.ts`),
 * P2-17c resolver wiring, dynamic capability reporting, and security
 * invariants (RPA plan package P5-09b, BOFF-16845; OV1–OV6).
 */
import { rmSync } from "node:fs";

import { afterEach, describe, expect, it } from "bun:test";

import {
  DESKTOP_SCRIPT_SCHEMA_HASH,
  type DesktopUiScript,
  type DesktopUiStep,
} from "@burdenoff/ui-engine/script";
import type {
  DeskAction,
  DeskBackend,
  DeskBackendResult,
  DeskJobEvent,
  DeskJobEventEnvelope,
  DeskWindow,
} from "@vibecontrols/plugin-sdk/desk";
import { createMemoryDeskBackend } from "@vibecontrols/plugin-sdk/desk/testing";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import { ConsentStore } from "../consent.js";
import {
  DESK_CONFIG,
  type DeskAppInfo,
  DeskManager,
  type DeskSafetyHooks,
} from "../manager.js";
import { DeskRemote } from "../remote.js";
import { DeskRunner } from "../run.js";
import type { JobBridge } from "../run-events.js";
import { DeskSafety } from "../safety.js";
import {
  JobSecretResolver,
  SECRET_REDACTED,
  SecretScrubber,
} from "../secret.js";
import {
  type ExecFileRunner,
  isMachineVaultKind,
  LocalVaultResolver,
  MACHINE_VAULT_KINDS,
  type MachineVaultRef,
  matchesVaultAllowPrefix,
  MAX_VAULT_RESPONSE_BYTES,
  parseCyberarkQuery,
  parseLocalVaultAllowList,
  parseMachineVaultRef,
  validateConjurEndpoint,
  validateCyberarkCliPath,
  validateLoopbackEndpoint,
} from "../secrets/local-vault.js";
import { fakeHost, solidPng, tempDir } from "./helpers.js";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const fn of cleanups.splice(0)) fn();
});

const decoder = new TextDecoder();
const encoder = new TextEncoder();

const BOUNDS = { x: 0, y: 0, w: 800, h: 600 };

const win = (over: Partial<DeskWindow> = {}): DeskWindow => ({
  app: "notepad.exe",
  title: "Untitled - Notepad",
  processName: "notepad.exe",
  bounds: BOUNDS,
  state: "normal",
  focused: true,
  ...over,
});

const uiaTarget = (app = "notepad.exe") => ({
  methods: [
    {
      kind: "uia" as const,
      app,
      path: [
        { role: "Window", name: "Untitled - Notepad" },
        { role: "Edit", name: "Text editor" },
      ],
    },
  ],
});

const desktopScript = (
  steps: DesktopUiStep[],
  extra: Partial<DesktopUiScript> = {},
): DesktopUiScript => ({
  scriptVersion: 1,
  surface: "desktop",
  steps,
  ...extra,
});

function jsonResponse(
  body: unknown,
  status = 200,
  headers?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

// 1. MachineVaultRef & allow-list validation ---------------------------------

describe("parseMachineVaultRef and allow-list validation (OV2, OV3)", () => {
  it("accepts all four P5-09a contract machineVaultRef shapes", () => {
    const valid: MachineVaultRef[] = [
      {
        kind: "hashicorp_vault_agent",
        path: "secret/data/erp/bot1",
        field: "password",
      },
      {
        kind: "cyberark_cp",
        path: "AppID=fluidgrids;Safe=ERP_Bots;Folder=Root;Object=sap-bot1",
      },
      { kind: "conjur", path: "prod:variable:erp/bot1@svc", field: "secret" },
      { kind: "windows_credential_manager", path: "FluidGrids/ERP-Bot1" },
    ];
    for (const ref of valid) {
      expect(isMachineVaultKind(ref.kind)).toBe(true);
      expect(parseMachineVaultRef(ref)).toEqual({ ok: true, value: ref });
    }
    expect(MACHINE_VAULT_KINDS).toEqual([
      "hashicorp_vault_agent",
      "cyberark_cp",
      "conjur",
      "windows_credential_manager",
    ]);
  });

  it("refuses malformed, traversal, shell-injection, flag-injection, and prototype-key refs", () => {
    const invalid: unknown[] = [
      null,
      "hashicorp_vault_agent",
      { kind: "aws_sm", path: "secret/a" },
      { kind: "conjur", path: "erp/bot", extra: "bad" },
      { kind: "conjur", path: "" },
      { kind: "conjur", path: "a".repeat(513) },
      { kind: "hashicorp_vault_agent", path: "secret/../other" },
      { kind: "hashicorp_vault_agent", path: "../other" },
      { kind: "hashicorp_vault_agent", path: "secret/.." },
      { kind: "hashicorp_vault_agent", path: ".." },
      { kind: "hashicorp_vault_agent", path: "secret//erp" },
      { kind: "hashicorp_vault_agent", path: "secret/my bot" },
      { kind: "hashicorp_vault_agent", path: "secret/a;b" },
      { kind: "conjur", path: "erp/a=b" },
      { kind: "windows_credential_manager", path: "a;b" },
      { kind: "cyberark_cp", path: "AppID=$(id)" },
      { kind: "cyberark_cp", path: "AppID=`id`" },
      { kind: "conjur", path: "erp/bot|cat" },
      { kind: "hashicorp_vault_agent", path: "-flag" },
      { kind: "cyberark_cp", path: "--AppID=fg;Safe=ERP;Object=bot1" },
      { kind: "hashicorp_vault_agent", path: "secret/a", field: "" },
      {
        kind: "hashicorp_vault_agent",
        path: "secret/a",
        field: "f".repeat(129),
      },
      { kind: "hashicorp_vault_agent", path: "secret/a", field: "-o" },
      { kind: "hashicorp_vault_agent", path: "secret/a", field: "a/b" },
      { kind: "hashicorp_vault_agent", path: "secret/a", field: "__proto__" },
      { kind: "hashicorp_vault_agent", path: "secret/a", field: "constructor" },
      { kind: "hashicorp_vault_agent", path: "secret/a", field: "prototype" },
      { kind: "hashicorp_vault_agent", path: "secret/a\n" },
    ];
    for (const candidate of invalid) {
      const parsed = parseMachineVaultRef(candidate);
      expect(parsed.ok).toBe(false);
      if (!parsed.ok) {
        expect(parsed.code).toBe("LOCAL_VAULT_REF_NOT_ALLOWED");
      }
    }
  });

  it("enforces fail-closed boundary-aware allow-list prefix matching", () => {
    expect(parseLocalVaultAllowList(undefined)).toEqual([]);
    expect(
      parseLocalVaultAllowList("*, /, ., .., secret/../bad, bad*prefix"),
    ).toEqual([]);

    const rules = parseLocalVaultAllowList([
      "hashicorp_vault_agent:secret/data/erp",
      "cyberark_cp:AppID=fluidgrids;Safe=ERP_Bots",
      "conjur:prod:variable:erp/",
      "windows_credential_manager:FluidGrids/",
    ]);
    expect(rules.length).toBe(4);

    // Exact & child matches succeed
    expect(
      matchesVaultAllowPrefix(
        { kind: "hashicorp_vault_agent", path: "secret/data/erp" },
        rules,
      ),
    ).toBe(true);
    expect(
      matchesVaultAllowPrefix(
        { kind: "hashicorp_vault_agent", path: "secret/data/erp/bot1" },
        rules,
      ),
    ).toBe(true);
    // Sibling prefix must NOT match (boundary-aware)
    expect(
      matchesVaultAllowPrefix(
        { kind: "hashicorp_vault_agent", path: "secret/data/erp-admin/bot1" },
        rules,
      ),
    ).toBe(false);
    // Wrong kind must NOT match
    expect(
      matchesVaultAllowPrefix(
        { kind: "conjur", path: "secret/data/erp/bot1" },
        rules,
      ),
    ).toBe(false);
    // CyberArk boundary with ';'
    expect(
      matchesVaultAllowPrefix(
        {
          kind: "cyberark_cp",
          path: "AppID=fluidgrids;Safe=ERP_Bots;Folder=Root;Object=sap",
        },
        rules,
      ),
    ).toBe(true);
    expect(
      matchesVaultAllowPrefix(
        {
          kind: "cyberark_cp",
          path: "AppID=fluidgrids;Safe=ERP_Bots_Admin;Folder=Root;Object=sap",
        },
        rules,
      ),
    ).toBe(false);
    // Conjur & Windows prefixes
    expect(
      matchesVaultAllowPrefix(
        { kind: "conjur", path: "prod:variable:erp/bot1@svc" },
        rules,
      ),
    ).toBe(true);
    expect(
      matchesVaultAllowPrefix(
        { kind: "windows_credential_manager", path: "FluidGrids/ERP-Bot1" },
        rules,
      ),
    ).toBe(true);
    expect(
      matchesVaultAllowPrefix(
        { kind: "windows_credential_manager", path: "TERMSRV/prod-host" },
        rules,
      ),
    ).toBe(false);
  });
});

// 2. Adapter 1: HashiCorp Vault Agent ----------------------------------------

describe("hashicorp_vault_agent adapter (OV4, SSRF, KV v1/v2)", () => {
  it("fetches KV v2 and KV v1 secrets over loopback without sending any auth token and zeroes buffers", async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const resolver = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async (url, init) => {
          requests.push({ url, init });
          if (url.includes("/v1/secret/data/erp/bot1")) {
            return jsonResponse({
              data: {
                data: { password: "Vault-KV2-Secret!42", username: "bot1" },
                metadata: { version: 3 },
              },
            });
          }
          if (url.includes("/v1/secret/legacy/bot2")) {
            return jsonResponse({
              data: { value: "Vault-KV1-Secret!99" },
            });
          }
          return new Response("not found", { status: 404 });
        },
      },
    });

    const kv2 = await resolver.resolve({
      kind: "hashicorp_vault_agent",
      path: "secret/data/erp/bot1",
      field: "password",
    });
    expect(kv2.ok).toBe(true);
    if (kv2.ok) {
      expect(decoder.decode(kv2.bytes)).toBe("Vault-KV2-Secret!42");
      kv2.zero();
      expect([...kv2.bytes].every((b) => b === 0)).toBe(true);
    }

    const kv1 = await resolver.resolve({
      kind: "hashicorp_vault_agent",
      path: "secret/legacy/bot2",
    });
    expect(kv1.ok).toBe(true);
    if (kv1.ok) {
      expect(decoder.decode(kv1.bytes)).toBe("Vault-KV1-Secret!99");
      kv1.zero();
    }

    expect(requests.length).toBe(2);
    for (const req of requests) {
      expect(req.init.method).toBe("GET");
      expect(req.init.redirect).toBe("manual");
      const headers = new Headers(req.init.headers);
      expect(headers.get("x-vault-token")).toBeNull();
      expect(headers.get("authorization")).toBeNull();
    }
  });

  it("supports [::1] and loopback-verified localhost endpoints", async () => {
    const v6 = await validateLoopbackEndpoint("http://[::1]:8200");
    expect(v6.ok).toBe(true);

    const lh = await validateLoopbackEndpoint(
      "http://localhost:8200",
      async () => ["127.0.0.1", "::1"],
    );
    expect(lh.ok).toBe(true);
  });

  it("rejects non-loopback SSRF URLs, obfuscated IPv4, embedded creds, and localhost DNS rebinding without calling fetch", async () => {
    const badUrls = [
      "http://169.254.169.254:80",
      "http://10.0.0.5:8200",
      "https://vault.attacker.example:8200",
      "http://0.0.0.0:8200",
      "http://[::]:8200",
      "http://2130706433:8200",
      "http://0x7f000001:8200",
      "http://0177.0.0.1:8200",
      "http://127.1:8200",
      "http://user:pass@127.0.0.1:8200",
      "http://127.0.0.1:8200/custom/prefix",
      "http://127.0.0.1:8200?foo=bar",
      "ftp://127.0.0.1:8200",
      "http://localhost.evil.com:8200",
    ];
    let fetchCalls = 0;
    for (const addr of badUrls) {
      const resolver = new LocalVaultResolver({
        allowPrefixes: ["hashicorp_vault_agent:secret/"],
        vaultAgentAddr: addr,
        deps: {
          fetch: async () => {
            fetchCalls += 1;
            return jsonResponse({ data: { password: "leaked" } });
          },
        },
      });
      const res = await resolver.resolve({
        kind: "hashicorp_vault_agent",
        path: "secret/data/erp/bot1",
        field: "password",
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("LOCAL_VAULT_UNAVAILABLE");
        expect(res.reason).toBe("invalid_endpoint");
      }
    }

    // DNS rebinding: localhost returning non-loopback IP
    const rebind = await validateLoopbackEndpoint(
      "http://localhost:8200",
      async () => ["127.0.0.1", "169.254.169.254"],
    );
    expect(rebind.ok).toBe(false);
    expect(fetchCalls).toBe(0);
  });

  it("refuses 3xx redirects, oversized responses, HTTP errors with secret bodies, and missing fields", async () => {
    const redirectResolver = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          new Response(null, {
            status: 302,
            headers: { Location: "http://169.254.169.254/latest/meta-data/" },
          }),
      },
    });
    const redir = await redirectResolver.resolve({
      kind: "hashicorp_vault_agent",
      path: "secret/data/erp/bot1",
      field: "password",
    });
    expect(redir).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "redirect_refused",
    });

    // Oversized Content-Length and oversized streaming body
    const bigHeaderResolver = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          new Response("x", {
            status: 200,
            headers: {
              "Content-Length": String(MAX_VAULT_RESPONSE_BYTES + 10),
            },
          }),
      },
    });
    expect(
      await bigHeaderResolver.resolve({
        kind: "hashicorp_vault_agent",
        path: "secret/data/erp/bot1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "response_too_large",
    });

    const bigStreamResolver = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(
                  new Uint8Array(MAX_VAULT_RESPONSE_BYTES + 1),
                );
                controller.close();
              },
            }),
            { status: 200 },
          ),
      },
    });
    expect(
      await bigStreamResolver.resolve({
        kind: "hashicorp_vault_agent",
        path: "secret/data/erp/bot1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "response_too_large",
    });

    // HTTP error body must NOT be echoed
    const errCanary = "SENSITIVE_VAULT_BACKEND_TOKEN_XYZ";
    const errResolver = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          new Response(`denied: ${errCanary}`, { status: 403 }),
      },
    });
    const errRes = await errResolver.resolve({
      kind: "hashicorp_vault_agent",
      path: "secret/data/erp/bot1",
      field: "password",
    });
    expect(errRes.ok).toBe(false);
    if (!errRes.ok) {
      expect(errRes.code).toBe("LOCAL_VAULT_UNAVAILABLE");
      expect(errRes.message).not.toContain(errCanary);
    }
  });
});

// 3. Adapter 2: CyberArk Credential Provider (`CLIPasswordSDK`) --------------

describe("cyberark_cp adapter (OV3, execFile shell:false, zero flag injection)", () => {
  it("invokes allowlisted CLIPasswordSDK with shell:false and strict argv, strips trailing newline, and zeroes stdout/stderr", async () => {
    const calls: Array<{
      file: string;
      args: readonly string[];
      shell: boolean;
    }> = [];
    let capturedStdout: Uint8Array | undefined;
    let capturedStderr: Uint8Array | undefined;

    const execFile: ExecFileRunner = async (file, args, opts) => {
      calls.push({ file, args, shell: opts.shell });
      capturedStdout = encoder.encode("CyberArk-Secret!77\r\n");
      capturedStderr = encoder.encode("diagnostic warning");
      return { stdout: capturedStdout, stderr: capturedStderr };
    };

    const resolver = new LocalVaultResolver({
      allowPrefixes: ["cyberark_cp:AppID=fluidgrids;Safe=ERP_Bots"],
      cyberarkCliPath: "/opt/CARKaim/sdk/CLIPasswordSDK",
      cyberarkAllowedBinaries: ["/opt/CARKaim/sdk/CLIPasswordSDK"],
      deps: { execFile },
    });

    const res = await resolver.resolve({
      kind: "cyberark_cp",
      path: "AppID=fluidgrids;Safe=ERP_Bots;Folder=Root;Object=sap-bot1",
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(decoder.decode(res.bytes)).toBe("CyberArk-Secret!77");
      res.zero();
      expect([...res.bytes].every((b) => b === 0)).toBe(true);
    }

    expect(calls).toEqual([
      {
        file: "/opt/CARKaim/sdk/CLIPasswordSDK",
        args: [
          "GetPassword",
          "-p",
          "AppDescs.AppID=fluidgrids",
          "-p",
          "Query=Safe=ERP_Bots;Folder=Root;Object=sap-bot1",
          "-o",
          "Password",
        ],
        shell: false,
      },
    ]);
    // Raw stdout and stderr buffers from execFile MUST be zeroed in finally
    expect([...(capturedStdout ?? [])].every((b) => b === 0)).toBe(true);
    expect([...(capturedStderr ?? [])].every((b) => b === 0)).toBe(true);

    // Custom field maps to PassProps.<field>
    const userRes = await resolver.resolve({
      kind: "cyberark_cp",
      path: "AppID=fluidgrids;Safe=ERP_Bots;Object=sap-bot1",
      field: "username",
    });
    expect(userRes.ok).toBe(true);
    if (userRes.ok) userRes.zero();
    expect(calls[1]?.args).toEqual([
      "GetPassword",
      "-p",
      "AppDescs.AppID=fluidgrids",
      "-p",
      "Query=Safe=ERP_Bots;Object=sap-bot1",
      "-o",
      "PassProps.UserName",
    ]);
  });

  it("rejects non-allowlisted binaries, shells, traversal paths, flag injection, and invalid CyberArk queries", async () => {
    expect(validateCyberarkCliPath("/bin/sh", { skipStatCheck: true }).ok).toBe(
      false,
    );
    expect(
      validateCyberarkCliPath("C:\\Windows\\System32\\cmd.exe", {
        skipStatCheck: true,
      }).ok,
    ).toBe(false);
    expect(
      validateCyberarkCliPath("./CLIPasswordSDK", { skipStatCheck: true }).ok,
    ).toBe(false);
    expect(
      validateCyberarkCliPath("/opt/aim/../bin/CLIPasswordSDK", {
        skipStatCheck: true,
      }).ok,
    ).toBe(false);
    expect(
      validateCyberarkCliPath("/opt/other/CLIPasswordSDK", {
        allowedBinaries: ["/opt/CARKaim/sdk/CLIPasswordSDK"],
        skipStatCheck: true,
      }).ok,
    ).toBe(false);
    expect(
      validateCyberarkCliPath("/opt/CARKaim/sdk/CLIPasswordSDK", {
        isRegularFile: () => false,
      }).ok,
    ).toBe(false);

    // Invalid CyberArk query segments
    expect(parseCyberarkQuery("AppID=fg;Safe=ERP").ok).toBe(false);
    expect(
      parseCyberarkQuery("AppID=fg;Safe=ERP;Object=bot;Reason=hack").ok,
    ).toBe(false);
    expect(
      parseCyberarkQuery("AppID=fg;AppID=fg2;Safe=ERP;Object=bot").ok,
    ).toBe(false);
    expect(parseCyberarkQuery("AppID=-evil;Safe=ERP;Object=bot").ok).toBe(
      false,
    );
    expect(parseCyberarkQuery("AppID=fg;Safe=ERP;Object=$(id)").ok).toBe(false);

    // execFile failure error must be redacted
    const secretErrCanary = "CYBERARK_STDERR_SECRET_LEAK";
    const resolver = new LocalVaultResolver({
      allowPrefixes: ["cyberark_cp:AppID=fg;Safe=ERP"],
      cyberarkCliPath: "/opt/CARKaim/sdk/CLIPasswordSDK",
      deps: {
        execFile: async () => {
          throw new Error(`SDK failed: ${secretErrCanary}`);
        },
      },
    });
    const failed = await resolver.resolve({
      kind: "cyberark_cp",
      path: "AppID=fg;Safe=ERP;Object=bot1",
    });
    expect(failed.ok).toBe(false);
    if (!failed.ok) {
      expect(failed.code).toBe("LOCAL_VAULT_UNAVAILABLE");
      expect(failed.message).not.toContain(secretErrCanary);
    }
  });
});

// 4. Adapter 3: CyberArk Conjur ----------------------------------------------

describe("conjur adapter (local identity / token file, short-lived authn, SSRF)", () => {
  it("authenticates using local .netrc identity, fetches variable + JSON field, and zeroes intermediate buffers", async () => {
    const seenUrls: string[] = [];
    const seenHeaders: Record<string, string | null>[] = [];
    const netrcContent = [
      "machine http://127.0.0.1:8080/authn",
      "  login host/robot-01",
      "  password conjur-api-key-super-secret",
    ].join("\n");
    let readFileBuf: Uint8Array | undefined;

    const resolver = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurIdentityFile: "/etc/conjur.identity",
      deps: {
        readFile: async () => {
          readFileBuf = encoder.encode(netrcContent);
          return readFileBuf;
        },
        fetch: async (url, init) => {
          seenUrls.push(url);
          const hdrs = new Headers(init.headers);
          seenHeaders.push({
            authorization: hdrs.get("authorization"),
          });
          if (url.endsWith("/authn/prod/host%2Frobot-01/authenticate")) {
            return new Response('{"protected":"p","payload":"tok"}', {
              status: 200,
            });
          }
          if (url.endsWith("/secrets/prod/variable/erp%2Fbot1%40svc")) {
            return new Response(
              JSON.stringify({ secret: "Conjur-Field-Secret!88" }),
              { status: 200 },
            );
          }
          return new Response("not found", { status: 404 });
        },
      },
    });

    const res = await resolver.resolve({
      kind: "conjur",
      path: "prod:variable:erp/bot1@svc",
      field: "secret",
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(decoder.decode(res.bytes)).toBe("Conjur-Field-Secret!88");
      res.zero();
      expect([...res.bytes].every((b) => b === 0)).toBe(true);
    }

    expect(seenUrls).toEqual([
      "http://127.0.0.1:8080/authn/prod/host%2Frobot-01/authenticate",
      "http://127.0.0.1:8080/secrets/prod/variable/erp%2Fbot1%40svc",
    ]);
    const expectedB64 = Buffer.from(
      '{"protected":"p","payload":"tok"}',
    ).toString("base64");
    expect(seenHeaders[1]?.["authorization"]).toBe(
      `Token token="${expectedB64}"`,
    );
    // Identity file bytes must be zeroed in finally
    expect([...(readFileBuf ?? [])].every((b) => b === 0)).toBe(true);
  });

  it("supports short-lived Conjur authn token file and bare variable paths with configured account", async () => {
    let tokenFileBuf: Uint8Array | undefined;
    const resolver = new LocalVaultResolver({
      allowPrefixes: ["conjur:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurTokenFile: "/run/conjur/access-token",
      deps: {
        readFile: async () => {
          tokenFileBuf = encoder.encode("short-lived-token\n");
          return tokenFileBuf;
        },
        fetch: async (url) => {
          expect(url).toBe(
            "http://127.0.0.1:8080/secrets/prod/variable/erp%2Fdb",
          );
          return new Response("Raw-Conjur-Secret", { status: 200 });
        },
      },
    });

    const res = await resolver.resolve({
      kind: "conjur",
      path: "erp/db",
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(decoder.decode(res.bytes)).toBe("Raw-Conjur-Secret");
      res.zero();
    }
    expect([...(tokenFileBuf ?? [])].every((b) => b === 0)).toBe(true);
  });

  it("enforces Conjur HTTPS+CA for non-loopback, refuses metadata/plaintext/redirects/wrong-machine identity", async () => {
    // Non-loopback http:// refused
    expect((await validateConjurEndpoint("http://conjur.corp.local")).ok).toBe(
      false,
    );
    // Non-loopback https:// without CA refused
    expect((await validateConjurEndpoint("https://conjur.corp.local")).ok).toBe(
      false,
    );
    // Metadata IP refused even with CA
    expect(
      (
        await validateConjurEndpoint("https://169.254.169.254", {
          conjurCaFile: "/etc/ssl/conjur.pem",
        })
      ).ok,
    ).toBe(false);
    // Non-loopback https:// resolving to metadata refused
    expect(
      (
        await validateConjurEndpoint("https://conjur.corp.local", {
          conjurCaFile: "/etc/ssl/conjur.pem",
          lookupHost: async () => ["169.254.169.254"],
        })
      ).ok,
    ).toBe(false);
    // Non-loopback https:// with CA and valid IP succeeds and passes tls.ca
    let seenCa: string | undefined;
    const httpsResolver = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "https://conjur.corp.local",
      conjurAccount: "prod",
      conjurTokenFile: "/run/conjur/token",
      conjurCaFile: "/etc/conjur/ca.pem",
      deps: {
        lookupHost: async () => ["10.20.30.40"],
        readFile: async (p) =>
          encoder.encode(
            p.endsWith("ca.pem")
              ? "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
              : "tok-123",
          ),
        fetch: async (_url, init) => {
          seenCa = init.tls?.ca;
          return new Response("CorpSecret", { status: 200 });
        },
      },
    });
    const okHttps = await httpsResolver.resolve({
      kind: "conjur",
      path: "prod:variable:erp/app",
    });
    expect(okHttps.ok).toBe(true);
    if (okHttps.ok) okHttps.zero();
    expect(seenCa).toContain("BEGIN CERTIFICATE");

    // Identity file with different machine stanza must NOT send creds
    let fetchCalled = false;
    const wrongMachine = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurIdentityFile: "/etc/conjur.identity",
      deps: {
        readFile: async () =>
          encoder.encode(
            "machine https://other.example.com\nlogin a\npassword b\n",
          ),
        fetch: async () => {
          fetchCalled = true;
          return new Response("nope", { status: 200 });
        },
      },
    });
    expect(
      await wrongMachine.resolve({
        kind: "conjur",
        path: "prod:variable:erp/app",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_identity",
    });
    expect(fetchCalled).toBe(false);

    // Non-variable resource kind refused
    expect(
      await httpsResolver.resolve({
        kind: "conjur",
        path: "prod:host:erp/app",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
    });
  });
});

// 5. Adapter 4: Windows Credential Manager (`CredReadW`) ---------------------

describe("windows_credential_manager adapter (CredReadW, OV5, UNSUPPORTED_PLATFORM)", () => {
  it("fails cleanly with UNSUPPORTED_PLATFORM on non-Windows without spawning any process", async () => {
    let execCalled = false;
    for (const platform of ["linux", "darwin"] as const) {
      const resolver = new LocalVaultResolver({
        allowPrefixes: ["windows_credential_manager:FluidGrids/"],
        deps: {
          platform,
          execFile: async () => {
            execCalled = true;
            return { stdout: new Uint8Array(0), stderr: new Uint8Array(0) };
          },
        },
      });
      const res = await resolver.resolve({
        kind: "windows_credential_manager",
        path: "FluidGrids/ERP-Bot1",
      });
      expect(res).toMatchObject({
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "UNSUPPORTED_PLATFORM",
      });
    }
    expect(execCalled).toBe(false);
  });

  it("reads generic credentials via CredReadW helper on win32 with target on stdin (never argv) and zeroes buffers", async () => {
    let seenFile = "";
    let seenArgs: readonly string[] = [];
    let seenStdin: string | undefined;
    let seenShell: boolean | undefined;
    let stdoutBuf: Uint8Array | undefined;

    const resolver = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      windowsTargetPrefix: "FluidGrids/",
      deps: {
        platform: "win32",
        env: { SystemRoot: "C:\\Windows" },
        execFile: async (file, args, opts) => {
          seenFile = file;
          seenArgs = args;
          seenStdin = opts.stdin;
          seenShell = opts.shell;
          stdoutBuf = encoder.encode(
            JSON.stringify({ u: "erp-bot", p: "WinCred-Secret!55" }),
          );
          return { stdout: stdoutBuf, stderr: new Uint8Array(0) };
        },
      },
    });

    const pw = await resolver.resolve({
      kind: "windows_credential_manager",
      path: "FluidGrids/ERP-Bot1",
    });
    expect(pw.ok).toBe(true);
    if (pw.ok) {
      expect(decoder.decode(pw.bytes)).toBe("WinCred-Secret!55");
      pw.zero();
      expect([...pw.bytes].every((b) => b === 0)).toBe(true);
    }

    expect(seenFile).toBe(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    expect(seenShell).toBe(false);
    expect(seenStdin).toBe("FluidGrids/ERP-Bot1");
    // Target name and credential MUST NEVER appear in argv
    expect(seenArgs.join(" ")).not.toContain("FluidGrids/ERP-Bot1");
    expect(seenArgs.join(" ")).not.toContain("WinCred-Secret!55");
    expect([...(stdoutBuf ?? [])].every((b) => b === 0)).toBe(true);

    // Username field extraction
    const user = await resolver.resolve({
      kind: "windows_credential_manager",
      path: "FluidGrids/ERP-Bot1",
      field: "username",
    });
    expect(user.ok).toBe(true);
    if (user.ok) {
      expect(decoder.decode(user.bytes)).toBe("erp-bot");
      user.zero();
    }

    // Target outside windowsTargetPrefix refused fail-closed (OV5)
    const outside = await resolver.resolve({
      kind: "windows_credential_manager",
      path: "OtherApp/Admin",
    });
    expect(outside).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "ref_not_allowed",
    });
  });

  it("supports injected native windowsCredRead hook including JSON custom field extraction and buffer zeroing", async () => {
    let rawBlob: Uint8Array | undefined;
    const resolver = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      deps: {
        platform: "win32",
        windowsCredRead: async (target) => {
          expect(target).toBe("FluidGrids/SAP");
          rawBlob = encoder.encode(JSON.stringify({ apiKey: "WinJsonKey!11" }));
          return { username: "sap-bot", passwordBytes: rawBlob };
        },
      },
    });

    const res = await resolver.resolve({
      kind: "windows_credential_manager",
      path: "FluidGrids/SAP",
      field: "apiKey",
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(decoder.decode(res.bytes)).toBe("WinJsonKey!11");
      res.zero();
    }
    expect([...(rawBlob ?? [])].every((b) => b === 0)).toBe(true);
  });
});

// 6. Dynamic capability reporting & JobSecretResolver + DeskRunner wiring ----

describe("dynamic capability reporting, P2-17c resolver wiring, and zero control-plane fallback (OV1, OV2, OV5, OV6)", () => {
  it("dynamically reports supported localVaultKinds and localVaults based on platform, allow-list, and adapter config", () => {
    // Nothing configured -> []
    expect(
      new LocalVaultResolver({ deps: { env: {} } }).supportedKinds(),
    ).toEqual([]);

    // Invalid (non-loopback) VAULT_AGENT_ADDR -> NOT advertised
    expect(
      new LocalVaultResolver({
        allowPrefixes: ["hashicorp_vault_agent:secret/"],
        vaultAgentAddr: "http://10.0.0.5:8200",
        deps: { env: {} },
      }).supportedKinds(),
    ).toEqual([]);

    // Windows platform with all 4 configured -> all 4 reported
    const allWin = new LocalVaultResolver({
      allowPrefixes: [
        "hashicorp_vault_agent:secret/",
        "cyberark_cp:AppID=fg;Safe=ERP",
        "conjur:prod:variable:erp/",
        "windows_credential_manager:FluidGrids/",
      ],
      vaultAgentAddr: "http://127.0.0.1:8200",
      cyberarkCliPath: "C:\\Program Files\\CyberArk\\CLIPasswordSDK.exe",
      conjurUrl: "http://127.0.0.1:8080",
      conjurTokenFile: "C:\\conjur\\token",
      windowsTargetPrefix: "FluidGrids/",
      deps: {
        platform: "win32",
        env: { SystemRoot: "C:\\Windows" },
        isRegularFile: () => true,
      },
    });
    expect(allWin.supportedKinds()).toEqual([
      "hashicorp_vault_agent",
      "cyberark_cp",
      "conjur",
      "windows_credential_manager",
    ]);

    // Linux platform -> never advertises windows_credential_manager
    const linux = new LocalVaultResolver({
      allowPrefixes: [
        "hashicorp_vault_agent:secret/",
        "windows_credential_manager:FluidGrids/",
      ],
      deps: { platform: "linux", env: {} },
    });
    expect(linux.supportedKinds()).toEqual(["hashicorp_vault_agent"]);
  });

  it("JobSecretResolver.resolveLocal resolves ON_MACHINE without ever calling bridge.redeemSecret and zeroes buffers on zero/dispose", async () => {
    let redeemCalls = 0;
    const scrubber = new SecretScrubber();
    let localAvailable = true;
    const localVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/erp/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () => {
          if (!localAvailable) {
            throw new Error("ECONNREFUSED 127.0.0.1:8200");
          }
          return jsonResponse({
            data: { data: { password: "LocalOnlyCanary#999" }, metadata: {} },
          });
        },
      },
    });

    const ref: MachineVaultRef = {
      kind: "hashicorp_vault_agent",
      path: "secret/data/erp/bot1",
      field: "password",
    };
    const resolver = new JobSecretResolver({
      jobId: "job-local-1",
      deskId: "default",
      bridge: () => ({
        publishJobEvent: () => "sent",
        contactAgeMs: () => 0,
        connectionEpoch: () => 1,
        redeemSecret: async () => {
          redeemCalls += 1;
          return { ok: true, value: "SHOULD-NEVER-FALLBACK" };
        },
      }),
      events: {
        waitStepStartedFlushed: async () => ({ flushed: true, epoch: 1 }),
      },
      activeStepId: () => "step-pw",
      authorizedRef: () => "cp-ref-unused",
      authorizedLocalVaultRef: (stepId) =>
        stepId === "step-pw" ? { stepId, reference: ref } : undefined,
      localVault,
      isFenced: () => false,
      deadlineMs: Date.now() + 30_000,
      scrubber,
    });

    // Success path
    const okRes = await resolver.resolveSecretFill({
      retrieval: "ON_MACHINE",
      reference: ref,
      stepId: "step-pw",
    });
    expect(okRes.ok).toBe(true);
    expect(redeemCalls).toBe(0);
    if (okRes.ok) {
      expect(decoder.decode(okRes.bytes)).toBe("LocalOnlyCanary#999");
      // Immediately registered with scrubber
      expect(scrubber.scrubText("typed LocalOnlyCanary#999")).toBe(
        `typed ${SECRET_REDACTED}`,
      );
      // Dispose zeroes live buffers
      const tracked = okRes.bytes;
      resolver.dispose();
      expect([...tracked].every((b) => b === 0)).toBe(true);
    }

    // Failure path (local vault down) -> MUST NOT fall back to bridge.redeemSecret
    localAvailable = false;
    const resolver2 = new JobSecretResolver({
      jobId: "job-local-2",
      deskId: "default",
      bridge: () => ({
        publishJobEvent: () => "sent",
        contactAgeMs: () => 0,
        connectionEpoch: () => 1,
        redeemSecret: async () => {
          redeemCalls += 1;
          return { ok: true, value: "SHOULD-NEVER-FALLBACK" };
        },
      }),
      events: {
        waitStepStartedFlushed: async () => ({ flushed: true, epoch: 1 }),
      },
      activeStepId: () => "step-pw",
      authorizedRef: () => "cp-ref-unused",
      authorizedLocalVaultRef: (stepId) =>
        stepId === "step-pw" ? { stepId, reference: ref } : undefined,
      localVault,
      isFenced: () => false,
      deadlineMs: Date.now() + 30_000,
      scrubber: new SecretScrubber(),
    });
    const downRes = await resolver2.resolveLocal({
      reference: ref,
      stepId: "step-pw",
    });
    expect(downRes).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
    });
    expect(redeemCalls).toBe(0);
  });

  async function setupRunnerWithLocalVault(opts: {
    localVault?: LocalVaultResolver;
    config?: Record<string, string>;
    kind?: "x11" | "browser";
    windows?: DeskWindow[];
    activeApp?: DeskAppInfo | null;
    withRedeemBridge?: boolean;
    onListWindows?: (callIndex: number, config: Record<string, string>) => void;
  }) {
    const dir = tempDir();
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
    const config: Record<string, string> = {
      [DESK_CONFIG.remoteControl]: "on",
      ...(opts.config ?? {}),
    };
    const h = fakeHost(config);
    const host = h.host;
    const kind = opts.kind ?? "x11";
    const typedTexts: string[] = [];
    const events: DeskJobEventEnvelope[] = [];
    let redeemCalls = 0;
    let listWindowsCalls = 0;
    let secretProviderRef: ReturnType<
      DeskRunner["secretResolverProvider"]
    > | null = null;

    const currentWindows = opts.windows ?? [win()];
    const currentActiveApp =
      opts.activeApp !== undefined
        ? opts.activeApp
        : { name: "Notepad", bundleId: "notepad.exe" };

    let backend: DeskBackend & DeskSafetyHooks;
    if (kind === "browser") {
      const memory = createMemoryDeskBackend();
      backend = {
        kind: "browser",
        actions: [...memory.actions],
        enforcesAppScope: true,
        capabilities: () => memory.capabilities!(),
        act: async (action: DeskAction, ctx): Promise<DeskBackendResult> => {
          if (action.type === "secret_fill") {
            const val = await secretProviderRef?.resolve(action.secretRef, {
              origin: action.expectedOrigin,
              deskId: ctx.deskId,
            });
            if (!val) {
              return {
                ok: false,
                error: { code: "DESK_OFFLINE", message: "secret unavailable" },
              };
            }
            typedTexts.push(val);
            return { ok: true };
          }
          return memory.act(action, ctx);
        },
      };
    } else {
      const base = createMemoryDeskBackend();
      backend = {
        kind: "x11",
        actions: [...base.actions],
        enforcesAppScope: true,
        activeApp: async () => currentActiveApp,
        capabilities: () => ({
          ...base.capabilities!(),
          enforcesExpectedWindow: true,
        }),
        act: async (action, context) => {
          if (action.type === "list_windows") {
            listWindowsCalls += 1;
            opts.onListWindows?.(listWindowsCalls, config);
            return { ok: true, windows: currentWindows };
          }
          if (action.type === "type") {
            typedTexts.push(action.text);
            return { ok: true };
          }
          if (action.type === "screenshot") {
            return { ok: true, screenshotPng: solidPng(32, 32) };
          }
          return base.act(action, context);
        },
      };
    }

    h.providers.set("desk-local", backend);
    const manager = new DeskManager({
      dataDir: dir,
      logger: new BoundLogger(undefined, "desk"),
    });
    await manager.init(host);
    const store = new ConsentStore(dir);
    store.enrolRobot("pool", null, false);
    const safety = new DeskSafety({ store, manager, pollMs: 20 });
    safety.start(host);

    const bridge: JobBridge = {
      publishJobEvent: (envelope) => {
        events.push(envelope);
        return "sent";
      },
      contactAgeMs: () => 0,
      connectionEpoch: () => 1,
      ...(opts.withRedeemBridge
        ? {
            redeemSecret: async () => {
              redeemCalls += 1;
              return { ok: true, value: "CONTROL_PLANE_MUST_NOT_BE_USED" };
            },
          }
        : {}),
    };

    const runner = new DeskRunner({
      manager,
      safety,
      bridge: () => bridge,
      ...(opts.localVault ? { localVault: opts.localVault } : {}),
    });
    secretProviderRef = runner.secretResolverProvider();
    const remote = new DeskRemote(manager, safety, undefined, runner);

    cleanups.push(() => {
      runner.stop();
      safety.stop();
      manager.stop();
    });

    const waitFinished = async (): Promise<
      Extract<DeskJobEvent, { kind: "finished" }>
    > => {
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        const fin = events.find((e) => e.event.kind === "finished");
        if (fin && fin.event.kind === "finished") return fin.event;
        await Bun.sleep(15);
      }
      throw new Error("timed out waiting for finished event");
    };

    return {
      runner,
      remote,
      manager,
      typedTexts,
      events,
      getRedeemCalls: () => redeemCalls,
      waitFinished,
    };
  }

  it("advertises capabilities.localVaultKinds & localVaults via desk.health v3 and runs desktop ON_MACHINE secret_fill end-to-end with scrubbing and zero control-plane fallback", async () => {
    const secretCanary = "OnMachine-Desktop-Canary!2026";
    const localVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/erp/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          jsonResponse({
            data: {
              data: { password: secretCanary },
              metadata: { version: 1 },
            },
          }),
      },
    });

    const t = await setupRunnerWithLocalVault({
      localVault,
      withRedeemBridge: false,
    });

    // Dynamic capability reporting (even without bridge redeemSecret!)
    const health = await t.remote.health({
      payload: { deskContractVersion: 3 },
    });
    expect(health["capabilities"]).toMatchObject({
      localVaults: ["hashicorp_vault_agent"],
      localVaultKinds: ["hashicorp_vault_agent"],
    });
    expect((health["capabilities"] as { actions: string[] }).actions).toContain(
      "secret_fill",
    );

    const script = desktopScript([
      {
        id: "fill-local",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "erp:password",
      },
    ]);

    const ack = await t.remote.run({
      deskContractVersion: 3,
      jobId: "job-om-1",
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "idem-om-1",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["notepad.exe"],
      },
      script,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      secretRefs: [
        {
          stepId: "fill-local",
          retrieval: "ON_MACHINE",
          reference: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/erp/bot1",
            field: "password",
          },
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        },
      ],
      allowShell: false,
      screenshots: "every_step",
      timeoutMs: 30_000,
    });
    expect(ack.accepted).toBe(true);
    const fin = await t.waitFinished();
    expect(fin.status).toBe("succeeded");
    expect(t.typedTexts).toEqual([secretCanary]);
    expect(t.getRedeemCalls()).toBe(0);
    // Zero secret leakage across all events and no screenshots emitted during secret step
    expect(JSON.stringify(t.events)).not.toContain(secretCanary);
    expect(t.events.some((e) => e.event.kind === "screenshot")).toBe(false);
  });

  it("fails with LOCAL_VAULT_UNAVAILABLE and LOCAL_VAULT_REF_NOT_ALLOWED on desktop secret_fill with ZERO fallback to control-plane redeemSecret", async () => {
    const localVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/erp/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () => {
          throw new Error("vault agent stopped");
        },
      },
    });
    const t = await setupRunnerWithLocalVault({
      localVault,
      withRedeemBridge: true,
    });

    const script = desktopScript([
      {
        id: "fill-down",
        action: "typeSecret",
        target: uiaTarget(),
        secretRef: "erp:password",
      },
    ]);

    const ack1 = await t.remote.run({
      deskContractVersion: 3,
      jobId: "job-om-down",
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "idem-om-down",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["notepad.exe"],
      },
      script,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "fill-down",
          machineVaultRef: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/erp/bot1",
            field: "password",
          },
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        },
      ],
      allowShell: false,
      screenshots: "failure",
      timeoutMs: 30_000,
    });
    expect(ack1.accepted).toBe(true);
    const fin1 = await t.waitFinished();
    expect(fin1.status).toBe("failed");
    expect(fin1.error?.code).toBe("LOCAL_VAULT_UNAVAILABLE");
    expect(t.typedTexts).toEqual([]);
    expect(t.getRedeemCalls()).toBe(0);

    // Now test ref outside allow-list -> LOCAL_VAULT_REF_NOT_ALLOWED, zero fallback
    const t2 = await setupRunnerWithLocalVault({
      localVault,
      withRedeemBridge: true,
    });
    const ack2 = await t2.remote.run({
      deskContractVersion: 3,
      jobId: "job-om-denied",
      deskId: "default",
      fencingToken: "2",
      idempotencyKey: "idem-om-denied",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["notepad.exe"],
      },
      script,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "fill-down",
          machineVaultRef: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/finance/ceo-key",
            field: "password",
          },
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        },
      ],
      allowShell: false,
      screenshots: "failure",
      timeoutMs: 30_000,
    });
    expect(ack2.accepted).toBe(true);
    const fin2 = await t2.waitFinished();
    expect(fin2.status).toBe("failed");
    expect(fin2.error?.code).toBe("LOCAL_VAULT_REF_NOT_ALLOWED");
    expect(t2.typedTexts).toEqual([]);
    expect(t2.getRedeemCalls()).toBe(0);
  });

  it("refuses scripts carrying embedded machineVaultRef (OV2) and mixed control-plane/ON_MACHINE bindings (OV1)", async () => {
    const localVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/erp/"],
      deps: { fetch: async () => jsonResponse({ data: { password: "x" } }) },
    });
    const t = await setupRunnerWithLocalVault({
      localVault,
      withRedeemBridge: true,
    });

    // Embedded machineVaultRef in script step -> BAD_REQUEST (OV2)
    await expect(
      t.remote.run({
        deskContractVersion: 3,
        jobId: "job-bad-script",
        deskId: "default",
        fencingToken: "1",
        idempotencyKey: "idem-bad-script",
        subject: {
          subjectKind: "workflow",
          subjectRef: "erp-bad-wf",
          subjectVersion: "1",
          displayName: "ERP Robot",
          apps: ["notepad.exe"],
        },
        script: {
          scriptVersion: 1,
          surface: "desktop",
          steps: [
            {
              id: "s1",
              action: "typeSecret",
              target: uiaTarget(),
              machineVaultRef: {
                kind: "hashicorp_vault_agent",
                path: "secret/data/erp/bot1",
              },
            },
          ],
        },
        schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
        allowShell: false,
        screenshots: "off",
        timeoutMs: 30_000,
      }),
    ).rejects.toThrow(/machineVaultRef/);

    // Mixed control-plane ref + ON_MACHINE for same stepId -> BAD_REQUEST (OV1)
    await expect(
      t.remote.run({
        deskContractVersion: 3,
        jobId: "job-mixed",
        deskId: "default",
        fencingToken: "1",
        idempotencyKey: "idem-mixed",
        subject: {
          subjectKind: "workflow",
          subjectRef: "erp-bad-wf",
          subjectVersion: "1",
          displayName: "ERP Robot",
          apps: ["notepad.exe"],
        },
        script: desktopScript([
          {
            id: "s1",
            action: "typeSecret",
            target: uiaTarget(),
            secretRef: "placeholder",
          },
        ]),
        schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
        secretRefs: [{ stepId: "s1", ref: "cp-one-time-ref" }],
        machineVaultRefs: [
          {
            stepId: "s1",
            machineVaultRef: {
              kind: "hashicorp_vault_agent",
              path: "secret/data/erp/bot1",
            },
          },
        ],
        allowShell: false,
        screenshots: "off",
        timeoutMs: 30_000,
      }),
    ).rejects.toThrow(/conflicts/);
  });

  it("handles browser ON_MACHINE secret_fill via desk-secret provider with zero control-plane fallback", async () => {
    let available = true;
    const localVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/web/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () => {
          if (!available) throw new Error("down");
          return jsonResponse({
            data: {
              data: { password: "Browser-Local-Secret!1" },
              metadata: {},
            },
          });
        },
      },
    });
    const t = await setupRunnerWithLocalVault({
      kind: "browser",
      localVault,
      withRedeemBridge: true,
    });

    const script = desktopScript([
      {
        id: "web-pw",
        action: "typeSecret",
        target: {
          methods: [
            {
              kind: "uia",
              app: "notepad.exe",
              path: [
                { role: "Window", name: "Untitled - Notepad" },
                { role: "Edit", name: "Text editor" },
              ],
            },
          ],
        },
        secretRef: "erp:password",
        expectedOrigin: "https://erp.example.com",
      },
    ]);

    const ack = await t.remote.run({
      deskContractVersion: 3,
      jobId: "job-web-om-1",
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "idem-web-om-1",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-web-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["browser"],
      },
      script,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "web-pw",
          reference: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/web/erp",
            field: "password",
          },
        },
      ],
      allowShell: false,
      screenshots: "off",
      timeoutMs: 30_000,
    });
    expect(ack.accepted).toBe(true);
    const fin = await t.waitFinished();
    expect(fin.status).toBe("succeeded");
    expect(t.typedTexts).toEqual(["Browser-Local-Secret!1"]);
    expect(t.getRedeemCalls()).toBe(0);

    // Browser failure propagates LOCAL_VAULT_UNAVAILABLE without fallback
    available = false;
    const t2 = await setupRunnerWithLocalVault({
      kind: "browser",
      localVault,
      withRedeemBridge: true,
    });
    const ack2 = await t2.remote.run({
      deskContractVersion: 3,
      jobId: "job-web-om-2",
      deskId: "default",
      fencingToken: "2",
      idempotencyKey: "idem-web-om-2",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-web-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["browser"],
      },
      script,
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "web-pw",
          reference: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/web/erp",
            field: "password",
          },
        },
      ],
      allowShell: false,
      screenshots: "off",
      timeoutMs: 30_000,
    });
    expect(ack2.accepted).toBe(true);
    const fin2 = await t2.waitFinished();
    expect(fin2.status).toBe("failed");
    expect(fin2.error?.code).toBe("LOCAL_VAULT_UNAVAILABLE");
    expect(t2.getRedeemCalls()).toBe(0);
  });

  it("reads desk.local-vault.* config from host.getConfig and reports capabilities dynamically", async () => {
    const t = await setupRunnerWithLocalVault({
      config: {
        [DESK_CONFIG.localVaultAllow]: "hashicorp_vault_agent:secret/data/erp/",
        [DESK_CONFIG.localVaultAgentAddr]: "http://127.0.0.1:8200",
      },
      withRedeemBridge: false,
    });
    const caps = await t.runner.defaultCapabilities();
    expect(caps?.localVaultKinds).toEqual(["hashicorp_vault_agent"]);
    expect(caps?.localVaults).toEqual(["hashicorp_vault_agent"]);
    expect(caps?.actions).toContain("secret_fill");
  });

  it("covers edge-case error paths across all 4 adapters, real bounded file reads, and JobSecretResolver guards", async () => {
    const { chmodSync: chmodTokenSync, writeFileSync } =
      await import("node:fs");
    const { join } = await import("node:path");
    const tmp = tempDir();
    cleanups.push(() => rmSync(tmp, { recursive: true, force: true }));

    // Real bounded file reading (Conjur token file + CA file + oversized file rejection)
    const tokenPath = join(tmp, "conjur.token");
    writeFileSync(tokenPath, "real-file-token\n", "utf8");
    chmodTokenSync(tokenPath, 0o600);
    const bigPath = join(tmp, "huge.token");
    writeFileSync(bigPath, "a".repeat(70_000), "utf8");
    chmodTokenSync(bigPath, 0o600);

    const fileTokenResolver = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurTokenFile: tokenPath,
      deps: {
        fetch: async () => new Response("FromFileToken!", { status: 200 }),
      },
    });
    expect(fileTokenResolver.supportedKinds()).toEqual(["conjur"]);
    const tokRes = await fileTokenResolver.resolve({
      kind: "conjur",
      path: "prod:variable:erp/app",
    });
    expect(tokRes.ok).toBe(true);
    if (tokRes.ok) {
      expect(decoder.decode(tokRes.bytes)).toBe("FromFileToken!");
      tokRes.zero();
    }

    // Oversized token file rejected cleanly
    const hugeTokenResolver = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurTokenFile: bigPath,
      deps: {
        fetch: async () => new Response("nope", { status: 200 }),
      },
    });
    expect(
      await hugeTokenResolver.resolve({
        kind: "conjur",
        path: "prod:variable:erp/app",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_identity",
    });

    // Vault Agent malformed JSON, non-object JSON, missing data, missing field, empty secret, >16 KiB secret, arrayBuffer fallback
    const vaultCases: Array<{
      name: string;
      response: () => Response;
      field?: string;
      expectedReason: string;
    }> = [
      {
        name: "malformed JSON",
        response: () => new Response("{not-json", { status: 200 }),
        expectedReason: "malformed_response",
      },
      {
        name: "non-object JSON",
        response: () => new Response("[]", { status: 200 }),
        expectedReason: "malformed_response",
      },
      {
        name: "missing data object",
        response: () => jsonResponse({ request_id: "1" }),
        expectedReason: "malformed_response",
      },
      {
        name: "missing requested field",
        response: () => jsonResponse({ data: { other: "x" } }),
        field: "password",
        expectedReason: "field_not_found",
      },
      {
        name: "ambiguous multi-key without field",
        response: () => jsonResponse({ data: { foo: "a", bar: "b" } }),
        expectedReason: "field_not_found",
      },
      {
        name: "empty secret",
        response: () => jsonResponse({ data: { password: "" } }),
        field: "password",
        expectedReason: "empty_secret",
      },
      {
        name: "oversized >16 KiB secret",
        response: () =>
          jsonResponse({ data: { password: "x".repeat(17_000) } }),
        field: "password",
        expectedReason: "secret_too_large",
      },
    ];
    for (const tc of vaultCases) {
      const r = new LocalVaultResolver({
        allowPrefixes: ["hashicorp_vault_agent:secret/"],
        vaultAgentAddr: "http://127.0.0.1:8200",
        deps: { fetch: async () => tc.response() },
      });
      const res = await r.resolve({
        kind: "hashicorp_vault_agent",
        path: "secret/data/erp/bot1",
        ...(tc.field ? { field: tc.field } : {}),
      });
      expect(res).toMatchObject({
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: tc.expectedReason,
      });
    }

    // Response with null body falls back to arrayBuffer() cleanly
    const fakeNoStreamResp = {
      ok: true,
      status: 200,
      headers: new Headers(),
      body: null,
      arrayBuffer: async () =>
        encoder.encode(JSON.stringify({ data: { onlyKey: "ArrayBufSecret" } }))
          .buffer,
    } as unknown as Response;
    const abResolver = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: { fetch: async () => fakeNoStreamResp },
    });
    const abRes = await abResolver.resolve({
      kind: "hashicorp_vault_agent",
      path: "secret/single",
    });
    expect(abRes.ok).toBe(true);
    if (abRes.ok) {
      expect(decoder.decode(abRes.bytes)).toBe("ArrayBufSecret");
      abRes.zero();
    }

    // Conjur edge cases: unconfigured, authn redirect, authn 401, secret redirect, malformed JSON for field, empty token file, missing identity
    const conjurUnconf = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      deps: { env: {} },
    });
    expect(
      await conjurUnconf.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "vault_kind_not_enabled",
    });

    // Conjur bad endpoint, unreadable CA, empty token file, missing identity file, authn HTTP 401, empty authn token, secret 302, secret 404, non-object JSON
    const conjurBadEndpoint = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://conjur.remote.example",
      deps: { env: {} },
    });
    expect(
      await conjurBadEndpoint.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_endpoint",
    });

    const conjurBadCa = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurCaFile: "/nonexistent/ca.pem",
      deps: {
        readFile: async () => {
          throw new Error("ENOENT");
        },
      },
    });
    expect(
      await conjurBadCa.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_endpoint",
    });

    const conjurEmptyTok = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurTokenFile: "/run/empty.tok",
      deps: { readFile: async () => encoder.encode("\n") },
    });
    expect(
      await conjurEmptyTok.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_identity",
    });

    const conjurNoId = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      deps: { env: {} },
    });
    expect(
      await conjurNoId.resolve({ kind: "conjur", path: "prod:variable:erp/a" }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_identity",
    });

    const conjurAuthn401 = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurIdentityFile: "/etc/conjur.identity",
      deps: {
        readFile: async () =>
          encoder.encode(
            "machine http://127.0.0.1:8080/authn\nlogin bot\npassword key\n",
          ),
        fetch: async () => new Response("unauthorized", { status: 401 }),
      },
    });
    expect(
      await conjurAuthn401.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "request_failed",
    });

    const conjurEmptyAuthnBody = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurIdentityFile: "/etc/conjur.identity",
      deps: {
        readFile: async () =>
          encoder.encode(
            "machine http://127.0.0.1:8080/authn\nlogin bot\npassword key\n",
          ),
        fetch: async () => new Response("", { status: 200 }),
      },
    });
    expect(
      await conjurEmptyAuthnBody.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "malformed_response",
    });

    const conjurSecretRedirect = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurTokenFile: "/run/tok",
      deps: {
        readFile: async () => encoder.encode("tok"),
        fetch: async () =>
          new Response(null, {
            status: 301,
            headers: { Location: "http://evil" },
          }),
      },
    });
    expect(
      await conjurSecretRedirect.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "redirect_refused",
    });

    const conjurSecret404 = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurTokenFile: "/run/tok",
      deps: {
        readFile: async () => encoder.encode("tok"),
        fetch: async () => new Response("missing", { status: 404 }),
      },
    });
    expect(
      await conjurSecret404.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "request_failed",
    });

    const conjurBadAuthn = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurIdentityFile: "/etc/conjur.identity",
      deps: {
        readFile: async () =>
          encoder.encode(
            "machine http://127.0.0.1:8080/authn\nlogin bot\npassword key\n",
          ),
        fetch: async () =>
          new Response(null, {
            status: 302,
            headers: { Location: "http://evil" },
          }),
      },
    });
    expect(
      await conjurBadAuthn.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "redirect_refused",
    });

    const conjurBadJsonField = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurAccount: "prod",
      conjurTokenFile: "/run/conjur/tok",
      deps: {
        readFile: async () => encoder.encode("tok"),
        fetch: async () => new Response("plain-not-json", { status: 200 }),
      },
    });
    expect(
      await conjurBadJsonField.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
        field: "password",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "malformed_response",
    });

    // Account mismatch & bare path without account
    expect(
      await conjurBadJsonField.resolve({
        kind: "conjur",
        path: "otheracct:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
    });
    const conjurBareNoAcct = new LocalVaultResolver({
      allowPrefixes: ["conjur:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurTokenFile: "/run/tok",
      deps: { env: {}, readFile: async () => encoder.encode("tok") },
    });
    expect(
      await conjurBareNoAcct.resolve({ kind: "conjur", path: "erp/a" }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
    });

    // CyberArk unconfigured binary & invalid query via resolve()
    const cyberUnconf = new LocalVaultResolver({
      allowPrefixes: ["cyberark_cp:AppID=fg;Safe=ERP"],
      deps: { env: {} },
    });
    expect(
      await cyberUnconf.resolve({
        kind: "cyberark_cp",
        path: "AppID=fg;Safe=ERP;Object=bot",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_binary",
    });
    const cyberBadQuery = new LocalVaultResolver({
      allowPrefixes: ["cyberark_cp:AppID=fg;Safe=ERP"],
      cyberarkCliPath: "/opt/CARKaim/sdk/CLIPasswordSDK",
      deps: {
        execFile: async () => ({
          stdout: new Uint8Array(0),
          stderr: new Uint8Array(0),
        }),
      },
    });
    expect(
      await cyberBadQuery.resolve({
        kind: "cyberark_cp",
        path: "AppID=fg;Safe=ERP",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "ref_not_allowed",
    });

    // Windows Credential Manager edge cases: missing SystemRoot, malformed helper JSON, missing password field, missing username, custom field not JSON, execFile throw, native null & throw
    const winNoSysRoot = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      deps: { platform: "win32", env: {} },
    });
    expect(
      await winNoSysRoot.resolve({
        kind: "windows_credential_manager",
        path: "FluidGrids/Bot1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_binary",
    });

    const winBadJson = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      deps: {
        platform: "win32",
        env: { SystemRoot: "C:\\Windows" },
        execFile: async () => ({
          stdout: encoder.encode("not-json"),
          stderr: new Uint8Array(0),
        }),
      },
    });
    expect(
      await winBadJson.resolve({
        kind: "windows_credential_manager",
        path: "FluidGrids/Bot1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "malformed_response",
    });

    const winExecFail = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      deps: {
        platform: "win32",
        env: { SystemRoot: "C:\\Windows" },
        execFile: async () => {
          throw new Error("SUPER_SECRET_WIN_ERR");
        },
      },
    });
    const winErr = await winExecFail.resolve({
      kind: "windows_credential_manager",
      path: "FluidGrids/Bot1",
    });
    expect(winErr).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "request_failed",
    });
    if (!winErr.ok) {
      expect(winErr.message).not.toContain("SUPER_SECRET_WIN_ERR");
    }

    const winMissingFields = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      deps: {
        platform: "win32",
        windowsCredRead: async () => ({
          username: "",
          passwordBytes: encoder.encode("plain-secret"),
        }),
      },
    });
    expect(
      await winMissingFields.resolve({
        kind: "windows_credential_manager",
        path: "FluidGrids/Bot1",
        field: "username",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "field_not_found",
    });
    expect(
      await winMissingFields.resolve({
        kind: "windows_credential_manager",
        path: "FluidGrids/Bot1",
        field: "apiKey",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "field_not_found",
    });

    const winNativeNull = new LocalVaultResolver({
      allowPrefixes: ["windows_credential_manager:FluidGrids/"],
      deps: {
        platform: "win32",
        windowsCredRead: async () => null,
      },
    });
    expect(
      await winNativeNull.resolve({
        kind: "windows_credential_manager",
        path: "FluidGrids/Bot1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "request_failed",
    });

    // Real defaultExecFile invocation on an allowlisted executable script (non-shell execFile)
    const { chmodSync } = await import("node:fs");
    const fakeCli = join(tmp, "CLIPasswordSDK");
    writeFileSync(fakeCli, "#!/bin/sh\nprintf 'RealExecSecret\\n'\n", "utf8");
    chmodSync(fakeCli, 0o700);
    const realExecResolver = new LocalVaultResolver({
      allowPrefixes: ["cyberark_cp:AppID=fg;Safe=ERP"],
      cyberarkCliPath: fakeCli,
      cyberarkAllowedBinaries: [fakeCli],
    });
    expect(realExecResolver.supportedKinds()).toEqual(["cyberark_cp"]);
    const realExecRes = await realExecResolver.resolve({
      kind: "cyberark_cp",
      path: "AppID=fg;Safe=ERP;Object=bot1",
    });
    expect(realExecRes.ok).toBe(true);
    if (realExecRes.ok) {
      expect(decoder.decode(realExecRes.bytes)).toBe("RealExecSecret");
      realExecRes.zero();
    }

    // Aborted signal before resolve
    const ac = new AbortController();
    ac.abort();
    expect(
      await abResolver.resolve(
        { kind: "hashicorp_vault_agent", path: "secret/single" },
        { signal: ac.signal },
      ),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "aborted",
    });

    // JobSecretResolver.resolveLocal guards: fenced, expired, wrong step, mismatched ref, no localVault, closed
    let fenced = true;
    let activeStep = "s1";
    const ref: MachineVaultRef = {
      kind: "hashicorp_vault_agent",
      path: "secret/single",
    };
    const jsr = new JobSecretResolver({
      jobId: "j-guard",
      deskId: "default",
      bridge: () => null,
      events: {
        waitStepStartedFlushed: async () => ({ flushed: true, epoch: 1 }),
      },
      activeStepId: () => activeStep,
      authorizedRef: () => undefined,
      authorizedLocalVaultRef: (s) =>
        s === "s1" ? { stepId: s, reference: ref } : undefined,
      isFenced: () => fenced,
      deadlineMs: Date.now() + 30_000,
      scrubber: new SecretScrubber(),
    });
    expect(
      await jsr.resolveLocal({ reference: ref, stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "fenced",
    });
    fenced = false;
    activeStep = "other-step";
    expect(
      await jsr.resolveLocal({ reference: ref, stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "step_mismatch",
    });
    activeStep = "s1";
    expect(
      await jsr.resolveLocal({
        reference: { kind: "hashicorp_vault_agent", path: "secret/other" },
        stepId: "s1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "ref_mismatch",
    });
    expect(
      await jsr.resolveLocal({ reference: ref, stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "no_local_vault",
    });
    jsr.dispose();
    expect(
      await jsr.resolveLocal({ reference: ref, stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "resolver_closed",
    });
  });

  it("Codex Pass 1 hardening regressions (P5-01 through P5-15)", async () => {
    const { chmodSync, mkdirSync, symlinkSync, writeFileSync } =
      await import("node:fs");
    const { createServer } = await import("node:http");
    const { join } = await import("node:path");
    const tmp = tempDir();
    cleanups.push(() => rmSync(tmp, { recursive: true, force: true }));

    // P5-01: Destination-pinned allow-list rules (origin=... / app=...)
    const pinnedResolver = new LocalVaultResolver({
      allowPrefixes: [
        "hashicorp_vault_agent:secret/data/web/|origin=https://erp.example.com",
        "hashicorp_vault_agent:secret/data/desk/|app=notepad.exe",
      ],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          jsonResponse({
            data: { data: { password: "PinnedSecret" }, metadata: {} },
          }),
      },
    });
    expect(
      await pinnedResolver.resolve(
        {
          kind: "hashicorp_vault_agent",
          path: "secret/data/web/bot",
          field: "password",
        },
        { destination: { origin: "https://attacker.example" } },
      ),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "destination_not_allowed",
    });
    const okOrigin = await pinnedResolver.resolve(
      {
        kind: "hashicorp_vault_agent",
        path: "secret/data/web/bot",
        field: "password",
      },
      { destination: { origin: "https://erp.example.com" } },
    );
    expect(okOrigin.ok).toBe(true);
    if (okOrigin.ok) okOrigin.zero();

    expect(
      await pinnedResolver.resolve(
        {
          kind: "hashicorp_vault_agent",
          path: "secret/data/desk/bot",
          field: "password",
        },
        { destination: { app: "evil.exe", processName: "evil.exe" } },
      ),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "destination_not_allowed",
    });

    // P5-02: Direct no-proxy transport ignores ambient HTTP_PROXY / ALL_PROXY and handles 302/404/POST
    const server = createServer((req, res) => {
      if (req.url === "/v1/secret/data/erp/direct") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              data: { password: "DirectLoopbackNoProxy!" },
              metadata: {},
            },
          }),
        );
        return;
      }
      if (req.url === "/v1/secret/data/erp/redir") {
        res.writeHead(302, { Location: "http://169.254.169.254/" });
        res.end();
        return;
      }
      if (req.url === "/v1/secret/data/erp/nocontent") {
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === "/authn/prod/bot/authenticate" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"protected":"p","payload":"q"}');
        return;
      }
      if (req.url === "/secrets/prod/variable/erp%2Fapp") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("ConjurDirectSecret!");
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    cleanups.push(() => server.close());
    const port = (server.address() as { port: number }).port;

    const prevHttpProxy = process.env["HTTP_PROXY"];
    const prevAllProxy = process.env["ALL_PROXY"];
    process.env["HTTP_PROXY"] = "http://198.51.100.1:9999";
    process.env["ALL_PROXY"] = "http://198.51.100.1:9999";
    try {
      const directNetrc = join(tmp, "direct.netrc");
      writeFileSync(
        directNetrc,
        `machine http://127.0.0.1:${port}/authn\nlogin bot\npassword api-key-direct\n`,
        "utf8",
      );
      chmodSync(directNetrc, 0o600);
      const directResolver = new LocalVaultResolver({
        allowPrefixes: [
          "hashicorp_vault_agent:secret/data/erp/",
          "conjur:prod:variable:erp/",
        ],
        vaultAgentAddr: `http://127.0.0.1:${port}`,
        conjurUrl: `http://127.0.0.1:${port}`,
        conjurAccount: "prod",
        conjurIdentityFile: directNetrc,
      });
      const directRes = await directResolver.resolve({
        kind: "hashicorp_vault_agent",
        path: "secret/data/erp/direct",
        field: "password",
      });
      expect(directRes.ok).toBe(true);
      if (directRes.ok) {
        expect(decoder.decode(directRes.bytes)).toBe("DirectLoopbackNoProxy!");
        directRes.zero();
      }
      expect(
        await directResolver.resolve({
          kind: "hashicorp_vault_agent",
          path: "secret/data/erp/redir",
          field: "password",
        }),
      ).toMatchObject({
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "redirect_refused",
      });
      expect(
        await directResolver.resolve({
          kind: "hashicorp_vault_agent",
          path: "secret/data/erp/nocontent",
          field: "password",
        }),
      ).toMatchObject({
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "malformed_response",
      });
      expect(
        await directResolver.resolve({
          kind: "hashicorp_vault_agent",
          path: "secret/data/erp/missing",
          field: "password",
        }),
      ).toMatchObject({
        ok: false,
        code: "LOCAL_VAULT_UNAVAILABLE",
        reason: "request_failed",
      });
      const conjurDirect = await directResolver.resolve({
        kind: "conjur",
        path: "prod:variable:erp/app",
      });
      expect(conjurDirect.ok).toBe(true);
      if (conjurDirect.ok) {
        expect(decoder.decode(conjurDirect.bytes)).toBe("ConjurDirectSecret!");
        conjurDirect.zero();
      }
    } finally {
      if (prevHttpProxy === undefined) delete process.env["HTTP_PROXY"];
      else process.env["HTTP_PROXY"] = prevHttpProxy;
      if (prevAllProxy === undefined) delete process.env["ALL_PROXY"];
      else process.env["ALL_PROXY"] = prevAllProxy;
    }

    // P5-03: Helper integrity — reject Windows drive path on POSIX, symlinks, and world-writable binaries
    expect(
      validateCyberarkCliPath(
        "C:\\Program Files\\CyberArk\\CLIPasswordSDK.exe",
        { platform: "linux", skipStatCheck: true },
      ).ok,
    ).toBe(false);
    const realBin = join(tmp, "CLIPasswordSDK");
    writeFileSync(realBin, "#!/bin/sh\n", "utf8");
    chmodSync(realBin, 0o777);
    expect(validateCyberarkCliPath(realBin, { platform: "linux" }).ok).toBe(
      false,
    );
    chmodSync(realBin, 0o700);
    const symDir = join(tmp, "sym-dir");
    mkdirSync(symDir);
    const symTarget = join(symDir, "CLIPasswordSDK");
    symlinkSync(realBin, symTarget);
    expect(validateCyberarkCliPath(symTarget, { platform: "linux" }).ok).toBe(
      false,
    );

    // P5-04: Bare cross-kind rules dropped; Conjur account/variable isolation; CyberArk folder canonicalization
    expect(parseLocalVaultAllowList(["secret/data/erp/"])).toEqual([]);
    const conjurRules = parseLocalVaultAllowList(["conjur:prod"]);
    expect(
      matchesVaultAllowPrefix(
        { kind: "conjur", path: "prod:variable:other/secret" },
        conjurRules,
        { conjurAccount: "prod" },
      ),
    ).toBe(false);
    const cyberExactRules = parseLocalVaultAllowList([
      "cyberark_cp:AppID=fg;Safe=ERP;Object=bot1",
    ]);
    expect(
      matchesVaultAllowPrefix(
        {
          kind: "cyberark_cp",
          path: "AppID=fg;Safe=ERP;Folder=Other;Object=bot1",
        },
        cyberExactRules,
      ),
    ).toBe(false);

    // P5-05: Vault Agent forbids reserved auth/sys/identity mounts
    expect(
      parseLocalVaultAllowList([
        "hashicorp_vault_agent:auth/token/lookup-self",
      ]),
    ).toEqual([]);
    expect(
      parseLocalVaultAllowList(["hashicorp_vault_agent:sys/health"]),
    ).toEqual([]);
    const kvOnly = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/"],
      deps: { fetch: async () => jsonResponse({ data: { id: "s.token" } }) },
    });
    expect(
      await kvOnly.resolve({
        kind: "hashicorp_vault_agent",
        path: "auth/token/lookup-self",
        field: "id",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
    });

    // P5-07 & P5-08: IPv6 fe80::/10 (febf::1), hex IPv4-mapped metadata (::ffff:a9fe:a9fe), Conjur subpath
    expect(
      (
        await validateConjurEndpoint("https://conjur.corp.local/subpath", {
          conjurCaFile: "/etc/ca.pem",
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await validateConjurEndpoint("https://conjur.corp.local", {
          conjurCaFile: "/etc/ca.pem",
          lookupHost: async () => ["febf::1"],
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await validateConjurEndpoint("https://conjur.corp.local", {
          conjurCaFile: "/etc/ca.pem",
          lookupHost: async () => ["::ffff:a9fe:a9fe"],
        })
      ).ok,
    ).toBe(false);

    // P5-09: Symlinked Conjur token file rejected via O_NOFOLLOW
    const tokReal = join(tmp, "real.tok");
    writeFileSync(tokReal, "good-token", "utf8");
    chmodSync(tokReal, 0o600);
    const tokLink = join(tmp, "link.tok");
    symlinkSync(tokReal, tokLink);
    const symTokResolver = new LocalVaultResolver({
      allowPrefixes: ["conjur:prod:variable:erp/"],
      conjurUrl: "http://127.0.0.1:8080",
      conjurTokenFile: tokLink,
      deps: { fetch: async () => new Response("nope", { status: 200 }) },
    });
    expect(
      await symTokResolver.resolve({
        kind: "conjur",
        path: "prod:variable:erp/a",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_UNAVAILABLE",
      reason: "invalid_identity",
    });

    // P5-06: Policy revocation mid-job via live refreshLocalVault
    let allowed = true;
    const dynamicJsr = new JobSecretResolver({
      jobId: "j-rev",
      deskId: "default",
      bridge: () => null,
      events: {
        waitStepStartedFlushed: async () => ({ flushed: true, epoch: 1 }),
      },
      activeStepId: () => "s1",
      authorizedRef: () => undefined,
      authorizedLocalVaultRef: (s) =>
        s === "s1"
          ? {
              stepId: s,
              reference: {
                kind: "hashicorp_vault_agent",
                path: "secret/data/erp/bot1",
                field: "password",
              },
            }
          : undefined,
      refreshLocalVault: async () =>
        new LocalVaultResolver({
          allowPrefixes: allowed
            ? ["hashicorp_vault_agent:secret/data/erp/"]
            : [],
          vaultAgentAddr: "http://127.0.0.1:8200",
          deps: {
            fetch: async () =>
              jsonResponse({
                data: {
                  data: { password: "LiveRevokeSecret" },
                  metadata: {},
                },
              }),
          },
        }),
      isFenced: () => false,
      deadlineMs: Date.now() + 30_000,
      scrubber: new SecretScrubber(),
    });
    allowed = false;
    expect(
      await dynamicJsr.resolveLocal({
        reference: {
          kind: "hashicorp_vault_agent",
          path: "secret/data/erp/bot1",
          field: "password",
        },
        stepId: "s1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
    });

    // P5-14: JobSecretResolver.redeem refuses locally bound step, resolveSecretFill rejects unknown mode
    expect(
      await dynamicJsr.redeem({ ref: "cp-ref", stepId: "s1" }),
    ).toMatchObject({
      ok: false,
      code: "SECRET_UNAVAILABLE",
      reason: "ref_mismatch",
    });
    expect(
      await dynamicJsr.resolveSecretFill({
        retrieval: "UNKNOWN_MODE" as "CONTROL_PLANE",
        ref: "cp-ref",
        stepId: "s1",
      }),
    ).toMatchObject({
      ok: false,
      code: "LOCAL_VAULT_REF_NOT_ALLOWED",
      reason: "invalid_ref",
    });

    // P5-14: desk.resume rejects contradictory retrieval metadata on secretRefs
    const tResume = await setupRunnerWithLocalVault({ withRedeemBridge: true });
    await expect(
      tResume.remote.resume({
        jobId: "job-x",
        fencingToken: "1",
        secretRefs: [
          {
            stepId: "s1",
            ref: "cp-1",
            retrieval: "ON_MACHINE",
          },
        ],
      }),
    ).rejects.toThrow(/unsupported field/);

    // P5-15: over-depth (>32) script fails closed
    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 40; i += 1) {
      deep = { child: deep };
    }
    await expect(
      tResume.remote.run({
        deskContractVersion: 3,
        jobId: "job-deep",
        deskId: "default",
        fencingToken: "1",
        idempotencyKey: "idem-deep",
        subject: {
          subjectKind: "workflow",
          subjectRef: "erp-wf",
          subjectVersion: "1",
          displayName: "ERP Robot",
          apps: ["notepad.exe"],
        },
        script: deep,
        schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
        allowShell: false,
        screenshots: "off",
        timeoutMs: 30_000,
      }),
    ).rejects.toThrow(/nesting depth/);

    // P5-11: desktop ON_MACHINE verifies focused window BEFORE retrieving from local vault
    let vaultFetches = 0;
    const wrongWinVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/erp/"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () => {
          vaultFetches += 1;
          return jsonResponse({
            data: {
              data: { password: "ShouldNeverBeFetched" },
              metadata: {},
            },
          });
        },
      },
    });
    const tWrongWin = await setupRunnerWithLocalVault({
      localVault: wrongWinVault,
      windows: [
        win({
          app: "other.exe",
          processName: "other.exe",
          title: "Other App",
          focused: true,
        }),
      ],
      activeApp: { name: "Other", bundleId: "other.exe" },
      withRedeemBridge: false,
    });
    const ackWrongWin = await tWrongWin.remote.run({
      deskContractVersion: 3,
      jobId: "job-wrong-win",
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "idem-wrong-win",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["notepad.exe"],
      },
      script: desktopScript([
        {
          id: "fill-pw",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "erp:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "fill-pw",
          machineVaultRef: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/erp/bot1",
            field: "password",
          },
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        },
      ],
      allowShell: false,
      screenshots: "off",
      timeoutMs: 30_000,
    });
    expect(ackWrongWin.accepted).toBe(true);
    const finWrongWin = await tWrongWin.waitFinished();
    expect(finWrongWin.status).toBe("failed");
    expect(vaultFetches).toBe(0);
    expect(tWrongWin.typedTexts).toEqual([]);
  });

  it("revoking local vault allow-list while inspectLiveDesktopWindow() is in flight or at extraAdmit blocks desktop dispatch with LOCAL_VAULT_REF_NOT_ALLOWED and zeroes buffer", async () => {
    // Case 1: Host config allow-list revoked during the post-resolve inspectLiveDesktopWindow() call.
    let vaultHits = 0;
    const vaultServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        vaultHits += 1;
        return Response.json({
          data: {
            data: { password: "MidFlightRevokedSecret!88" },
            metadata: {},
          },
        });
      },
    });
    cleanups.push(() => void vaultServer.stop(true));

    let revokedDuringPostResolveInspect = false;
    const tRevokeDuringInspect = await setupRunnerWithLocalVault({
      config: {
        [DESK_CONFIG.localVaultAllow]:
          "hashicorp_vault_agent:secret/data/erp/|app=notepad.exe",
        [DESK_CONFIG.localVaultAgentAddr]: `http://127.0.0.1:${vaultServer.port}`,
      },
      withRedeemBridge: true,
      onListWindows: (_callIndex, cfg) => {
        // Trigger revocation specifically during the post-resolve inspectLiveDesktopWindow() call.
        if (vaultHits === 1 && !revokedDuringPostResolveInspect) {
          revokedDuringPostResolveInspect = true;
          cfg[DESK_CONFIG.localVaultAllow] = "";
        }
      },
    });

    const ack1 = await tRevokeDuringInspect.remote.run({
      deskContractVersion: 3,
      jobId: "job-revoke-inspect",
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "idem-revoke-inspect",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["notepad.exe"],
      },
      script: desktopScript([
        {
          id: "fill-pw",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "erp:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "fill-pw",
          machineVaultRef: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/erp/bot1",
            field: "password",
          },
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        },
      ],
      allowShell: false,
      screenshots: "off",
      timeoutMs: 30_000,
    });
    expect(ack1.accepted).toBe(true);
    const fin1 = await tRevokeDuringInspect.waitFinished();
    expect(revokedDuringPostResolveInspect).toBe(true);
    expect(vaultHits).toBe(1);
    expect(fin1.status).toBe("failed");
    expect(fin1.error?.code).toBe("LOCAL_VAULT_REF_NOT_ALLOWED");
    const stepFailed1 = tRevokeDuringInspect.events.find(
      (e) => e.event.kind === "step_failed",
    );
    expect(stepFailed1?.event.kind).toBe("step_failed");
    if (stepFailed1?.event.kind === "step_failed") {
      expect(stepFailed1.event.error.code).toBe("LOCAL_VAULT_REF_NOT_ALLOWED");
    }
    expect(tRevokeDuringInspect.typedTexts).toEqual([]);
    expect(tRevokeDuringInspect.getRedeemCalls()).toBe(0);
    expect(JSON.stringify(tRevokeDuringInspect.events)).not.toContain(
      "MidFlightRevokedSecret!88",
    );

    // Case 2: Authorization flips to revoked specifically at final extraAdmit dispatch;
    // verifies extraAdmit blocks typing, returns LOCAL_VAULT_REF_NOT_ALLOWED, and zeroes bytes.
    const capturedBuffers: Uint8Array[] = [];
    const baseVault = new LocalVaultResolver({
      allowPrefixes: ["hashicorp_vault_agent:secret/data/erp/|app=notepad.exe"],
      vaultAgentAddr: "http://127.0.0.1:8200",
      deps: {
        fetch: async () =>
          jsonResponse({
            data: {
              data: { password: "ExtraAdmitRevokedSecret!99" },
              metadata: {},
            },
          }),
      },
    });
    let authChecks = 0;
    const origResolve = baseVault.resolve.bind(baseVault);
    const origIsAuthorized = baseVault.isAuthorized.bind(baseVault);
    baseVault.resolve = async (ref, opts) => {
      const res = await origResolve(ref, opts);
      if (res.ok) capturedBuffers.push(res.bytes);
      return res;
    };
    baseVault.isAuthorized = (ref, destination) => {
      authChecks += 1;
      // 1 = resolveLocal post-resolve check, 2 = post-inspectLiveDesktopWindow check,
      // 3 = final extraAdmit check inside safety.runInJob.
      if (authChecks >= 3) {
        return {
          ok: false,
          code: "LOCAL_VAULT_REF_NOT_ALLOWED",
          reason: "ref_not_allowed",
          message: "revoked at final dispatch",
        };
      }
      return origIsAuthorized(ref, destination);
    };

    const tRevokeAtAdmit = await setupRunnerWithLocalVault({
      localVault: baseVault,
      withRedeemBridge: true,
    });
    const ack2 = await tRevokeAtAdmit.remote.run({
      deskContractVersion: 3,
      jobId: "job-revoke-admit",
      deskId: "default",
      fencingToken: "1",
      idempotencyKey: "idem-revoke-admit",
      subject: {
        subjectKind: "workflow",
        subjectRef: "erp-wf",
        subjectVersion: "1",
        displayName: "ERP Robot",
        apps: ["notepad.exe"],
      },
      script: desktopScript([
        {
          id: "fill-pw",
          action: "typeSecret",
          target: uiaTarget(),
          secretRef: "erp:password",
        },
      ]),
      schemaHash: DESKTOP_SCRIPT_SCHEMA_HASH,
      machineVaultRefs: [
        {
          stepId: "fill-pw",
          machineVaultRef: {
            kind: "hashicorp_vault_agent",
            path: "secret/data/erp/bot1",
            field: "password",
          },
          expectedWindow: {
            app: "notepad.exe",
            processName: "notepad.exe",
            windowTitle: "Untitled - Notepad",
          },
        },
      ],
      allowShell: false,
      screenshots: "off",
      timeoutMs: 30_000,
    });
    expect(ack2.accepted).toBe(true);
    const fin2 = await tRevokeAtAdmit.waitFinished();
    expect(authChecks).toBeGreaterThanOrEqual(3);
    expect(fin2.status).toBe("failed");
    expect(fin2.error?.code).toBe("LOCAL_VAULT_REF_NOT_ALLOWED");
    expect(tRevokeAtAdmit.typedTexts).toEqual([]);
    expect(tRevokeAtAdmit.getRedeemCalls()).toBe(0);
    expect(capturedBuffers.length).toBe(1);
    expect(Array.from(capturedBuffers[0] ?? []).every((b) => b === 0)).toBe(
      true,
    );
    expect(JSON.stringify(tRevokeAtAdmit.events)).not.toContain(
      "ExtraAdmitRevokedSecret!99",
    );
  });
});
