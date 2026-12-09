import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import {
  DESK_ACTION_TYPES,
  type DeskAction,
  type DeskBackend,
  type DeskBackendResult,
  type ConfinedPaths,
} from "@vibecontrols/plugin-sdk/desk";

export interface Recorded {
  action: DeskAction;
  deskId: string;
  paths: ConfinedPaths;
}

/** A desk backend that records every call and answers with a fixed screenshot. */
export function fakeBackend(kind = "fake", over: Partial<DeskBackend> = {}) {
  const calls: Recorded[] = [];
  const backend: DeskBackend = {
    kind,
    actions: DESK_ACTION_TYPES,
    async act(action, { deskId, paths }): Promise<DeskBackendResult> {
      calls.push({ action, deskId, paths });
      return {
        ok: true,
        screenshotPng: new Uint8Array([137, 80, 78, 71]),
        text: action.type,
      };
    },
    ...over,
  };
  return { backend, calls };
}

/** An in-memory stand-in for the agent's provider registry, config and audit. */
export function fakeHost(config: Record<string, string> = {}) {
  const providers = new Map<string, unknown>();
  const byType = new Map<string, Map<string, unknown>>([["desk", providers]]);
  let elected: string | undefined;
  const services = new Map<string, unknown>();
  const audit: Array<{ event: string; payload?: Record<string, unknown> }> = [];
  const bucket = (type: string): Map<string, unknown> => {
    let map = byType.get(type);
    if (!map) {
      map = new Map<string, unknown>();
      byType.set(type, map);
    }
    return map;
  };
  const host: HostServices = {
    serviceRegistry: {
      registerProvider: (type, provider, name) =>
        void bucket(type).set(name, provider),
      getProviderByName: <T>(type: string, name: string) =>
        byType.get(type)?.get(name) as T | undefined,
      listProvidersForType: (type: string) =>
        [...(byType.get(type)?.keys() ?? [])].map((pluginName) => ({
          pluginName,
          isDefault: type === "desk" && pluginName === elected,
        })),
      registerService: (plugin, name, service) =>
        void services.set(`${plugin}/${name}`, service),
    },
    getConfig: async (key) => config[key],
    audit: { emit: (event, payload) => void audit.push({ event, payload }) },
  };
  return {
    host,
    config,
    providers,
    byType,
    services,
    audit,
    elect: (name: string | undefined) => {
      elected = name;
    },
  };
}

export function tempDir(): string {
  // realpath: macOS tmpdir is a symlink and the guard compares real paths.
  return realpathSync(mkdtempSync(join(tmpdir(), "vibe-desk-")));
}

/** A real, decodable PNG: a solid greyscale image of the given size and shade. */
export function solidPng(
  width: number,
  height: number,
  shade = 128,
): Uint8Array {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (bytes: Uint8Array) => {
    let c = 0xffffffff;
    for (const b of bytes) c = crcTable[(c ^ b) & 0xff]! ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type: string, data: Uint8Array) => {
    const out = new Uint8Array(12 + data.length);
    const view = new DataView(out.buffer);
    view.setUint32(0, data.length);
    out.set(new TextEncoder().encode(type), 4);
    out.set(data, 8);
    view.setUint32(8 + data.length, crc(out.subarray(4, 8 + data.length)));
    return out;
  };
  const header = new Uint8Array(13);
  const hv = new DataView(header.buffer);
  hv.setUint32(0, width);
  hv.setUint32(4, height);
  header.set([8, 0, 0, 0, 0], 8); // 8-bit greyscale
  const raw = new Uint8Array(height * (width + 1)).fill(shade);
  for (let y = 0; y < height; y += 1) raw[y * (width + 1)] = 0; // filter: none
  const parts = [
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("IDAT", new Uint8Array(deflateSync(raw))),
    chunk("IEND", new Uint8Array()),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}
