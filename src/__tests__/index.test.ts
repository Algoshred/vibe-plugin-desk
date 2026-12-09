import { afterAll, describe, expect, it } from "bun:test";
import { rmSync } from "node:fs";

import type { HostServices } from "@vibecontrols/plugin-sdk/contract";

import createPluginDefault, {
  createPlugin,
  DESK_PROVIDERS,
  DeskManager,
  type DeskKillService,
  DeskRemote,
} from "../index.js";
import { fakeHost, tempDir } from "./helpers.js";

const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function plugin() {
  const dataDir = tempDir();
  dirs.push(dataDir);
  return createPlugin({ name: "default", dataDir });
}

describe("vibe-plugin-desk", () => {
  it("exports the factory as default and named", () => {
    expect(createPluginDefault).toBe(createPlugin);
  });

  it("declares the meta contract and only the capabilities it uses", () => {
    const p = plugin();
    expect(p.name).toBe("desk");
    expect(p.apiPrefix).toBe("/api/desk");
    expect(p.capabilities).toEqual({ audit: true, telemetry: true });
    expect(p.metaProviders).toBe(DESK_PROVIDERS);
    expect(p.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(typeof p.createRoutes).toBe("function");
  });

  it("offers the browser, Linux, macOS, Windows and vision providers (BOFF-18070, BOFF-16566, BOFF-19303)", () => {
    expect(DESK_PROVIDERS.map((ref) => ref.pluginName)).toEqual([
      "desk-browser",
      "desk-x11",
      "desk-macos",
      "desk-windows",
      "desk-vision",
    ]);
    expect(
      DESK_PROVIDERS.find((ref) => ref.pluginName === "desk-windows")
        ?.packageName,
    ).toBe("@vibecontrols/vibe-plugin-desk-windows");
    expect(
      DESK_PROVIDERS.find((ref) => ref.pluginName === "desk-macos")
        ?.packageName,
    ).toBe("@vibecontrols/vibe-plugin-desk-macos");
    expect(
      DESK_PROVIDERS.find((ref) => ref.pluginName === "desk-vision")
        ?.packageName,
    ).toBe("@vibecontrols/vibe-plugin-desk-vision");
  });

  it("makes every provider opt-in (none is installed by default)", () => {
    for (const ref of DESK_PROVIDERS) {
      if (ref.pluginName === "desk-vision") {
        // desk-vision registers under its own provider type (`desk-vision`),
        // never as an electable `desk` provider.
        expect(ref.providerType).toBeUndefined();
      } else {
        expect(ref.providerType).toBe("desk");
      }
      expect(ref.defaultOn).toBeUndefined();
    }
  });

  it("starts the manager, registers it as a service, and stops cleanly", async () => {
    const p = plugin();
    const h = fakeHost();
    const telemetry: string[] = [];
    const host: HostServices = {
      ...h.host,
      telemetry: { emit: (e) => void telemetry.push(e) },
    };
    await p.onServerStart?.(undefined, host);
    const manager = h.services.get("desk/manager");
    expect(manager).toBeInstanceOf(DeskManager);
    // The bridge commands (BOFF-16560) reach the safety-checked service.
    expect(h.services.get("desk/remote")).toBeInstanceOf(DeskRemote);
    // A provider's own stop control presses the kill switch.
    const kill = h.services.get("desk/kill") as DeskKillService;
    kill.kill("macos-menu");
    expect((manager as DeskManager).killSwitchEngaged).toBe(true);
    kill.kill("Not A Label!");
    expect(telemetry).toContain("desk.meta.ready");
    expect((await (manager as DeskManager).health()).ready).toBe(true);

    await p.onServerStop?.({ reason: "shutdown" });
    expect((await (manager as DeskManager).health()).ready).toBe(false);
    await p.onServerStop?.();
  });

  it("adds the vibe desk commands to the CLI", () => {
    const names: string[] = [];
    const command = {
      command: (name: string) => {
        names.push(name);
        return command;
      },
      description: () => command,
      option: () => command,
      action: () => command,
    };
    plugin().onCliSetup?.(command, {});
    expect(names).toContain("desk");
    expect(names).toContain("approve <stewardId>");
  });

  it("provisions no provider when none is a platform default", async () => {
    const installs: string[] = [];
    const p = plugin();
    await p.provisionProviders?.({
      plugins: {
        install: async (name: string) => void installs.push(name),
        loadProvider: async (name: string) => void installs.push(name),
      },
    } as unknown as HostServices);
    expect(installs).toEqual([]);
  });

  it("serves its routes", async () => {
    const p = plugin();
    await p.onServerStart?.(undefined, fakeHost().host);
    const app = p.createRoutes?.() as { handle(r: Request): Promise<Response> };
    const res = await app.handle(new Request("http://localhost/providers"));
    expect(await res.json()).toEqual({ providers: [] });
  });
});
