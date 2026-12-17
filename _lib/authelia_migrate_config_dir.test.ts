import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { run } = await import("../authelia/migrate_config_dir");

function fakeBox(options: { mountMissing?: boolean; updateAppValues?: boolean | "unchanged" } = {}) {
  const root = mkdtempSync(join(tmpdir(), "authelia-migrate-"));
  const config = join(root, "config");
  mkdirSync(config);
  const events: string[] = [];
  let values: Record<string, unknown> = { authelia: { config_path: "/config/configuration.yaml" } };
  const ctx = {
    mounts: options.mountMissing ? [] : [{ hostPath: "/mnt/tank/Applications/authelia/config", containerPath: "/config", localPath: config }],
    registerCheckpoints: async () => {},
    emitCheckpoint: async (id: string) => void events.push(`done:${id}`),
    skipCheckpoint: async (id: string, message?: string) => void events.push(message ? `skip:${id}:${message}` : `skip:${id}`),
    updateAppValues:
      options.updateAppValues === false
        ? undefined
        : async (change: (v: Record<string, unknown>) => void) => {
            const before = JSON.stringify(values);
            change(values);
            if (options.updateAppValues === "unchanged") return false;
            return JSON.stringify(values) !== before || true;
          },
  };
  return { ctx: ctx as never, config, events, values: () => values };
}

describe("migrating config.d", () => {
  test("moves an existing configuration.yaml into config.d and points config_path at it", async () => {
    const box = fakeBox();
    writeFileSync(join(box.config, "configuration.yaml"), "mine");
    await run(box.ctx);
    expect(existsSync(join(box.config, "configuration.yaml"))).toBe(false);
    expect(readFileSync(join(box.config, "config.d", "configuration.yaml"), "utf8")).toBe("mine");
    expect((box.values().authelia as { config_path: string }).config_path).toBe("/config/config.d");
    expect(box.events).toEqual(["done:migrate"]);
  });

  test("an install already on config.d is left alone", async () => {
    const box = fakeBox();
    mkdirSync(join(box.config, "config.d"));
    writeFileSync(join(box.config, "config.d", "configuration.yaml"), "already here");
    writeFileSync(join(box.config, "configuration.yaml"), "stale copy, never written by a current install");
    await run(box.ctx);
    expect(readFileSync(join(box.config, "config.d", "configuration.yaml"), "utf8")).toBe("already here");
    expect(readFileSync(join(box.config, "configuration.yaml"), "utf8")).toBe("stale copy, never written by a current install");
  });

  test("nothing to migrate: still points config_path at config.d", async () => {
    const box = fakeBox();
    await run(box.ctx);
    expect(existsSync(join(box.config, "config.d"))).toBe(false);
    expect((box.values().authelia as { config_path: string }).config_path).toBe("/config/config.d");
  });

  test("skips cleanly when the config mount is missing", async () => {
    const box = fakeBox({ mountMissing: true });
    await run(box.ctx);
    expect(box.events).toEqual(["skip:migrate:HexOS couldn't find Authelia's config folder"]);
  });

  test("skips cleanly on a HexOS version without updateAppValues", async () => {
    const box = fakeBox({ updateAppValues: false });
    writeFileSync(join(box.config, "configuration.yaml"), "mine");
    await run(box.ctx);
    expect(existsSync(join(box.config, "config.d", "configuration.yaml"))).toBe(true);
    expect(box.events).toEqual(["skip:migrate:This HexOS version can't update Authelia's settings from a hook"]);
  });

  test("already up to date: updateAppValues reporting no change is skipped, not marked done", async () => {
    const box = fakeBox({ updateAppValues: "unchanged" });
    await run(box.ctx);
    expect(box.events).toEqual(["skip:migrate:Already using config.d"]);
  });
});
