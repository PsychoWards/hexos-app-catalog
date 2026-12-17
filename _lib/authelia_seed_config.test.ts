import { describe, expect, mock, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Giving a file to user 568 needs root, so the ownership is checked on a real install
mock.module("node:fs", () => ({ ...require("node:fs"), chownSync: () => {} }));
const { configurationYaml, seedConfig, usersDatabaseYaml } = await import("../authelia/seed_config");
const authelia = (await import("../authelia.json")).default as {
  requirements: Record<string, unknown>;
  hooks: Array<Record<string, unknown>>;
  installation_questions: Array<{ key: string; type: string }>;
  app_values: { authelia: { additional_envs: Array<{ name: string; value: string }>; config_path: string } };
};

const DOMAIN = "https://auth.k7q2m9.relay.hexos.com";

describe("configuration.yaml", () => {
  test("the session cookie's domain is the hostname, without the scheme or a trailing slash", () => {
    const yaml = configurationYaml(`${DOMAIN}/`);
    expect(yaml).toContain('domain: "auth.k7q2m9.relay.hexos.com"');
    expect(yaml).toContain(`authelia_url: "${DOMAIN}/"`);
  });

  test("never sets default_redirection_url - Authelia refuses one equal to authelia_url", () => {
    expect(configurationYaml(DOMAIN)).not.toContain("default_redirection_url");
  });

  test("points the file-based backend at users_database.yml, in the same folder", () => {
    expect(configurationYaml(DOMAIN)).toContain("path: /config/users_database.yml");
  });

  test("carries a default policy, a notifier, and nothing the chart already sets through an env var", () => {
    const yaml = configurationYaml(DOMAIN);
    expect(yaml).toContain("default_policy: one_factor");
    expect(yaml).toContain("filename: /config/notification.txt");
    expect(yaml).not.toContain("secret");
    expect(yaml).not.toContain("encryption_key");
  });

  test("a bare address that doesn't parse as a URL is kept as the cookie domain rather than failing", () => {
    expect(configurationYaml("10.0.0.5")).toContain('domain: "10.0.0.5"');
  });
});

describe("users_database.yml", () => {
  test("writes the one account under admins, disabled: false", () => {
    const yaml = usersDatabaseYaml("admin", "Admin", "admin@auth.example.com", "$argon2id$v=19$m=65536,t=3,p=4$salt$hash");
    expect(yaml).toContain('"admin":');
    expect(yaml).toContain("disabled: false");
    expect(yaml).toContain('displayname: "Admin"');
    expect(yaml).toContain('password: "$argon2id$v=19$m=65536,t=3,p=4$salt$hash"');
    expect(yaml).toContain('email: "admin@auth.example.com"');
    expect(yaml).toContain("- admins");
  });

  test("escapes a quote or backslash in a display name rather than breaking the YAML", () => {
    const yaml = usersDatabaseYaml("admin", 'The "Owner"\\', "a@b.com", "hash");
    expect(yaml).toContain('displayname: "The \\"Owner\\"\\\\"');
  });
});

function fakeBox(options: { signIn?: { username: string; password: string } | null; domainEnv?: string; mountMissing?: boolean } = {}) {
  const root = mkdtempSync(join(tmpdir(), "authelia-config-"));
  const config = join(root, "config");
  mkdirSync(config);
  const events: string[] = [];
  const ctx = {
    host: "10.0.0.5",
    port: 30133,
    mounts: options.mountMissing ? [] : [{ hostPath: "/mnt/tank/Applications/authelia/config", containerPath: "/config", localPath: config }],
    signIn: options.signIn === null ? undefined : (options.signIn ?? { username: "admin", password: "hunter22" }),
    registerCheckpoints: async () => {},
    emitCheckpoint: async (id: string) => void events.push(`done:${id}`),
    skipCheckpoint: async (id: string, message?: string) => void events.push(message ? `skip:${id}:${message}` : `skip:${id}`),
    fail: (message: string) => {
      throw new Error(message);
    },
    getAppValues: async () => ({ authelia: { additional_envs: [{ name: "HEXOS_DOMAIN", value: options.domainEnv ?? DOMAIN }] } }),
  };
  return { ctx: ctx as never, config, events };
}

describe("before the first start", () => {
  test("a fresh install gets both files under config.d, and the password is hashed with argon2id", async () => {
    const box = fakeBox();
    await seedConfig(box.ctx);
    expect(existsSync(join(box.config, "config.d", "configuration.yaml"))).toBe(true);
    expect(existsSync(join(box.config, "users_database.yml"))).toBe(true);
    expect(box.events).toEqual(["done:config"]);
    const users = readFileSync(join(box.config, "users_database.yml"), "utf8");
    expect(users).toMatch(/password: "\$argon2id\$/);
    expect(users).not.toContain("hunter22");
  });

  test("an owner's edits to either file stay on a later run", async () => {
    const box = fakeBox();
    mkdirSync(join(box.config, "config.d"));
    writeFileSync(join(box.config, "config.d", "configuration.yaml"), "mine");
    writeFileSync(join(box.config, "users_database.yml"), "mine too");
    await seedConfig(box.ctx);
    expect(readFileSync(join(box.config, "config.d", "configuration.yaml"), "utf8")).toBe("mine");
    expect(readFileSync(join(box.config, "users_database.yml"), "utf8")).toBe("mine too");
    expect(box.events).toEqual(["skip:config:Kept Authelia's configuration from before"]);
  });

  test("falls back to the server's own address when the domain env is missing", async () => {
    const box = fakeBox({ domainEnv: "" });
    await seedConfig(box.ctx);
    const config = readFileSync(join(box.config, "config.d", "configuration.yaml"), "utf8");
    expect(config).toContain('domain: "10.0.0.5"');
    expect(config).toContain('authelia_url: "http://10.0.0.5:30133/"');
  });

  test("refuses a sign-in HexOS didn't give it", async () => {
    const box = fakeBox({ signIn: null });
    await expect(seedConfig(box.ctx)).rejects.toThrow("didn't provide Authelia's sign-in");
  });

  test("refuses an empty password", async () => {
    const box = fakeBox({ signIn: { username: "admin", password: "" } });
    await expect(seedConfig(box.ctx)).rejects.toThrow("non-empty password");
  });

  test("refuses an account name with a character Authelia's user database can't take as a YAML key", async () => {
    const box = fakeBox({ signIn: { username: "admin!", password: "hunter22" } });
    await expect(seedConfig(box.ctx)).rejects.toThrow("letters, numbers, dots, underscores or hyphens");
  });

  test("fails cleanly when the config mount is missing", async () => {
    const box = fakeBox({ mountMissing: true });
    await expect(seedConfig(box.ctx)).rejects.toThrow("couldn't find Authelia's config folder");
  });
});

describe("the script", () => {
  test("the domain question is the one requirements.one_address names", () => {
    expect(authelia.requirements.one_address).toBe("domain");
    expect(authelia.installation_questions.find((q) => q.key === "domain")?.type).toBe("text");
  });

  test("the domain question's answer reaches the hook through the chart's own additional_envs", () => {
    expect(authelia.app_values.authelia.additional_envs).toContainEqual({ name: "HEXOS_DOMAIN", value: "$QUESTION(domain)" });
  });

  test("the seed hook runs once, before Authelia's first start", () => {
    const hook = authelia.hooks.find((h) => h.id === "seed-config");
    expect(hook).toMatchObject({ events: ["onBeforeInstall"], script: "authelia/seed_config.ts", entrypoint: "seedConfig" });
  });

  test("config_path is a directory, so a connect-X hook can add its own identity_providers file", () => {
    expect(authelia.app_values.authelia.config_path).toBe("/config/config.d");
  });

  test("an existing install is moved onto config.d after an upgrade", () => {
    const hook = authelia.hooks.find((h) => h.id === "migrate-config-dir");
    expect(hook).toMatchObject({ events: ["onAfterUpgrade"], script: "authelia/migrate_config_dir.ts", entrypoint: "run" });
  });

  test("Connect to Immich needs both apps installed and running", () => {
    const hook = authelia.hooks.find((h) => h.id === "connect-immich");
    expect(hook).toMatchObject({ kind: "connect", script: "authelia/connect_immich.ts", entrypoint: "connectImmich" });
    expect(hook?.conditions).toContainEqual({ role: "visibility", type: "appInstalled", app: "immich" });
  });
});
