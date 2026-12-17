import { afterEach, describe, expect, mock, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Giving a file to user 568 needs root, so the ownership is checked on a real install
mock.module("node:fs", () => ({ ...require("node:fs"), chownSync: () => {} }));
const { connectImmich, identityProvidersYaml, pbkdf2Sha512Hash, readOidcState } = await import("../authelia/connect_immich");
const authelia = (await import("../authelia.json")).default as { hooks: Array<Record<string, unknown>> };

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("pbkdf2Sha512Hash", () => {
  test("matches Authelia's own $pbkdf2-sha512$<iterations>$<salt>$<digest> shape", () => {
    const hash = pbkdf2Sha512Hash("a-secret");
    expect(hash).toMatch(/^\$pbkdf2-sha512\$120000\$[A-Za-z0-9./]{22}\$[A-Za-z0-9./]{86}$/);
  });

  test("never contains a raw '+' or '=' - go-crypt's adapted base64 has neither", () => {
    const hash = pbkdf2Sha512Hash("another-secret");
    expect(hash).not.toContain("+");
    expect(hash).not.toContain("=");
  });

  test("two calls for the same secret differ - a fresh random salt each time", () => {
    expect(pbkdf2Sha512Hash("same")).not.toBe(pbkdf2Sha512Hash("same"));
  });
});

describe("identityProvidersYaml", () => {
  const state = {
    hmacSecret: "hmac-secret-value",
    jwksKeyPem: "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----",
    clients: {
      immich: {
        clientId: "immich-abc123",
        clientName: "Immich",
        clientSecret: "plaintext-not-written-here",
        clientSecretHash: "$pbkdf2-sha512$120000$salt$digest",
        redirectUris: ["https://immich.example.com/auth/login", "app.immich:///oauth-callback"],
      },
    },
  };

  test("carries the provider's own secret and signing key, and the plaintext secret nowhere", () => {
    const yaml = identityProvidersYaml(state);
    expect(yaml).toContain("hmac_secret: 'hmac-secret-value'");
    expect(yaml).toContain("-----BEGIN PRIVATE KEY-----");
    expect(yaml).toContain("client_secret: '$pbkdf2-sha512$120000$salt$digest'");
    expect(yaml).not.toContain("plaintext-not-written-here");
  });

  test("lists both of Immich's redirect URIs under one_factor", () => {
    const yaml = identityProvidersYaml(state);
    expect(yaml).toContain("- 'https://immich.example.com/auth/login'");
    expect(yaml).toContain("- 'app.immich:///oauth-callback'");
    expect(yaml).toContain("authorization_policy: 'one_factor'");
  });

  test("matches Immich's own client_secret_post default, not Authelia's client_secret_basic default", () => {
    expect(identityProvidersYaml(state)).toContain("token_endpoint_auth_method: 'client_secret_post'");
  });

  test("a second client's entry doesn't replace the first's", () => {
    const yaml = identityProvidersYaml({
      ...state,
      clients: { ...state.clients, nextcloud: { ...state.clients.immich, clientId: "nextcloud-xyz", clientName: "Nextcloud" } },
    });
    expect(yaml).toContain("'immich-abc123'");
    expect(yaml).toContain("'nextcloud-xyz'");
  });

  test("escapes a single quote in the hmac secret rather than breaking the YAML", () => {
    const yaml = identityProvidersYaml({ ...state, hmacSecret: "it's a secret" });
    expect(yaml).toContain("hmac_secret: 'it''s a secret'");
  });
});

describe("readOidcState", () => {
  test("a missing file gets a fresh provider secret and signing key", () => {
    const root = mkdtempSync(join(tmpdir(), "authelia-oidc-"));
    const state = readOidcState(join(root, "missing.json"));
    expect(state.hmacSecret.length).toBeGreaterThanOrEqual(40);
    expect(state.jwksKeyPem).toContain("BEGIN PRIVATE KEY");
    expect(state.clients).toEqual({});
  });

  test("a malformed file also gets a fresh state rather than throwing", () => {
    const root = mkdtempSync(join(tmpdir(), "authelia-oidc-"));
    const path = join(root, "state.json");
    writeFileSync(path, "not json");
    expect(() => readOidcState(path)).not.toThrow();
  });
});

function fakeFetch(handlers: Record<string, (req: Request) => Response | Promise<Response>>) {
  return mock((input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = init?.method ?? "GET";
    const key = `${method} ${new URL(url).pathname}`;
    const handler = handlers[key];
    if (!handler) throw new Error(`Unhandled fetch: ${key}`);
    return handler(new Request(url, init));
  });
}

function fakeBox(
  options: {
    configMountMissing?: boolean;
    immichApiKey?: string | null;
    immichUrl?: string | null;
    domainEnv?: string;
    restartApp?: boolean;
    issuer?: string;
  } = {},
) {
  const root = mkdtempSync(join(tmpdir(), "authelia-connect-immich-"));
  const config = join(root, "config");
  mkdirSync(config);
  const immichData = join(root, "immich-data");
  mkdirSync(immichData);
  if (options.immichApiKey !== null) writeFileSync(join(immichData, "hexos_api_key"), options.immichApiKey ?? "immich-api-key");

  const events: string[] = [];
  const restartCalls: number[] = [];
  const ctx = {
    baseUrl: "http://10.0.0.5:30133",
    mounts: options.configMountMissing ? [] : [{ hostPath: "/mnt/tank/Applications/authelia/config", containerPath: "/config", localPath: config }],
    registerCheckpoints: async () => {},
    emitCheckpoint: async (id: string, message?: string) => void events.push(message ? `done:${id}:${message}` : `done:${id}`),
    skipCheckpoint: async (id: string, message?: string) => void events.push(message ? `skip:${id}:${message}` : `skip:${id}`),
    fail: (message: string) => {
      throw new Error(message);
    },
    getAppValues: async () => ({ authelia: { additional_envs: [{ name: "HEXOS_DOMAIN", value: options.domainEnv ?? options.issuer ?? "https://auth.example.com" }] } }),
    getInstalledAppMounts: async () => (options.immichUrl === null ? [] : [{ hostPath: "/mnt/tank/Media/immich", containerPath: "/data", localPath: immichData }]),
    getInstalledAppUrl: async () => (options.immichUrl === undefined ? "http://10.0.0.5:2283" : options.immichUrl),
    restartApp: options.restartApp === false ? undefined : async () => void restartCalls.push(1),
  };
  return { ctx: ctx as never, config, events, restartCalls };
}

describe("connectImmich", () => {
  test("fails cleanly when Authelia's config mount is missing", async () => {
    const box = fakeBox({ configMountMissing: true });
    globalThis.fetch = fakeFetch({}) as never;
    await expect(connectImmich(box.ctx)).rejects.toThrow("couldn't find Authelia's config folder");
  });

  test("fails cleanly when Immich has no automation key yet", async () => {
    const box = fakeBox({ immichApiKey: null });
    globalThis.fetch = fakeFetch({}) as never;
    await expect(connectImmich(box.ctx)).rejects.toThrow("doesn't have its own automation key yet");
  });

  test("fails cleanly when Immich isn't installed", async () => {
    const box = fakeBox({ immichUrl: null });
    globalThis.fetch = fakeFetch({}) as never;
    await expect(connectImmich(box.ctx)).rejects.toThrow("Immich isn't installed");
  });

  test("a fresh connection writes Authelia's config, restarts it, and turns sign-in on in Immich", async () => {
    const box = fakeBox({ issuer: "https://auth.example.com" });
    let putBody: Record<string, unknown> | undefined;
    globalThis.fetch = fakeFetch({
      "GET /api/admin/config": () => new Response(JSON.stringify({ oauth: { enabled: false } }), { status: 200 }),
      "PUT /api/admin/config": async (req) => {
        putBody = (await req.json()) as Record<string, unknown>;
        return new Response("{}", { status: 200 });
      },
    }) as never;

    await connectImmich(box.ctx);

    const yamlPath = join(box.config, "config.d", "identity_providers.yaml");
    expect(existsSync(yamlPath)).toBe(true);
    const yaml = readFileSync(yamlPath, "utf8");
    expect(yaml).toContain("immich-");
    expect(yaml).toContain("- 'http://10.0.0.5:2283/auth/login'");
    expect(yaml).toContain("- 'app.immich:///oauth-callback'");

    expect(box.restartCalls.length).toBe(1);
    expect(box.events).toContain("done:provider");
    expect(box.events).toContain("done:configure");

    const oauth = putBody?.oauth as Record<string, unknown>;
    expect(oauth.enabled).toBe(true);
    expect(oauth.issuerUrl).toBe("https://auth.example.com");
    expect(oauth.allowInsecureRequests).toBe(false);
    expect(typeof oauth.clientId).toBe("string");
    expect(typeof oauth.clientSecret).toBe("string");
  });

  test("allows insecure requests when the domain is plain http", async () => {
    const box = fakeBox({ issuer: "http://10.0.0.5:30133" });
    let putBody: Record<string, unknown> | undefined;
    globalThis.fetch = fakeFetch({
      "GET /api/admin/config": () => new Response(JSON.stringify({}), { status: 200 }),
      "PUT /api/admin/config": async (req) => {
        putBody = (await req.json()) as Record<string, unknown>;
        return new Response("{}", { status: 200 });
      },
    }) as never;

    await connectImmich(box.ctx);
    expect((putBody?.oauth as Record<string, unknown>).allowInsecureRequests).toBe(true);
  });

  test("a second run reuses the same client id and secret, and skips restarting again", async () => {
    const box = fakeBox();
    const responses: Array<Record<string, unknown>> = [];
    globalThis.fetch = fakeFetch({
      "GET /api/admin/config": () => new Response(JSON.stringify({}), { status: 200 }),
      "PUT /api/admin/config": async (req) => {
        responses.push((await req.json()) as Record<string, unknown>);
        return new Response("{}", { status: 200 });
      },
    }) as never;

    await connectImmich(box.ctx);
    await connectImmich(box.ctx);

    const [first, second] = responses.map((r) => r.oauth as Record<string, unknown>);
    expect(second.clientId).toBe(first.clientId);
    expect(second.clientSecret).toBe(first.clientSecret);
    expect(box.events.filter((e) => e === "done:provider").length).toBe(1);
    expect(box.events.filter((e) => e.startsWith("skip:provider")).length).toBe(1);
    expect(box.restartCalls.length).toBe(1);
  });

  test("fails cleanly when Immich refuses the new settings", async () => {
    const box = fakeBox();
    globalThis.fetch = fakeFetch({
      "GET /api/admin/config": () => new Response(JSON.stringify({}), { status: 200 }),
      "PUT /api/admin/config": () => new Response("nope", { status: 400 }),
    }) as never;
    await expect(connectImmich(box.ctx)).rejects.toThrow("didn't accept its sign-in settings");
  });

  test("saves even without restartApp, and says so instead of restarting", async () => {
    const box = fakeBox({ restartApp: false });
    globalThis.fetch = fakeFetch({
      "GET /api/admin/config": () => new Response(JSON.stringify({}), { status: 200 }),
      "PUT /api/admin/config": () => new Response("{}", { status: 200 }),
    }) as never;
    await connectImmich(box.ctx);
    expect(box.events.some((e) => e.includes("restart Authelia yourself"))).toBe(true);
  });
});

describe("the script", () => {
  test("Connect to Immich reruns when the install converges, e.g. a new Immich copy", () => {
    const hook = authelia.hooks.find((h) => h.id === "connect-immich");
    expect(hook?.rerun).toBe("converge");
  });
});
