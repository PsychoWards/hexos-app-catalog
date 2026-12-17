// Type imports only: each script is compiled standalone, so runtime imports of sibling files wouldn't resolve.
import { createHash, generateKeyPairSync, pbkdf2Sync, randomBytes } from "node:crypto";
import { chownSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

import type { ContextMount, HookContext } from "../_lib/hook_context";

/**
 * Authelia has no admin API for OpenID Connect clients - unlike Authentik's own connect hooks,
 * registering one means editing Authelia's own config and restarting it, so this hook runs under
 * Authelia's resourceId (the only context that can call ctx.restartApp() on it), the same way
 * authentik/sync_base_url.ts's own onAfterUpgrade hook runs under its app to call
 * updateAppValues(). Immich's side needs no restart - its automation API key (minted by
 * immich/hooks.ts's bootstrap()) takes settings changes live, the same key
 * immich/hooks.ts's own connectAuthentik() reads.
 *
 * identity_providers.oidc.hmac_secret and jwks (the provider's own signing key) are provider-wide,
 * generated once and kept in .hexos_oidc_state.json next to Authelia's config - a dotfile outside
 * config.d, so config_path's directory scan never has to decide whether to load it. Each
 * connect-X hook adds its own entry to the one clients list in config.d/identity_providers.yaml:
 * Authelia's own docs warn against splitting one list like that across more than one file, so it
 * stays a single file every such hook reads, updates and rewrites whole.
 *
 * Authelia stores a client secret as a salted PBKDF2-HMAC-SHA512 digest, not the plaintext -
 * format and defaults (120000 iterations, 16-byte salt, 64-byte key, '+' in the result rewritten
 * to '.', no padding) taken from go-crypt, the Go library Authelia hashes with
 * (github.com/go-crypt/crypt, internal/encoding/base64adapted.go and algorithm/pbkdf2). Immich's
 * own API still gets the plaintext secret, which only this file's state keeps.
 */

const APPS_UID = 568;
const PBKDF2_ITERATIONS = 120_000;

function configMount(ctx: HookContext): ContextMount | undefined {
  return ctx.mounts.find((m) => m.containerPath === "/config") ?? ctx.mounts.find((m) => m.hostPath.replace(/\/+$/, "").endsWith("/authelia/config"));
}

/** Immich's own data mount, where immich/hooks.ts's bootstrap() caches its automation API key. */
function immichDataMount(mounts: ContextMount[]): ContextMount | undefined {
  return mounts.find((m) => m.containerPath === "/data") ?? mounts.find((m) => m.hostPath.endsWith("/immich"));
}

function immichApiKey(mounts: ContextMount[]): string | undefined {
  const dir = immichDataMount(mounts);
  if (!dir?.localPath) return undefined;
  try {
    const key = readFileSync(`${dir.localPath}/hexos_api_key`, "utf-8").trim();
    return key.length > 0 ? key : undefined;
  } catch {
    return undefined;
  }
}

/** The address the "domain" install question collected - what session.cookies in configuration.yaml already uses. */
async function authDomain(ctx: HookContext): Promise<string> {
  const values = ctx.getAppValues ? await ctx.getAppValues().catch(() => null) : null;
  const authelia = (values?.authelia ?? {}) as { additional_envs?: Array<{ name?: unknown; value?: unknown }> };
  const domainEnv = authelia.additional_envs?.find((env) => env.name === "HEXOS_DOMAIN")?.value;
  const domain = typeof domainEnv === "string" && domainEnv ? domainEnv : ctx.baseUrl;
  return domain.replace(/\/+$/, "");
}

/** go-crypt's "Base64 (Adapted)": standard base64, '+' rewritten to '.', no padding. */
function adaptedBase64(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, ".").replace(/=+$/, "");
}

export function pbkdf2Sha512Hash(secret: string): string {
  const salt = randomBytes(16);
  const key = pbkdf2Sync(secret, salt, PBKDF2_ITERATIONS, 64, "sha512");
  return `$pbkdf2-sha512$${PBKDF2_ITERATIONS}$${adaptedBase64(salt)}$${adaptedBase64(key)}`;
}

function generateJwksKey(): string {
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return privateKey;
}

export interface OidcClientState {
  clientId: string;
  clientName: string;
  /** Kept so a rerun (a rotated Immich API key, say) can push the same secret back to Immich. */
  clientSecret: string;
  clientSecretHash: string;
  redirectUris: string[];
}

export interface OidcState {
  hmacSecret: string;
  jwksKeyPem: string;
  clients: Record<string, OidcClientState>;
}

export function readOidcState(path: string): OidcState {
  if (existsSync(path)) {
    try {
      const parsed = JSON.parse(readFileSync(path, "utf-8")) as Partial<OidcState>;
      if (typeof parsed.hmacSecret === "string" && typeof parsed.jwksKeyPem === "string") {
        return { hmacSecret: parsed.hmacSecret, jwksKeyPem: parsed.jwksKeyPem, clients: parsed.clients ?? {} };
      }
    } catch {
      // Unreadable or malformed: start fresh rather than fail outright.
    }
  }
  return { hmacSecret: randomBytes(48).toString("base64url"), jwksKeyPem: generateJwksKey(), clients: {} };
}

function writeOidcState(path: string, state: OidcState): void {
  writeFileSync(path, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  chownSync(path, APPS_UID, APPS_UID);
}

function quote(text: string): string {
  return `'${text.replace(/'/g, "''")}'`;
}

function indentBlock(text: string, spaces: number): string {
  const pad = " ".repeat(spaces);
  return text
    .trim()
    .split("\n")
    .map((line) => `${pad}${line}`)
    .join("\n");
}

export function identityProvidersYaml(state: OidcState): string {
  const lines: string[] = [
    "---",
    "identity_providers:",
    "  oidc:",
    `    hmac_secret: ${quote(state.hmacSecret)}`,
    "    jwks:",
    "      - algorithm: 'RS256'",
    "        use: 'sig'",
    "        key: |",
    indentBlock(state.jwksKeyPem, 10),
    "    clients:",
  ];
  for (const client of Object.values(state.clients)) {
    lines.push(`      - client_id: ${quote(client.clientId)}`);
    lines.push(`        client_name: ${quote(client.clientName)}`);
    lines.push(`        client_secret: ${quote(client.clientSecretHash)}`);
    lines.push("        redirect_uris:");
    for (const uri of client.redirectUris) lines.push(`          - ${quote(uri)}`);
    lines.push("        authorization_policy: 'one_factor'");
    // Immich's own OAuth client defaults to client_secret_post (confirmed against a live instance);
    // Authelia's own client default is client_secret_basic, which makes the token exchange fail with
    // "Client authentication failed" even though every credential is correct.
    lines.push("        token_endpoint_auth_method: 'client_secret_post'");
  }
  return `${lines.join("\n")}\n`;
}

export async function connectImmich(ctx: HookContext): Promise<void> {
  await ctx.registerCheckpoints([
    { id: "locate", message: "Finding Immich" },
    { id: "provider", message: "Setting up sign-in in Authelia" },
    { id: "configure", message: "Turning on sign-in in Immich" },
  ]);

  const config = configMount(ctx);
  if (!config) ctx.fail("HexOS couldn't find Authelia's config folder. Check its storage mount and retry installation.");

  const immichUrl = await ctx.getInstalledAppUrl("immich");
  if (!immichUrl) ctx.fail("Immich isn't installed, or HexOS can't find its port");
  const immichBase = immichUrl!.replace(/\/+$/, "");
  const immichMounts = await ctx.getInstalledAppMounts("immich");
  const apiKey = immichApiKey(immichMounts);
  if (!apiKey) ctx.fail("Immich doesn't have its own automation key yet. Run Immich's own setup again, then try this once more.");
  await ctx.emitCheckpoint("locate");

  const statePath = `${config!.localPath}/.hexos_oidc_state.json`;
  const state = readOidcState(statePath);

  // Immich's own documented redirect URIs: https://docs.immich.app/administration/oauth
  const webRedirect = `${immichBase}/auth/login`;
  const mobileRedirect = "app.immich:///oauth-callback";
  const redirectUris = [webRedirect, mobileRedirect];

  const existingClient = state.clients.immich;
  const client: OidcClientState = existingClient
    ? { ...existingClient, redirectUris }
    : (() => {
        const clientSecret = randomBytes(32).toString("hex");
        return {
          clientId: `immich-${createHash("sha256").update(immichBase).digest("hex").slice(0, 12)}`,
          clientName: "Immich",
          clientSecret,
          clientSecretHash: pbkdf2Sha512Hash(clientSecret),
          redirectUris,
        };
      })();
  state.clients.immich = client;

  const configDir = `${config!.localPath}/config.d`;
  mkdirSync(configDir, { recursive: true });
  const yamlPath = `${configDir}/identity_providers.yaml`;
  const yaml = identityProvidersYaml(state);
  const changed = !existsSync(yamlPath) || readFileSync(yamlPath, "utf-8") !== yaml;
  if (changed) {
    writeFileSync(yamlPath, yaml, { mode: 0o640 });
    chownSync(yamlPath, APPS_UID, APPS_UID);
  }
  writeOidcState(statePath, state);

  if (!changed) {
    await ctx.skipCheckpoint("provider", "Sign-in for Immich was already set up in Authelia");
  } else if (ctx.restartApp) {
    await ctx.restartApp();
    await ctx.emitCheckpoint("provider");
  } else {
    await ctx.emitCheckpoint("provider", "Saved - restart Authelia yourself to turn sign-in for Immich on");
  }

  const issuerUrl = await authDomain(ctx);
  const configRes = await fetch(`${immichBase}/api/admin/config`, {
    headers: { "x-api-key": apiKey! },
    signal: AbortSignal.timeout(10_000),
  });
  if (!configRes.ok) ctx.fail("Immich didn't return its current configuration");
  const current = (await configRes.json()) as Record<string, unknown>;
  const oauth = (current.oauth ?? {}) as Record<string, unknown>;

  // Confirmed against Authentik's own connect hook for the same local-address case: Immich's OIDC
  // client refuses discovery against a plain-http issuer unless told it's expected.
  const allowInsecureRequests = !issuerUrl.startsWith("https:");

  const write = await fetch(`${immichBase}/api/admin/config`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", "x-api-key": apiKey! },
    body: JSON.stringify({
      ...current,
      oauth: { ...oauth, enabled: true, issuerUrl, clientId: client.clientId, clientSecret: client.clientSecret, allowInsecureRequests },
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!write.ok) ctx.fail("Immich didn't accept its sign-in settings");
  await ctx.emitCheckpoint("configure");
}
