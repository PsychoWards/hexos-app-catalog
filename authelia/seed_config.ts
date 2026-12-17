// Type imports only: each script is compiled standalone, so runtime imports of sibling files wouldn't resolve.
import { randomBytes } from "node:crypto";
import { chownSync, existsSync, writeFileSync } from "node:fs";

import type { HookContext } from "../_lib/hook_context";

/**
 * Authelia refuses to start with no configuration.yml, and two of its sections - session's cookies
 * and access_control's rules - are lists HexOS can't set through env vars (Authelia only reads a
 * list of objects from the file itself). So this writes the whole file once, before Authelia's
 * first start, together with users_database.yml for the one account HexOS's own sign-in step
 * collects. Both are written once, so an owner's later edits - more users, access control rules for
 * other apps' forward-auth - stay untouched by a later run or script update.
 *
 * The domain question's answer reaches this script the way a custom app's own values do: through an
 * env var (HEXOS_DOMAIN) read back from app_values, since there's no app_values.network.domain of
 * its own the way a TrueNAS-native chart has.
 */

const APPS_UID = 568;
const USERNAME = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;

function secret(bytes = 32): string {
  return randomBytes(bytes).toString("hex");
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

export function configurationYaml(domain: string, secrets: { session: string; storage: string; jwt: string }): string {
  const base = domain.replace(/\/+$/, "");
  const host = hostOf(base);
  return `${[
    "---",
    "server:",
    '  address: "tcp://:9091/"',
    "",
    "log:",
    "  level: info",
    "",
    "identity_validation:",
    "  reset_password:",
    `    jwt_secret: "${secrets.jwt}"`,
    "",
    "authentication_backend:",
    "  file:",
    "    path: /config/users_database.yml",
    "",
    "access_control:",
    "  default_policy: one_factor",
    "",
    "session:",
    `  secret: "${secrets.session}"`,
    "  cookies:",
    `    - domain: "${host}"`,
    `      authelia_url: "${base}/"`,
    `      default_redirection_url: "${base}/"`,
    "",
    "regulation:",
    "  max_retries: 3",
    "  find_time: 2m",
    "  ban_time: 5m",
    "",
    "storage:",
    `  encryption_key: "${secrets.storage}"`,
    "  local:",
    "    path: /config/db.sqlite3",
    "",
    "notifier:",
    "  filesystem:",
    "    filename: /config/notification.txt",
  ].join("\n")}\n`;
}

export function usersDatabaseYaml(username: string, displayName: string, email: string, passwordHash: string): string {
  const quote = (text: string) => `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  return `${[
    "---",
    "users:",
    `  ${quote(username)}:`,
    "    disabled: false",
    `    displayname: ${quote(displayName)}`,
    `    password: ${quote(passwordHash)}`,
    `    email: ${quote(email)}`,
    "    groups:",
    "      - admins",
  ].join("\n")}\n`;
}

/** Written once, so an owner's edits (or added users, or access control rules) stay. */
function writeOnce(path: string, text: string): boolean {
  if (existsSync(path)) return false;
  writeFileSync(path, text, { mode: 0o640 });
  chownSync(path, APPS_UID, APPS_UID);
  return true;
}

export async function seedConfig(ctx: HookContext): Promise<void> {
  await ctx.registerCheckpoints([{ id: "config", message: "Setting up Authelia's configuration" }]);

  const config = ctx.mounts.find((m) => m.containerPath === "/config") ?? ctx.mounts.find((m) => m.hostPath.replace(/\/+$/, "").endsWith("/authelia/config"));
  if (!config) ctx.fail("HexOS couldn't find Authelia's config folder. Check its storage mount and retry installation.");

  const account = ctx.signIn;
  if (!account) ctx.fail("HexOS didn't provide Authelia's sign-in. Retry installation and choose an account name and password.");
  const { username, password } = account;
  if (typeof username !== "string" || !USERNAME.test(username)) {
    ctx.fail("Authelia's account name must use letters, numbers, dots, underscores or hyphens, and start with a letter or number.");
  }
  if (typeof password !== "string" || password.length === 0) ctx.fail("Choose a non-empty password for Authelia.");

  const values = ctx.getAppValues ? await ctx.getAppValues().catch(() => null) : null;
  const envs = (values?.envs ?? []) as Array<{ name?: unknown; value?: unknown }>;
  const domainEnv = envs.find((env) => env.name === "HEXOS_DOMAIN")?.value;
  const domain = typeof domainEnv === "string" && domainEnv ? domainEnv : `http://${ctx.host}:${ctx.port}`;

  const wroteConfig = writeOnce(`${config!.localPath}/configuration.yml`, configurationYaml(domain, { session: secret(), storage: secret(), jwt: secret() }));

  const displayName = username.charAt(0).toUpperCase() + username.slice(1);
  const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
  const wroteUsers = writeOnce(`${config!.localPath}/users_database.yml`, usersDatabaseYaml(username, displayName, `${username}@${hostOf(domain)}`, hash));

  if (wroteConfig || wroteUsers) await ctx.emitCheckpoint("config");
  else await ctx.skipCheckpoint("config", "Kept Authelia's configuration from before");
}
