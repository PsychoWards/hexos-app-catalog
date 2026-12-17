// Type imports only: each script is compiled standalone, so runtime imports of sibling files wouldn't resolve.
import { chownSync, existsSync, mkdirSync, writeFileSync } from "node:fs";

import type { HookContext } from "../_lib/hook_context";

/**
 * TrueNAS's own Authelia chart wires every scalar secret (the database and Redis passwords, the
 * storage encryption key, the session secret, the password-reset JWT) straight into the container
 * as an env var from app_values.authelia, and turns on a real configuration.yaml by setting
 * use_dummy_config to false. What's left for this file is the one dict and the one list Authelia
 * only reads from that file - the file-backed authentication_backend, and session.cookies - plus a
 * notifier, since Authelia refuses to start without one configured somewhere. Both this and
 * users_database.yml, for the one account HexOS's own sign-in step collects, are written once,
 * before Authelia's first start, so an owner's later edits (more users, access control rules for
 * other apps' forward-auth) stay untouched by a later run or script update.
 *
 * configuration.yaml lives under config.d rather than directly in /config, because a later
 * connect-X hook (connect_immich.ts, and others after it) needs its own file in that same
 * directory for identity_providers.oidc - Authelia merges every file a config directory holds,
 * and its own docs warn against splitting one section (such as oidc.clients) across more than
 * one file, so each concern gets a file of its own instead. migrate_config_dir.ts moves an
 * existing install's single configuration.yaml into config.d on upgrade.
 *
 * The domain question's answer reaches this script the way the chart's own values do: through an
 * env var (HEXOS_DOMAIN) read back from app_values.authelia.additional_envs.
 */

const APPS_UID = 568;
const USERNAME = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

export function configurationYaml(domain: string): string {
  const base = domain.replace(/\/+$/, "");
  const host = hostOf(base);
  return `${[
    "---",
    "authentication_backend:",
    "  file:",
    "    path: /config/users_database.yml",
    "",
    "access_control:",
    "  default_policy: one_factor",
    "",
    "session:",
    "  cookies:",
    `    - domain: "${host}"`,
    // Confirmed against a live instance: Authelia refuses a default_redirection_url that's
    // identical to authelia_url ("which is not permitted"), so this is left unset - sign-in redirects
    // back to whatever the owner was trying to reach, which is what most owners want anyway.
    `      authelia_url: "${base}/"`,
    "",
    "regulation:",
    "  max_retries: 3",
    "  find_time: 2m",
    "  ban_time: 5m",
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
  const authelia = (values?.authelia ?? {}) as { additional_envs?: Array<{ name?: unknown; value?: unknown }> };
  const domainEnv = authelia.additional_envs?.find((env) => env.name === "HEXOS_DOMAIN")?.value;
  const domain = typeof domainEnv === "string" && domainEnv ? domainEnv : `http://${ctx.host}:${ctx.port}`;

  mkdirSync(`${config!.localPath}/config.d`, { recursive: true });
  const wroteConfig = writeOnce(`${config!.localPath}/config.d/configuration.yaml`, configurationYaml(domain));

  const displayName = username.charAt(0).toUpperCase() + username.slice(1);
  const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
  const wroteUsers = writeOnce(`${config!.localPath}/users_database.yml`, usersDatabaseYaml(username, displayName, `${username}@${hostOf(domain)}`, hash));

  if (wroteConfig || wroteUsers) await ctx.emitCheckpoint("config");
  else await ctx.skipCheckpoint("config", "Kept Authelia's configuration from before");
}
