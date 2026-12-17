// Type imports only: each script is compiled standalone, so runtime imports of sibling files wouldn't resolve.
import { existsSync, mkdirSync, renameSync } from "node:fs";

import type { HookContext } from "../_lib/hook_context";

/**
 * An install from before config.d existed has configuration.yaml directly under /config, with
 * app_values.authelia.config_path still pointing at that one file. This moves the file into
 * config.d (so a later connect-X hook can add its own identity_providers.oidc file beside it)
 * and then points config_path at the directory - onAfterUpgrade, the same timing
 * authentik/sync_base_url.ts's own resync hook uses, since updateAppValues's restart should
 * follow the upgrade's own, not race it. users_database.yml keeps its place: its path is set as
 * an absolute /config path inside configuration.yaml itself, not derived from config_path.
 */
export async function run(ctx: HookContext): Promise<void> {
  await ctx.registerCheckpoints([{ id: "migrate", message: "Moving Authelia's configuration into its own folder" }]);

  const config = ctx.mounts.find((m) => m.containerPath === "/config") ?? ctx.mounts.find((m) => m.hostPath.replace(/\/+$/, "").endsWith("/authelia/config"));
  if (!config) {
    await ctx.skipCheckpoint("migrate", "HexOS couldn't find Authelia's config folder");
    return;
  }

  const oldPath = `${config.localPath}/configuration.yaml`;
  const newPath = `${config.localPath}/config.d/configuration.yaml`;
  if (!existsSync(newPath) && existsSync(oldPath)) {
    mkdirSync(`${config.localPath}/config.d`, { recursive: true });
    renameSync(oldPath, newPath);
  }

  if (!ctx.updateAppValues) {
    await ctx.skipCheckpoint("migrate", "This HexOS version can't update Authelia's settings from a hook");
    return;
  }
  const changed = await ctx.updateAppValues((values) => {
    const authelia = ((values as Record<string, unknown>).authelia ??= {}) as { config_path?: string };
    authelia.config_path = "/config/config.d";
  });

  if (changed) await ctx.emitCheckpoint("migrate");
  else await ctx.skipCheckpoint("migrate", "Already using config.d");
}
