# Tagapaslang Menu
Discord bot + live license API + admin panel (single Python service).

## Env vars
| var | meaning |
|---|---|
| DISCORD_TOKEN | bot token (Discord Developer Portal) |
| ADMIN_PASSWORD | panel password (user = ADMIN_USER, default `Manok`) |
| GH_TOKEN | GitHub PAT (repo scope) - mirrors keys.json to `my-menu` + backs up DB |
| GH_DATA_REPO | private repo for DB backup (`tagapaslangmanok-hash/amn-license-data`) |
| GUILD_ID | optional, your server id -> slash commands appear instantly |
| ADMIN_IDS | optional, extra Discord user ids allowed to use admin commands |

## Commands
`/redeem license machokey` · `/genkey days amount` (0 = lifetime) · `/revoke key` · `/keyinfo key`

## Live
`GET /keys.json` is served from memory with `no-store`, so redeem/revoke is instant.
Point the Lua `keyListUrl` at `https://<your-host>/keys.json` for zero delay
(raw.githubusercontent.com caches ~5 min).
