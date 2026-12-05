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
| SCRIPT_KEY | long secret; the uploaded Lua is stored AES-encrypted (Fernet) on disk + in the GitHub backup. Keep it: without it a stored script can't be read (re-upload) |

## Commands
`/redeem license machokey` · `/genkey days amount` (0 = lifetime) · `/revoke key` · `/keyinfo key`

## Live
`GET /keys.json` is served from memory with `no-store`, so redeem/revoke is instant.
Point the Lua `keyListUrl` at `https://<your-host>/keys.json` for zero delay
(raw.githubusercontent.com caches ~5 min).

## Running the bot elsewhere (Discord blocks Render's IPs)
Render's shared IPs get HTTP 429 from Discord, so the bot must run on another host (your PC works).
1. On Render set `BOT_API_KEY` (any long random string) and **remove** `DISCORD_TOKEN`.
2. Copy `bot.env.example` to `bot.env`, fill `DISCORD_TOKEN` and the same `BOT_API_KEY`.
3. Run `run-bot.bat` (Windows) or `python bot.py`. The bot only calls the website API.
