"""Standalone Discord bot for Tagapaslang Menu.

Run this on any host Discord does not block (your PC, Railway, Fly, a VPS...).
It does not touch the database itself: every command calls the website API.

Env vars:  DISCORD_TOKEN, WEB_URL (https://tagapaslang-menu.onrender.com), BOT_API_KEY (same as on Render),
           GUILD_ID (optional), ADMIN_IDS (optional, comma separated)
"""
import os
from pathlib import Path

# optional: read KEY=VALUE lines from bot.env next to this file (never commit that file)
_f = Path(__file__).with_name("bot.env")
if _f.exists():
    for _l in _f.read_text(encoding="utf-8").splitlines():
        if "=" in _l and not _l.lstrip().startswith("#"):
            _k, _v = _l.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

import aiohttp
import discord
from discord import app_commands

TOKEN = os.environ["DISCORD_TOKEN"].strip()
WEB = os.environ.get("WEB_URL", "https://tagapaslang-menu.onrender.com").rstrip("/")
KEY = os.environ["BOT_API_KEY"].strip()
GUILD_ID = os.environ.get("GUILD_ID", "").strip()
ADMIN_IDS = {x.strip() for x in os.environ.get("ADMIN_IDS", "").split(",") if x.strip()}

client = discord.Client(intents=discord.Intents.none())
tree = app_commands.CommandTree(client)


async def call(act, **body):
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(f"{WEB}/api/bot/{act}", json=body, headers={"X-Bot-Key": KEY},
                              timeout=aiohttp.ClientTimeout(total=90)) as r:  # 90s: Render may be waking up
                return await r.json()
    except Exception as e:
        return {"error": f"Website unreachable ({type(e).__name__}). Try again in a minute."}


def is_admin(i):
    # i.permissions comes straight from Discord's interaction payload (works without member intents)
    return str(i.user.id) in ADMIN_IDS or bool(i.permissions.administrator)


def plan(l):
    return l["plan"]


@tree.command(name="redeem", description="Redeem a license key for the menu")
@app_commands.describe(license="Your license key (TGP-XXX-XXXX-XXXX)", machokey="Your Macho authentication key")
async def redeem(i: discord.Interaction, license: str, machokey: str):
    await i.response.defer(ephemeral=True)
    r = await call("redeem", license=license, machokey=machokey, user=i.user.name, discord_id=str(i.user.id))
    if "error" in r:
        return await i.followup.send(f"❌ {r['error']}")
    l = r["license"]
    exp = "never (Lifetime)" if l["expires"] == "LIFETIME" else f"{l['expires']} PHT"
    await i.followup.send(f"✅ Redeemed **{l['key']}**\nPlan: **{plan(l)}**\nExpires: **{exp}**\nActive na agad sa menu mo.")


@tree.command(name="genkey", description="(Admin) Generate license keys")
@app_commands.describe(days="Days the menu can be used (0 = lifetime)", amount="How many keys (1-25)")
@app_commands.default_permissions(administrator=True)
async def genkey(i: discord.Interaction, days: app_commands.Range[int, 0, 3650], amount: app_commands.Range[int, 1, 25] = 1):
    if not is_admin(i):
        return await i.response.send_message("❌ Admins only.", ephemeral=True)
    await i.response.defer(ephemeral=True)
    r = await call("genkey", days=days, amount=amount)
    if "error" in r:
        return await i.followup.send(f"❌ {r['error']}")
    await i.followup.send(f"🔑 **{r['plan']}** x{amount}\n```\n" + "\n".join(r["keys"]) + "\n```")


@tree.command(name="revoke", description="(Admin) Revoke a license key")
@app_commands.default_permissions(administrator=True)
async def revoke(i: discord.Interaction, key: str):
    if not is_admin(i):
        return await i.response.send_message("❌ Admins only.", ephemeral=True)
    await i.response.defer(ephemeral=True)
    r = await call("revoke", key=key)
    await i.followup.send("✅ Revoked." if r.get("ok") else f"❌ {r.get('error', 'Key not found.')}")


@tree.command(name="keyinfo", description="(Admin) Look up a license key")
@app_commands.default_permissions(administrator=True)
async def keyinfo(i: discord.Interaction, key: str):
    if not is_admin(i):
        return await i.response.send_message("❌ Admins only.", ephemeral=True)
    await i.response.defer(ephemeral=True)
    r = await call("keyinfo", key=key)
    if "error" in r:
        return await i.followup.send(f"❌ {r['error']}")
    l = r["license"]
    await i.followup.send(f"**{l['key']}** · {l['plan']} · {l['status']}\nUser: {l['user'] or '-'}\n"
                          f"Macho key: {l['machokey'] or '-'}\nExpires: {l['expires'] or '-'}")


@client.event
async def on_ready():
    if GUILD_ID:
        g = discord.Object(id=int(GUILD_ID))
        tree.copy_global_to(guild=g)
        await tree.sync(guild=g)
    else:
        await tree.sync()
    print(f"[bot] online as {client.user}")


client.run(TOKEN)
