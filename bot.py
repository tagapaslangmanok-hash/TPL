"""Tagapaslang Menu - Discord bot (standalone).

Run this on any host Discord does not block (your PC, Railway, Fly, a VPS...).
It never touches the database: every command calls the website API.

Env (bot.env or real env vars):
  DISCORD_TOKEN, BOT_API_KEY (same as on Render), WEB_URL, GUILD_ID
  ADMIN_IDS         optional  extra Discord user ids allowed to use admin commands
  LOG_CHANNEL_ID    optional  channel for redeems / generated keys / revokes AND security alerts
                              (denied Lua grabs, loader scraping, repeated key guessing)
  CUSTOMER_ROLE_ID  optional  role given automatically after a successful /redeem
"""
import io
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_f = Path(__file__).with_name("bot.env")
if _f.exists():
    for _l in _f.read_text(encoding="utf-8-sig").splitlines():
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
LOG_CHANNEL_ID = os.environ.get("LOG_CHANNEL_ID", "").strip()
ROLE_ID = os.environ.get("CUSTOMER_ROLE_ID", "").strip()

PHT = timezone(timedelta(hours=8))
PURPLE, GREEN, RED, AMBER = 0x9B6BFF, 0x3DDC7A, 0xFF5D6C, 0xF0B840
FOOT = "Tagapaslang Menu • ADVANCE LUA MENU"


# --------------------------------------------------------------------------- helpers
def emb(title, desc=None, color=PURPLE, fields=()):
    e = discord.Embed(title=title, description=desc, color=color, timestamp=datetime.now(timezone.utc))
    for n, v, inline in fields:
        e.add_field(name=n, value=v, inline=inline)
    e.set_footer(text=FOOT)
    return e


def err(msg):
    return emb("❌ Error", msg, RED)


def ts(exp):
    return int(datetime.strptime(exp, "%Y-%m-%d %H:%M").replace(tzinfo=PHT).timestamp())


def exp_text(l):
    if not l.get("expires"):
        return "—"
    if l["expires"] == "LIFETIME":
        return "♾️ Lifetime"
    t = ts(l["expires"])
    return f"<t:{t}:F>\n(<t:{t}:R>)"


STATUS_ICON = {"Claimed": "🟢 Active", "Unclaimed": "🟡 Unclaimed", "Expired": "🔴 Expired", "Suspended": "⏸️ Suspended"}


def lic_embed(l, title="License"):
    color = {"Claimed": GREEN, "Unclaimed": AMBER, "Expired": RED, "Suspended": AMBER}.get(l["status"], PURPLE)
    f = [("Key", f"`{l['key']}`", False), ("Plan", l["plan"], True), ("Status", STATUS_ICON.get(l["status"], l["status"]), True)]
    if l["status"] != "Unclaimed":
        f += [("User", l["user"] or "—", True), ("Macho key", f"`{l['machokey']}`", True), ("Expires", exp_text(l), True)]
    return emb(title, None, color, f)


async def call(act, **body):
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(f"{WEB}/api/bot/{act}", json=body, headers={"X-Bot-Key": KEY},
                              timeout=aiohttp.ClientTimeout(total=90)) as r:  # 90s: Render may be waking up
                return await r.json()
    except Exception as e:
        return {"error": f"Website unreachable ({type(e).__name__}). Try again in a minute."}


def is_admin(i: discord.Interaction):
    # i.permissions comes straight from Discord's interaction payload (works without member intents)
    return str(i.user.id) in ADMIN_IDS or bool(i.permissions.administrator)


def admin_check(i: discord.Interaction):
    return is_admin(i)


async def log(embed):
    if not LOG_CHANNEL_ID:
        return
    try:
        ch = client.get_channel(int(LOG_CHANNEL_ID)) or await client.fetch_channel(int(LOG_CHANNEL_ID))
        await ch.send(embed=embed)
    except Exception as e:
        print("[log]", e)


# --------------------------------------------------------------------------- abuse guard + security log
_hits = {}  # (user_id, bucket) -> [timestamps]  (in-memory; resets on restart)


def rate(user_id, bucket, limit, window):
    """Record one action and return True if the user went OVER `limit` in the last `window` seconds."""
    now = time.time()
    k = (str(user_id), bucket)
    q = [t for t in _hits.get(k, ()) if now - t < window]
    q.append(now)
    _hits[k] = q
    return len(q) > limit


def acct_age_days(user):
    try:
        return (datetime.now(timezone.utc) - user.created_at).days
    except Exception:
        return None


async def alert(title, user, reason, color=RED, extra=None):
    """Security log to LOG_CHANNEL: who tried it, their ids, how new the account is, and why it was flagged."""
    age = acct_age_days(user)
    fields = [
        ("User", f"{user.mention}\n`{user}` · `{user.id}`", True),
        ("Account age", f"{age}d" if age is not None else "—", True),
        ("What happened", reason, False),
    ]
    if extra:
        fields.append(extra)
    await log(emb(title, None, color, fields))


async def reply(i, embed, **kw):
    if i.response.is_done():
        return await i.followup.send(embed=embed, ephemeral=True, **kw)
    return await i.response.send_message(embed=embed, ephemeral=True, **kw)


class Bot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.none())
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self):
        self.add_view(PanelView())  # keeps the panel buttons working after restarts


client = Bot()
tree = client.tree


@tree.error
async def on_error(i: discord.Interaction, e: app_commands.AppCommandError):
    if isinstance(e, app_commands.CheckFailure):
        return await reply(i, err("Admins only."))
    print("[cmd error]", repr(e))
    await reply(i, err("Something went wrong. Try again."))


# --------------------------------------------------------------------------- redeem (shared by command + modal)
async def redeem_core(i, license, machokey):
    """Redeem + role + log. Returns (license, None) or (None, error text). Caller must have deferred."""
    uid = i.user.id
    r = await call("redeem", license=license, machokey=machokey, user=i.user.name, discord_id=str(uid))
    if "error" in r:
        # a burst of failed redeems = key guessing / probing stolen keys → flag it
        if rate(uid, "redeem_fail", 4, 900):
            await alert("🚨 Repeated redeem failures", i.user,
                        f"5+ failed /redeem attempts in 15 minutes — possible key guessing.\n"
                        f"Last key tried: `{str(license)[:40]}`\nServer said: {r['error']}", RED)
        return None, r["error"]
    l = r["license"]
    if ROLE_ID and getattr(i, "guild", None):
        try:
            await i.user.add_roles(discord.Object(id=int(ROLE_ID)), reason="Redeemed license")
        except Exception as ex:
            print("[role]", ex)
    await log(emb("🎟️ Key redeemed", f"{i.user.mention} redeemed `{l['key']}` · {l['plan']}", GREEN))
    return l, None


async def do_redeem(i, license, machokey):
    await i.response.defer(ephemeral=True)
    l, problem = await redeem_core(i, license, machokey)
    if problem:
        return await i.followup.send(embed=err(problem), ephemeral=True)
    e = lic_embed(l, "✅ Key redeemed")
    e.description = "Your key is active right away — enjoy the menu!\nNext: **/redeemlua** to get the Lua loader."
    await i.followup.send(embed=e, ephemeral=True)


# --------------------------------------------------------------------------- redeemlua
async def send_lua(i):
    """/redeemlua and the panel's Get Lua button. Only Discord accounts that already redeemed an active key get the loader."""
    await i.response.defer(ephemeral=True)
    uid = i.user.id
    # scraping guard — nobody legitimately needs the loader many times in a row
    if rate(uid, "lua", 4, 600):
        await alert("🚨 Possible loader scraping", i.user,
                    "Asked for the Lua loader more than 4× in 10 minutes — throttled.", RED)
        return await i.followup.send(embed=err("You're requesting the loader too often. Wait a few minutes, then try again."), ephemeral=True)
    r = await call("lua", discord_id=str(uid), user=i.user.name)
    if "error" in r:
        # trying to pull the Lua without an active redeemed key = a theft attempt → log who
        many = rate(uid, "lua_deny", 3, 900)
        await alert("🚨 Repeated Lua grab attempts" if many else "⛔ Lua grab denied", i.user,
                    f"Tried to pull the loader without an active key.\nServer said: {r['error']}",
                    RED if many else AMBER)
        return await i.followup.send(embed=err(r["error"] + "\nNo key yet? Redeem one with **/redeem** first."), ephemeral=True)
    l, loader = r["license"], r["loader"]
    e = emb("📜 Your Lua is ready", f"**1 · Copy the loader**\n```lua\n{loader}\n```", GREEN, [
        ("🔑 Your redeemed key", f"`{l['key']}`", False),
        ("2 · Run it", "Paste it in your Macho executor (or run the attached file). " + ("The script arrives encrypted and is unlocked with your own Macho key" if r.get("wire_encrypted") else "It reads your Macho key by itself") + " — nothing to edit.", False),
        ("Plan", l["plan"], True), ("Expires", exp_text(l), True),
        ("Script", f"v{r['sha']} · {r['size'] / 1024:.0f} KB" if r.get("sha") else "—", True)])
    if r.get("note"):
        e.add_field(name="📢 Note", value=r["note"][:1000], inline=False)
    # watermark every delivered loader so a leaked copy traces back to who pulled it
    stamp = datetime.now(PHT).strftime("%Y-%m-%d %H:%M")
    body = (f"-- Tagapaslang Menu loader\n"
            f"-- Issued to {i.user} ({uid}) on {stamp} PHT\n"
            f"-- Personal, bound to your Macho key. Do NOT share — every copy is watermarked and traceable.\n"
            f"-- Run in your Macho executor. Your key is read automatically.\n" + loader)
    f = discord.File(io.BytesIO(body.encode("utf-8")), filename="tagapaslang_loader.lua")
    await i.followup.send(embed=e, file=f, ephemeral=True)
    age = acct_age_days(i.user)
    await log(emb("📜 Lua claimed", f"{i.user.mention} · `{l['key']}` · {l['plan']}" + (f" · acct {age}d" if age is not None else ""), PURPLE))


@tree.command(name="redeemlua", description="Get your menu Lua loader (only for members with a redeemed key)")
async def redeemlua(i: discord.Interaction):
    await send_lua(i)


class RedeemModal(discord.ui.Modal, title="Redeem License"):
    license = discord.ui.TextInput(label="License key", placeholder="TGP-XXX-XXXX-XXXX", min_length=8, max_length=40)
    machokey = discord.ui.TextInput(label="Macho authentication key", placeholder="Your Macho key", max_length=64)

    async def on_submit(self, i: discord.Interaction):
        await do_redeem(i, str(self.license), str(self.machokey))


class PanelView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="Redeem Key", style=discord.ButtonStyle.primary, custom_id="tgp:redeem")
    async def redeem_btn(self, i: discord.Interaction, b: discord.ui.Button):
        await i.response.send_modal(RedeemModal())

    @discord.ui.button(label="Get Lua", style=discord.ButtonStyle.success, custom_id="tgp:lua")
    async def lua_btn(self, i: discord.Interaction, b: discord.ui.Button):
        await send_lua(i)

    @discord.ui.button(label="My Key", style=discord.ButtonStyle.secondary, custom_id="tgp:mykey")
    async def mykey_btn(self, i: discord.Interaction, b: discord.ui.Button):
        await send_mykey(i)

    @discord.ui.button(label="Reset Macho", style=discord.ButtonStyle.secondary, custom_id="tgp:reset")
    async def reset_btn(self, i: discord.Interaction, b: discord.ui.Button):
        await i.response.send_modal(ResetModal())

    @discord.ui.button(label="Status", style=discord.ButtonStyle.secondary, custom_id="tgp:status")
    async def status_btn(self, i: discord.Interaction, b: discord.ui.Button):
        await send_status(i)


async def send_mykey(i):
    await i.response.defer(ephemeral=True)
    r = await call("mykey", discord_id=str(i.user.id))
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    ls = r["licenses"]
    if not ls:
        return await i.followup.send(embed=emb("No key yet", "You haven't redeemed a key yet. Use **/redeem** or the Redeem button on the panel.", AMBER), ephemeral=True)
    await i.followup.send(embeds=[lic_embed(l, "🔑 Your license") for l in ls[-3:]], ephemeral=True)


async def send_status(i):
    await i.response.defer(ephemeral=True)
    cfg = await call("stats")  # also proves the website is reachable
    if "error" in cfg:
        return await i.followup.send(embed=emb("📡 Menu status", "🔴 **Website offline / waking up**", RED), ephemeral=True)
    try:
        async with aiohttp.ClientSession() as s:
            async with s.get(f"{WEB}/api/config", timeout=aiohttp.ClientTimeout(total=30)) as r:
                c = await r.json()
    except Exception:
        c = {}
    maint = c.get("maintenance")
    f = [("Auth server", "🟢 Online", True), ("Menu", "🛠️ Maintenance" if maint else "🟢 Available", True),
         ("Users online", str(cfg.get("online", 0)), True)]
    if c.get("announcement"):
        f.append(("📢 Announcement", c["announcement"], False))
    await i.followup.send(embed=emb("📡 Menu status", None, AMBER if maint else GREEN, f), ephemeral=True)


# --------------------------------------------------------------------------- user commands
@tree.command(name="redeem", description="Redeem a license key for the menu")
@app_commands.describe(license="Your license key (TGP-XXX-XXXX-XXXX)", machokey="Your Macho authentication key")
async def redeem(i: discord.Interaction, license: str, machokey: str):
    await do_redeem(i, license, machokey)


@tree.command(name="mykey", description="Show your license, plan and time left")
async def mykey(i: discord.Interaction):
    await send_mykey(i)


async def do_reset(i, machokey):
    await i.response.defer(ephemeral=True)
    r = await call("resetkey", discord_id=str(i.user.id), machokey=machokey)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=lic_embed(r["license"], "🔁 Macho key updated"), ephemeral=True)
    await log(emb("🔁 Macho key reset", f"{i.user.mention} changed key on `{r['license']['key']}`", AMBER))


class ResetModal(discord.ui.Modal, title="Reset Macho Key"):
    machokey = discord.ui.TextInput(label="Your NEW Macho authentication key", placeholder="Paste the new key", max_length=64)

    async def on_submit(self, i: discord.Interaction):
        await do_reset(i, str(self.machokey))


@tree.command(name="resetkey", description="Change the Macho key linked to your license (once every 7 days)")
@app_commands.describe(machokey="Your NEW Macho authentication key")
async def resetkey(i: discord.Interaction, machokey: str):
    await do_reset(i, machokey)


@tree.command(name="status", description="Check if the menu / auth server is online")
async def status(i: discord.Interaction):
    await send_status(i)


@tree.command(name="help", description="How to get and use the menu")
async def help_cmd(i: discord.Interaction):
    e = emb("📖 Tagapaslang Menu — Help", "ADVANCE LUA MENU", PURPLE, [
        ("Members", "`/redeem` redeem a key\n`/redeemlua` get the Lua loader\n`/mykey` see plan & time left\n`/resetkey` change Macho key (1× / 7 days)\n`/status` server & menu status", False),
        ("Admins", "`/genkey` `/adduser` `/extend` `/suspend` `/unsuspend` `/revoke` `/keyinfo`\n"
                   "`/keys` `/stats` `/online` `/activity` `/announce` `/maintenance` `/panel`", False)])
    await reply(i, e)


# --------------------------------------------------------------------------- admin commands
def admin(**kw):
    def deco(fn):
        fn = app_commands.check(admin_check)(fn)
        return app_commands.default_permissions(administrator=True)(fn)
    return deco


@tree.command(name="genkey", description="(Admin) Generate license keys")
@app_commands.describe(days="Days the menu can be used (0 = lifetime)", amount="How many keys (1-25)")
@admin()
async def genkey(i: discord.Interaction, days: app_commands.Range[int, 0, 3650], amount: app_commands.Range[int, 1, 25] = 1):
    await i.response.defer(ephemeral=True)
    r = await call("genkey", days=days, amount=amount)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    e = emb("🔑 Keys generated", "```\n" + "\n".join(r["keys"]) + "\n```", GREEN,
            [("Plan", r["plan"], True), ("Amount", str(len(r["keys"])), True), ("Redeem with", "`/redeem`", True)])
    await i.followup.send(embed=e, ephemeral=True)
    await log(emb("🔑 Keys generated", f"{i.user.mention} generated **{len(r['keys'])}× {r['plan']}**", PURPLE))


@tree.command(name="adduser", description="(Admin) Give someone menu access directly")
@app_commands.describe(name="Name", machokey="Their Macho key", months="Months of access (0 = lifetime)",
                       admin="Menu admin flag")
@admin()
async def adduser(i: discord.Interaction, name: str, machokey: str, months: app_commands.Range[int, 0, 120] = 1,
                  admin: bool = True):
    await i.response.defer(ephemeral=True)
    r = await call("adduser", user=name, machokey=machokey, months=months, admin=admin)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=lic_embed(r["license"], "➕ User added"), ephemeral=True)
    await log(emb("➕ User added", f"{i.user.mention} added **{name}** · {r['license']['plan']}", PURPLE))


@tree.command(name="extend", description="(Admin) Add days to a license")
@app_commands.describe(key="License key", days="Days to add")
@admin()
async def extend(i: discord.Interaction, key: str, days: app_commands.Range[int, 1, 3650]):
    await i.response.defer(ephemeral=True)
    r = await call("extend", key=key, days=days)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=lic_embed(r["license"], f"⏫ Extended +{days} day(s)"), ephemeral=True)
    await log(emb("⏫ Key extended", f"{i.user.mention} extended `{r['license']['key']}` by {days}d", PURPLE))


@tree.command(name="suspend", description="(Admin) Temporarily disable a license (can be resumed)")
@admin()
async def suspend(i: discord.Interaction, key: str):
    await i.response.defer(ephemeral=True)
    r = await call("suspend", key=key, flag=True)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=lic_embed(r["license"], "⏸️ Suspended"), ephemeral=True)
    await log(emb("⏸️ Key suspended", f"{i.user.mention} suspended `{r['license']['key']}`", AMBER))


@tree.command(name="unsuspend", description="(Admin) Re-enable a suspended license")
@admin()
async def unsuspend(i: discord.Interaction, key: str):
    await i.response.defer(ephemeral=True)
    r = await call("suspend", key=key, flag=False)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=lic_embed(r["license"], "▶️ Resumed"), ephemeral=True)
    await log(emb("▶️ Key resumed", f"{i.user.mention} resumed `{r['license']['key']}`", GREEN))


class ConfirmRevoke(discord.ui.View):
    def __init__(self, key):
        super().__init__(timeout=30)
        self.key = key

    @discord.ui.button(label="Yes, revoke", style=discord.ButtonStyle.danger)
    async def yes(self, i: discord.Interaction, b: discord.ui.Button):
        r = await call("revoke", key=self.key)
        self.stop()
        if r.get("ok"):
            await i.response.edit_message(embed=emb("✅ Revoked", f"`{self.key}` was deleted.", GREEN), view=None)
            await log(emb("🗑️ Key revoked", f"{i.user.mention} revoked `{self.key}`", RED))
        else:
            await i.response.edit_message(embed=err(r.get("error", "Key not found.")), view=None)

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary)
    async def no(self, i: discord.Interaction, b: discord.ui.Button):
        self.stop()
        await i.response.edit_message(embed=emb("Cancelled"), view=None)


@tree.command(name="revoke", description="(Admin) Permanently delete a license key")
@admin()
async def revoke(i: discord.Interaction, key: str):
    await i.response.send_message(embed=emb("⚠️ Revoke key?", f"`{key.strip()}` will be deleted for good.", AMBER),
                                  view=ConfirmRevoke(key.strip()), ephemeral=True)


@tree.command(name="keyinfo", description="(Admin) Look up a license key")
@admin()
async def keyinfo(i: discord.Interaction, key: str):
    await i.response.defer(ephemeral=True)
    r = await call("keyinfo", key=key)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=lic_embed(r["license"], "🔎 Key info"), ephemeral=True)


@tree.command(name="keys", description="(Admin) List license keys")
@app_commands.describe(status="Filter by status")
@app_commands.choices(status=[app_commands.Choice(name=n, value=v) for n, v in
                              (("All", ""), ("Unclaimed", "Unclaimed"), ("Active", "Claimed"),
                               ("Expired", "Expired"), ("Suspended", "Suspended"))])
@admin()
async def keys(i: discord.Interaction, status: app_commands.Choice[str] = None):
    await i.response.defer(ephemeral=True)
    r = await call("list", status=status.value if status else "", limit=15)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    rows = r["licenses"]
    if not rows:
        return await i.followup.send(embed=emb("No keys", "No keys match that filter."), ephemeral=True)
    lines = [f"`{l['key']}` · {l['plan']} · {STATUS_ICON.get(l['status'], l['status'])}" + (f" · **{l['user']}**" if l["user"] else "")
             for l in rows]
    await i.followup.send(embed=emb(f"🗂️ Keys ({len(rows)} of {r['total']})", "\n".join(lines)), ephemeral=True)


@tree.command(name="stats", description="(Admin) License statistics")
@admin()
async def stats(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    r = await call("stats")
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=emb("📊 Stats", None, PURPLE, [
        ("Total", str(r["total"]), True), ("🟢 Active", str(r["Claimed"]), True), ("🟡 Unclaimed", str(r["Unclaimed"]), True),
        ("🔴 Expired", str(r["Expired"]), True), ("⏸️ Suspended", str(r["Suspended"]), True),
        ("👥 Online now", str(r["online"]), True)]), ephemeral=True)


def dur(sec):
    m = sec // 60
    return f"{m // 60}h {m % 60}m" if m >= 60 else f"{m}m"


@tree.command(name="online", description="(Admin) Who is using the menu right now")
@admin()
async def online(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    r = await call("online")
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    on = [u for u in r["users"] if u["online"]]
    if not on:
        return await i.followup.send(embed=emb("👥 Online", "Nobody is using the menu right now."), ephemeral=True)
    lines = [f"🟢 **{u['user']}**" + (f" · {u['ingame']}" if u["ingame"] else "") + f" · {u['plan']} · {dur(u['session'])}" for u in on]
    await i.followup.send(embed=emb(f"👥 Online now ({len(on)})", "\n".join(lines), GREEN), ephemeral=True)


@tree.command(name="activity", description="(Admin) Recent things users did in the menu + top features")
@admin()
async def activity(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    r = await call("activity", limit=15)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    verb = {"on": "enabled", "off": "disabled", "use": "used"}
    feed = [f"<t:{e['ts']}:R> **{e['user']}** {verb.get(e['state'], 'used')} `{e['label']}`" for e in r["feed"]] or ["No activity yet."]
    top = [f"`{t['label']}` — {t['count']}×" for t in r["top"][:8]] or ["—"]
    await i.followup.send(embed=emb("📈 Menu activity", None, PURPLE, [
        ("Recent", "\n".join(feed), False), ("Top features", "\n".join(top), False)]), ephemeral=True)


@tree.command(name="announce", description="(Admin) Set the announcement shown in the menu on load (empty = clear)")
@app_commands.describe(text="Message users see when they load the menu")
@admin()
async def announce(i: discord.Interaction, text: str = ""):
    await i.response.defer(ephemeral=True)
    r = await call("announce", text=text)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=emb("📢 Announcement " + ("set" if text else "cleared"), text or None, GREEN), ephemeral=True)
    await log(emb("📢 Announcement", f"{i.user.mention}: {text or '(cleared)'}", PURPLE))


@tree.command(name="maintenance", description="(Admin) Lock the menu for everyone (except menu admins) while you update")
@app_commands.describe(on="Turn maintenance on/off", message="Message shown to users")
@admin()
async def maintenance(i: discord.Interaction, on: bool, message: str = ""):
    await i.response.defer(ephemeral=True)
    r = await call("maintenance", on=on, msg=message)
    if "error" in r:
        return await i.followup.send(embed=err(r["error"]), ephemeral=True)
    await i.followup.send(embed=emb("🛠️ Maintenance " + ("ON" if on else "OFF"), r.get("maint_msg") if on else None,
                                    AMBER if on else GREEN), ephemeral=True)
    await log(emb("🛠️ Maintenance", f"{i.user.mention} turned maintenance **{'ON' if on else 'OFF'}**", AMBER if on else GREEN))


def build_panel():
    """Panel embed + the image files it needs. Images are attached (not hot-linked) so they show even when the website is asleep."""
    base = Path(__file__).parent / "static"
    files, banner, logo = [], f"{WEB}/banner.png", f"{WEB}/logo-sm.png"
    for src, name in (("banner.png", "banner.png"), ("logo-sm.png", "logo.png")):
        if (base / src).exists():
            files.append(discord.File(base / src, filename=name))
    if any(f.filename == "banner.png" for f in files):
        banner = "attachment://banner.png"
    if any(f.filename == "logo.png" for f in files):
        logo = "attachment://logo.png"
    e = discord.Embed(
        title="ADVANCE LUA MENU",
        description=(
            "Redeem your key, get your private loader and you're in.\n"
            "Everything runs from this panel.\n\n"
            "**GET STARTED**\n"
            "`01`  **Redeem**  Press **Redeem Key** and enter your `TGP-` key and your Macho key.\n"
            "`02`  **Get Lua**  Press **Get Lua** to receive your personal loader.\n"
            "`03`  **Run it**  Paste it in your executor. That's it.\n\u200b"),
        color=PURPLE)
    e.set_author(name="TAGAPASLANG MENU", icon_url=logo)
    e.add_field(name="YOUR KEY", value="`/redeem`  activate a license\n`/mykey`  plan and time left\n`/resetkey`  link a new Macho key", inline=True)
    e.add_field(name="YOUR LUA", value="`/redeemlua`  get your loader\nAlways the latest version\nBound to your Macho key", inline=True)
    e.add_field(name="SERVER", value="`/status`  live server status\nAnnouncements and maintenance notices", inline=True)
    e.add_field(name="GOOD TO KNOW", value="Never share your loader or your Macho key.\nChanged PC? Press **Reset Macho** to relink (once every 7 days).", inline=False)
    e.set_image(url=banner)
    e.set_footer(text=FOOT)
    return e, files


@tree.command(name="panel", description="(Admin) Post the redeem panel in this channel")
@admin()
async def panel(i: discord.Interaction):
    e, files = build_panel()
    await i.channel.send(embed=e, files=files, view=PanelView())
    await i.response.send_message(embed=emb("✅ Panel posted", "Delete the old panel message — it can't show the new buttons."), ephemeral=True)


# --------------------------------------------------------------------------- run
@client.event
async def on_ready():
    await client.change_presence(activity=discord.Activity(type=discord.ActivityType.watching, name="ADVANCE LUA MENU"))
    if GUILD_ID:
        g = discord.Object(id=int(GUILD_ID))
        tree.copy_global_to(guild=g)
        await tree.sync(guild=g)
    else:
        await tree.sync()
    print(f"[bot] online as {client.user}")


client.run(TOKEN)
