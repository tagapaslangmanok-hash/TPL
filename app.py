"""Tagapaslang Menu - License - Discord bot + live key API + admin panel (one process).

Endpoints
  GET  /                 admin panel (login required for actions)
  GET  /keys.json        LIVE key list read by the Lua menu (served from memory, never cached)
  GET  /api/validate?key=...   check a license or macho key
  POST /api/login | /api/logout, GET /api/me
  GET  /api/licenses, POST /api/generate, POST /api/revoke   (admin session)

Discord slash commands
  /redeem license machokey   - user redeems a license key
  /redeemlua [license machokey] - (bot.py) user gets the Lua loader; needs an active license
  /genkey days amount        - admin: make keys (days = 0 -> lifetime)
  /revoke key                - admin: revoke a license
  /keyinfo key               - admin: look up a license
"""
import asyncio
import base64
import hashlib
import re
import hmac
import json
from collections import deque
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import aiohttp
from aiohttp import web
from cryptography.fernet import Fernet, InvalidToken

import discord
from discord import app_commands

BASE = Path(__file__).parent
PHT = timezone(timedelta(hours=8))

DISCORD_TOKEN = os.environ.get("DISCORD_TOKEN", "").strip().strip('"').strip("'")
GUILD_ID = os.environ.get("GUILD_ID", "")
ADMIN_IDS = {x.strip() for x in os.environ.get("ADMIN_IDS", "").split(",") if x.strip()}
ADMIN_USER = os.environ.get("ADMIN_USER", "Manok")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SESSION_SECRET = (os.environ.get("SESSION_SECRET") or secrets.token_hex(32)).encode()
BOT_API_KEY = os.environ.get("BOT_API_KEY", "")  # lets an external bot.py talk to this site
GH_TOKEN = os.environ.get("GH_TOKEN", "")
GH_KEYS_REPO = os.environ.get("GH_KEYS_REPO", "tagapaslangmanok-hash/my-menu")  # public, read by menu
GH_DATA_REPO = os.environ.get("GH_DATA_REPO", "")  # private backup of the full database
GH_BRANCH = os.environ.get("GH_BRANCH", "main")
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE / "data"))
PORT = int(os.environ.get("PORT", "8080"))

PLANS = {"1": 1, "3": 3, "7": 7, "15": 15, "30": 30, "lifetime": 0}

# The Lua is stored encrypted (Fernet = AES-128-CBC + HMAC-SHA256) on disk and in the GitHub backup.
# SCRIPT_KEY is any long secret; losing it makes stored scripts unreadable (just re-upload).
SCRIPT_KEY = os.environ.get("SCRIPT_KEY", "").strip()
_FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(("tgp-script|" + SCRIPT_KEY).encode()).digest())) if SCRIPT_KEY else None


def now():
    return datetime.now(PHT)


def fmt_exp(dt):
    return dt.strftime("%Y-%m-%d %H:%M")  # 24h - the format the Lua menu parses


def parse_exp(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M").replace(tzinfo=PHT)


def add_months(dt, n):
    import calendar
    m = dt.month - 1 + n
    y, m = dt.year + m // 12, m % 12 + 1
    return dt.replace(year=y, month=m, day=min(dt.day, calendar.monthrange(y, m)[1]))


def plan_label(days):
    return "Lifetime" if not days else f"{days} Day" + ("s" if days != 1 else "")


def gen_license(days):
    tag = "LFT" if not days else ("DLY" if days < 30 else "MTH")
    a = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    part = lambda: "".join(secrets.choice(a) for _ in range(4))
    return f"TGP-{tag}-{part()}-{part()}"


# --------------------------------------------------------------------------- store
class Store:
    """licenses: list of dicts; imports: raw keys.json entries kept verbatim (existing admins)."""

    def __init__(self):
        self.licenses = []
        self.imports = []
        self.users = {}
        self.settings = {"announcement": "", "maintenance": False, "maint_msg": "Menu is under maintenance. Try again later.",
                         "lua_enabled": True, "lua_note": "", "lua_plain": True}
        self.lua_log = deque(maxlen=40)    # recent /redeemlua deliveries (memory only; per-license counters persist)
        self.audit = deque(maxlen=300)     # who did what (persisted in db.json)
        self.actor = "system"              # set by the caller (under store.lock) right before a mutation
        self._idx = None                   # machokey -> record, rebuilt lazily after any change
        self._kj = None                    # cached /keys.json body
        self.activity = deque(maxlen=400)  # recent feature events (memory only)
        self.featcount = {}
        self.hist = deque(maxlen=480)      # (ts, online) every 30s
        self.pings_ok = 0
        self.hits = {"config": 0, "config_ts": 0, "ping_any": 0, "event_any": 0}
        self.last_ping = 0
        self.script = ""                   # Lua served at /raw/tagapaslang.lua (kept private, key-gated)
        self.script_meta = {}
        self.script_dirty = False
        self.loads = deque(maxlen=50)      # who loaded the script
        self.rejected = deque(maxlen=15)   # recent pings from keys that have no access
        self.presence = {}  # macho key -> {"ts": epoch, "name": ingame name, "first": epoch}
        self.lock = asyncio.Lock()
        self.dirty = asyncio.Event()
        self.can_push = False
        self.session = None

    # -- persistence
    def _file(self):
        return DATA_DIR / "db.json"

    def _load_local(self):
        try:
            d = json.loads(self._file().read_text("utf-8"))
            self.licenses, self.imports = d["licenses"], d["imports"]
            self.users = d.get("users", {})
            self.settings.update(d.get("settings", {}))
            self.script_meta = d.get("script_meta", {})
            self.audit.extend(d.get("audit", []))
            return True
        except Exception:
            return False

    def _save_local(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = self._file().with_suffix(".tmp")
        tmp.write_text(self.dump(), "utf-8")
        os.replace(tmp, self._file())

    @staticmethod
    def _seal(code):
        return _FERNET.encrypt(code.encode("utf-8")).decode() if _FERNET else code

    @staticmethod
    def _unseal(blob):
        """Fernet token -> Lua text. Anything that is not a token is legacy plaintext (migrated on next save)."""
        if blob.startswith("gAAAA"):
            if not _FERNET:
                raise RuntimeError("script is encrypted but SCRIPT_KEY is not set")
            return _FERNET.decrypt(blob.encode()).decode("utf-8")
        return blob

    async def load_script(self):
        enc, plain = DATA_DIR / "script.lua.enc", DATA_DIR / "script.lua"
        for f in (enc, plain):
            try:
                if f.exists():
                    self.script = self._unseal(f.read_text("utf-8"))
                    if f is plain and _FERNET:  # migrate old plaintext copy to encrypted-at-rest
                        enc.write_text(self._seal(self.script), "utf-8")
                        plain.unlink()
                        self.script_dirty = True
                        print("[script] migrated plaintext script to encrypted storage")
                    return
            except (InvalidToken, RuntimeError) as e:
                print(f"[script] cannot decrypt {f.name} ({e}); check SCRIPT_KEY or re-upload")
                return
            except Exception as e:
                print("[script] local read failed", e)
        if GH_TOKEN and GH_DATA_REPO:
            for path in ("lua/tagapaslang.lua.enc", "lua/tagapaslang.lua"):
                status, body = await self.gh_get(GH_DATA_REPO, path)
                if status != 200:
                    continue
                try:
                    self.script = self._unseal(body.strip())
                except (InvalidToken, RuntimeError) as e:
                    print(f"[script] backup {path} not readable ({e})")
                    return
                try:
                    DATA_DIR.mkdir(parents=True, exist_ok=True)
                    (enc if _FERNET else plain).write_text(self._seal(self.script), "utf-8")
                except Exception:
                    pass
                print(f"[script] restored from backup ({len(self.script)} bytes)")
                return

    def set_script(self, code):
        self.script = code
        self.script_meta = {"sha": hashlib.sha256(code.encode()).hexdigest()[:12], "size": len(code.encode()),
                            "updated": fmt_exp(now())}
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        (DATA_DIR / ("script.lua.enc" if _FERNET else "script.lua")).write_text(self._seal(code), "utf-8")
        if _FERNET:
            (DATA_DIR / "script.lua").unlink(missing_ok=True)
        self.script_dirty = True
        self.changed()

    async def load(self, session):
        self.session = session
        if self._load_local():
            self.can_push = True
            return
        if GH_TOKEN and GH_DATA_REPO:
            status, body = await self.gh_get(GH_DATA_REPO, "db.json")
            if status == 200:
                d = json.loads(body)
                self.licenses, self.imports = d["licenses"], d["imports"]
                self.users = d.get("users", {})
                self.settings.update(d.get("settings", {}))
                self.script_meta = d.get("script_meta", {})
                self.audit.extend(d.get("audit", []))
                self._save_local()
                self.can_push = True
                print("[store] restored database from GitHub backup")
                return
            if status != 404:
                print(f"[store] could not read backup (HTTP {status}); NOT pushing to avoid overwriting data")
                return
        seed = BASE / "seed_keys.json"
        if seed.exists():
            self.imports = json.loads(seed.read_text("utf-8"))
        self.can_push = True
        self._save_local()
        print("[store] fresh database (seeded)")

    def dump(self):
        return json.dumps({"licenses": self.licenses, "imports": self.imports, "users": self.users,
                           "settings": self.settings, "script_meta": self.script_meta,
                           "audit": list(self.audit)}, indent=2)

    # -- accounts
    @staticmethod
    def _hash(pw, salt):
        return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()

    def set_user(self, name, pw, role):
        salt = secrets.token_hex(16)
        self.users[name.lower()] = {"name": name, "salt": salt, "hash": self._hash(pw, salt), "role": role}

    def check_user(self, name, pw):
        u = self.users.get(name.lower())
        if not u:
            self._hash(pw, "00" * 16)  # constant-ish timing
            return None
        return u if hmac.compare_digest(self._hash(pw, u["salt"]), u["hash"]) else None

    # -- github helpers
    def _h(self):
        return {"Authorization": f"Bearer {GH_TOKEN}", "Accept": "application/vnd.github+json",
                "User-Agent": "amn-license"}

    async def gh_get(self, repo, path):
        url = f"https://api.github.com/repos/{repo}/contents/{path}?ref={GH_BRANCH}"
        try:
            async with self.session.get(url, headers={**self._h(), "Accept": "application/vnd.github.raw+json"}) as r:
                return r.status, (await r.text()) if r.status == 200 else ""
        except Exception as e:
            print("[gh] get error", e)
            return 0, ""

    async def gh_put(self, repo, path, text):
        url = f"https://api.github.com/repos/{repo}/contents/{path}"
        sha = None
        async with self.session.get(url + f"?ref={GH_BRANCH}", headers=self._h()) as r:
            if r.status == 200:
                sha = (await r.json()).get("sha")
        payload = {"message": f"update {path}", "branch": GH_BRANCH,
                   "content": base64.b64encode(text.encode()).decode()}
        if sha:
            payload["sha"] = sha
        async with self.session.put(url, headers=self._h(), json=payload) as r:
            if r.status not in (200, 201):
                print("[gh] put failed", repo, path, r.status, (await r.text())[:200])

    async def pusher(self):
        """Debounced background sync to GitHub (keys.json mirror + private DB backup)."""
        while True:
            await self.dirty.wait()
            await asyncio.sleep(2)
            self.dirty.clear()
            if not (GH_TOKEN and self.can_push):
                continue
            try:
                if GH_KEYS_REPO:
                    await self.gh_put(GH_KEYS_REPO, "keys.json", self.keys_json())
                if GH_DATA_REPO:
                    await self.gh_put(GH_DATA_REPO, "db.json", self.dump())
                    if self.script_dirty and self.script:
                        await self.gh_put(GH_DATA_REPO, "lua/tagapaslang.lua.enc" if _FERNET else "lua/tagapaslang.lua",
                                          self._seal(self.script))
                        self.script_dirty = False
            except Exception as e:
                print("[gh] sync error", e)
                self.dirty.set()
                await asyncio.sleep(15)

    def changed(self):
        self._idx = None
        self._kj = None
        self._save_local()
        self.dirty.set()

    def _aud(self, action, detail=""):
        self.audit.append({"ts": int(time.time()), "who": str(self.actor)[:32], "action": action, "detail": str(detail)[:160]})

    # -- logic
    def status(self, lic):
        if lic["status"] == "unclaimed":
            return "Unclaimed"
        if lic.get("suspended"):
            return "Suspended"
        if lic.get("expires") and lic["expires"] != "LIFETIME" and parse_exp(lic["expires"]) <= now():
            return "Expired"
        return "Claimed"

    def keys_json(self):
        if self._kj is None:
            self._kj = self._build_keys_json()
        return self._kj

    def _build_keys_json(self):
        out = [dict(x) for x in self.imports]
        for l in self.licenses:
            if l["status"] == "claimed" and not l.get("suspended"):
                e = {"key": l["machokey"], "machokey": l["machokey"], "user": l["user"],
                     "expires": l["expires"], "license": l["key"]}
                if l.get("admin"):
                    e["admin"] = True
                out.append(e)
        return json.dumps(out, indent=2)

    def _index(self):
        """machokey -> ("imp", entry) | ("lic", license). Imports win; among licenses an active one beats an old expired one."""
        if self._idx is None:
            idx = {}
            for l in self.licenses:
                if l["status"] != "claimed":
                    continue
                cur = idx.get(l["machokey"])
                if cur is None or (self.status(cur[1]) != "Claimed" and self.status(l) == "Claimed"):
                    idx[l["machokey"]] = ("lic", l)
            for x in self.imports:
                idx[str(x.get("key"))] = ("imp", x)
            self._idx = idx
        return self._idx

    def holder(self, machokey):
        """Return (user, plan, expires, active) for a macho key, or None if it has no access."""
        hit = self._index().get(machokey)
        if hit is None:
            return None
        kind, x = hit
        if kind == "imp":
            return x.get("user", "?"), "Admin", str(x.get("expires", "LIFETIME")).upper(), True
        return x["user"], x["plan"], x["expires"], self.status(x) == "Claimed"

    def ping(self, machokey, ingame):
        h = self.holder(machokey)
        if not h or not h[3]:
            if machokey:
                mk = machokey if len(machokey) <= 8 else machokey[:4] + "…" + machokey[-3:]
                self.rejected.append({"ts": int(time.time()), "key": mk,
                                      "why": "expired / suspended" if h else "key not in database"})
            return False
        self.pings_ok += 1
        self.last_ping = time.time()
        t = time.time()
        p = self.presence.get(machokey)
        if p and t - p["ts"] > 600:
            p["first"] = t  # new session
        if p and t - p["ts"] > 600:
            p["features"] = {}
        if not p:
            p = self.presence[machokey] = {"first": t, "name": "", "ts": t, "features": {}}
        p["ts"] = t
        if ingame:
            p["name"] = ingame[:40]
        return True

    def record_events(self, machokey, raw):
        """raw = 'label|kind|state;label|kind|state' sent by the menu (max 10 per request)."""
        if not self.ping(machokey, (self.presence.get(machokey) or {}).get("name", "")):
            return 0
        h = self.holder(machokey)
        p = self.presence[machokey]
        n = 0
        for part in raw.split(";")[:10]:
            bits = part.split("|")
            if len(bits) != 3:
                continue
            label = "".join(c for c in bits[0] if c.isprintable())[:40].strip()
            kind = bits[1][:12] if bits[1] in ("button", "toggle") else "action"
            state = bits[2] if bits[2] in ("on", "off", "use") else "use"
            if not label:
                continue
            self.activity.append({"ts": int(time.time()), "user": h[0], "label": label, "kind": kind, "state": state})
            if state in ("on", "use"):
                self.featcount[label] = self.featcount.get(label, 0) + 1
            if kind == "toggle":
                p.setdefault("features", {})[label] = (state == "on")
            n += 1
        return n

    def diag(self):
        h = self.hits
        return {"pings_ok": self.pings_ok, "last_ping_ago": int(time.time() - self.last_ping) if self.last_ping else None,
                "config_hits": h["config"], "config_ago": int(time.time() - h["config_ts"]) if h["config_ts"] else None,
                "ping_any": h["ping_any"], "event_any": h["event_any"],
                "loads": len(self.loads), "last_load": ({"user": self.loads[-1]["user"], "ago": int(time.time() - self.loads[-1]["ts"])} if self.loads else None),
                "rejected": list(self.rejected)[::-1]}

    def activity_view(self, limit=60):
        feed = list(self.activity)[-limit:][::-1]
        top = sorted(self.featcount.items(), key=lambda kv: -kv[1])[:10]
        return {"feed": feed, "top": [{"label": k, "count": v} for k, v in top]}

    def online_list(self):
        t = time.time()
        out = []
        for mk, p in list(self.presence.items()):
            age = t - p["ts"]
            if age > 86400:
                del self.presence[mk]
                continue
            h = self.holder(mk)
            if not h:
                continue
            out.append({"user": h[0], "plan": h[1], "expires": h[2], "ingame": p["name"],
                        "active": sorted(k for k, v in p.get("features", {}).items() if v) if age <= 80 else [],
                        "online": age <= 80, "ago": int(age), "session": int(p["ts"] - p["first"])})
        out.sort(key=lambda r: (not r["online"], r["ago"]))
        return out

    def find(self, key):
        key = (key or "").strip().upper()
        return next((l for l in self.licenses if l["key"].upper() == key), None)

    def generate(self, days, count):
        made = []
        for _ in range(count):
            k = gen_license(days)
            while self.find(k):
                k = gen_license(days)
            lic = {"key": k, "days": days, "plan": plan_label(days), "status": "unclaimed",
                   "machokey": "", "user": "", "discord_id": "", "expires": "", "created": fmt_exp(now())}
            self.licenses.append(lic)
            made.append(k)
        self._aud("generate", f"{count}x {plan_label(days)}")
        self.changed()
        return made

    def redeem(self, key, machokey, user, discord_id):
        lic = self.find(key)
        if not lic:
            return None, "Invalid key."
        if lic["status"] != "unclaimed":
            return None, "That key was already redeemed."
        machokey = machokey.strip()
        if not machokey or len(machokey) > 64:
            return None, "Invalid macho key."
        for l in self.licenses:
            if l["status"] == "claimed" and l["machokey"] == machokey and self.status(l) == "Claimed":
                return None, "That macho key already has an active license."
        if any(str(x.get("key")) == machokey for x in self.imports):
            return None, "That macho key already has access."
        lic.update(status="claimed", machokey=machokey, user=user, discord_id=str(discord_id))
        lic["expires"] = "LIFETIME" if not lic["days"] else fmt_exp(now() + timedelta(days=lic["days"]))
        self.actor = user or "member"
        self._aud("redeem", f"{lic['key']} · {lic['plan']}")
        self.changed()
        return lic, None

    def add_user(self, user, machokey, months, admin):
        user, machokey = user.strip(), machokey.strip()
        if not user or len(user) > 32:
            return None, "Name required (max 32 chars)."
        if not machokey or len(machokey) > 64:
            return None, "Macho key required."
        if any(str(x.get("key")) == machokey for x in self.imports) or any(
                l["status"] == "claimed" and l["machokey"] == machokey and self.status(l) == "Claimed"
                for l in self.licenses):
            return None, "That macho key already has access."
        k = gen_license(0 if not months else 30)
        while self.find(k):
            k = gen_license(0 if not months else 30)
        exp = "LIFETIME" if not months else fmt_exp(add_months(now(), months))
        lic = {"key": k, "days": 0 if not months else months * 30,
               "plan": "Lifetime" if not months else f"{months} Month" + ("s" if months != 1 else ""),
               "status": "claimed", "machokey": machokey, "user": user, "discord_id": "", "expires": exp,
               "created": fmt_exp(now()), "admin": bool(admin), "manual": True}
        self.licenses.append(lic)
        self._aud("add user", f"{user} · {lic['plan']}")
        self.changed()
        return lic, None

    def extend(self, key, days):
        lic = self.find(key)
        if not lic:
            return None, "Key not found."
        if lic["status"] == "unclaimed":
            if not lic["days"]:
                return None, "That key is lifetime already."
            lic["days"] += days
            lic["plan"] = plan_label(lic["days"])
        else:
            if lic["expires"] == "LIFETIME":
                return None, "That key is lifetime already."
            base = max(now(), parse_exp(lic["expires"]))
            lic["expires"] = fmt_exp(base + timedelta(days=days))
        self._aud("extend", f"{lic['key']} +{days}d")
        self.changed()
        return lic, None

    def suspend(self, key, flag):
        lic = self.find(key)
        if not lic:
            return None, "Key not found."
        if lic["status"] != "claimed":
            return None, "Only redeemed keys can be suspended."
        lic["suspended"] = bool(flag)
        self._aud("suspend" if flag else "resume", lic["key"])
        self.changed()
        return lic, None

    def by_discord(self, discord_id):
        return [l for l in self.licenses if l.get("discord_id") == str(discord_id) and l["status"] == "claimed"]

    def claim_lua(self, discord_id, user):
        """/redeemlua: only a Discord account that owns an active license gets the loader."""
        if not self.settings.get("lua_enabled", True):
            return None, "Lua delivery is turned off right now. Try again later."
        held = self.by_discord(discord_id)
        active = [l for l in held if self.status(l) == "Claimed"]
        if not active:
            if held:
                return None, "Your license is expired or suspended."
            return None, "No active license on this Discord account. Use /redeem first."
        if not self.script:
            return None, "The Lua isn't published yet. Try again later."
        lic = active[-1]
        lic["lua_claims"] = lic.get("lua_claims", 0) + 1
        lic["lua_last"] = fmt_exp(now())
        self.lua_log.append({"ts": int(time.time()), "user": lic["user"] or user or "?", "plan": lic["plan"]})
        self.changed()
        return lic, None

    def lua_claims_total(self):
        return sum(int(l.get("lua_claims", 0)) for l in self.licenses)

    def reset_machokey(self, discord_id, newkey):
        mine = self.by_discord(discord_id)
        mine = [l for l in mine if self.status(l) in ("Claimed", "Suspended")]
        if not mine:
            return None, "You have no active license."
        lic = mine[-1]
        newkey = newkey.strip()
        if not newkey or len(newkey) > 64:
            return None, "Invalid macho key."
        if newkey == lic["machokey"]:
            return None, "That is already your macho key."
        left = lic.get("last_reset", 0) + 7 * 86400 - time.time()
        if left > 0:
            return None, f"You can reset again in {int(left // 3600)}h."
        if self.holder(newkey):
            return None, "That macho key already has access."
        lic["machokey"] = newkey
        lic["last_reset"] = int(time.time())
        self.actor = lic["user"] or "member"
        self._aud("macho reset", lic["key"])
        self.changed()
        return lic, None

    def expiring(self, hours):
        t, out = now(), []
        for l in self.licenses:
            if self.status(l) == "Claimed" and l["expires"] and l["expires"] != "LIFETIME":
                left = (parse_exp(l["expires"]) - t).total_seconds()
                if 0 < left < hours * 3600:
                    out.append((left, l))
        out.sort(key=lambda x: x[0])
        return [{"user": l["user"], "key": l["key"], "plan": l["plan"], "expires": l["expires"], "left": int(left)}
                for left, l in out[:12]]

    def stats(self):
        c = {"Claimed": 0, "Unclaimed": 0, "Expired": 0, "Suspended": 0}
        for l in self.licenses:
            c[self.status(l)] += 1
        return {**c, "total": len(self.licenses), "online": sum(1 for u in self.online_list() if u["online"])}

    def revoke(self, key):
        lic = self.find(key)
        if not lic:
            return False
        self.licenses.remove(lic)
        self._aud("revoke", lic["key"])
        self.changed()
        return True


store = Store()

# --------------------------------------------------------------------------- sessions
def make_token(user):
    exp = int(time.time()) + 7 * 86400
    body = base64.urlsafe_b64encode(json.dumps({"u": user, "e": exp}).encode()).decode()
    sig = hmac.new(SESSION_SECRET, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def read_token(tok):
    try:
        body, sig = tok.split(".")
        good = hmac.new(SESSION_SECRET, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        d = json.loads(base64.urlsafe_b64decode(body))
        return d["u"] if d["e"] > time.time() else None
    except Exception:
        return None


def session_user(req):
    n = read_token(req.cookies.get("amn", ""))
    return n if n and n.lower() in store.users else None


def role_of(n):
    return store.users[n.lower()]["role"] if n else None


def need_admin(req):
    u = session_user(req)
    if not u:
        raise web.HTTPUnauthorized(text=json.dumps({"error": "login required"}), content_type="application/json")
    req["actor"] = u
    return u


NOCACHE = {"Cache-Control": "no-store, max-age=0", "Access-Control-Allow-Origin": "*"}
fails = {}  # ip -> (count, first_ts) simple brute-force guard
raw_hits = {}  # macho key -> recent /raw fetch timestamps


# --------------------------------------------------------------------------- http
_INDEX = {"mtime": 0, "body": b"", "etag": ""}
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


async def index(req):
    f = BASE / "static" / "index.html"
    m = f.stat().st_mtime_ns
    if _INDEX["mtime"] != m:
        b = f.read_bytes()
        _INDEX.update(mtime=m, body=b, etag='"' + hashlib.sha1(b).hexdigest()[:16] + '"')
    h = {"Cache-Control": "no-cache", "ETag": _INDEX["etag"], "Content-Security-Policy": CSP}
    if req.headers.get("If-None-Match") == _INDEX["etag"]:
        return web.Response(status=304, headers=h)
    return web.Response(body=_INDEX["body"], content_type="text/html", charset="utf-8", headers=h)


async def logo_sm(req):
    return web.FileResponse(BASE / "static" / "logo-sm.png", headers={"Cache-Control": "public, max-age=604800"})


@web.middleware
async def harden(req, handler):
    """Security headers on everything + gzip for any response over 1 KB."""
    def sec(r):
        r.headers.setdefault("X-Content-Type-Options", "nosniff")
        r.headers.setdefault("X-Frame-Options", "DENY")
        r.headers.setdefault("Referrer-Policy", "no-referrer")
    try:
        resp = await handler(req)
    except web.HTTPException as ex:
        sec(ex)
        raise
    sec(resp)
    if (isinstance(resp, web.Response) and resp.body is not None and len(resp.body) > 1024
            and "gzip" in req.headers.get("Accept-Encoding", "") and not resp.headers.get("Content-Encoding")):
        resp.enable_compression()
    return resp


async def logo(req):
    return web.FileResponse(BASE / "static" / "logo.png", headers={"Cache-Control": "public, max-age=86400"})


async def banner(req):
    return web.FileResponse(BASE / "static" / "banner.png", headers={"Cache-Control": "public, max-age=86400"})


async def keys_json(req):
    return web.Response(text=store.keys_json(), content_type="application/json", headers=NOCACHE)


async def health(req):
    return web.json_response({"ok": True, "time": fmt_exp(now()), "commit": os.environ.get("RENDER_GIT_COMMIT", "local")[:7],
                              "bot": "online" if client.is_ready() else "offline"}, headers=NOCACHE)


async def validate(req):
    key = req.query.get("key", "").strip()
    lic = store.find(key)
    if lic:
        return web.json_response({"valid": store.status(lic) == "Claimed", "status": store.status(lic),
                                  "plan": lic["plan"], "user": lic["user"], "expires": lic["expires"]},
                                 headers=NOCACHE)
    for l in store.licenses:
        if l["machokey"] == key and l["status"] == "claimed":
            return web.json_response({"valid": store.status(l) == "Claimed", "status": store.status(l),
                                      "plan": l["plan"], "user": l["user"], "expires": l["expires"]}, headers=NOCACHE)
    return web.json_response({"valid": False, "status": "Not found"}, headers=NOCACHE)


async def ping(req):
    store.hits["ping_any"] += 1
    key = req.query.get("key", "").strip()[:64]
    name = "".join(c for c in req.query.get("n", "") if c.isprintable())
    return web.json_response({"ok": bool(key) and store.ping(key, name)}, headers=NOCACHE)


async def event(req):
    store.hits["event_any"] += 1
    key = req.query.get("key", "").strip()[:64]
    n = store.record_events(key, req.query.get("e", "")[:1500]) if key else 0
    return web.json_response({"ok": n > 0}, headers=NOCACHE)


def lua_msg(text):
    return web.Response(text='print("[Tagapaslang Menu] ' + text + '")' + chr(10), content_type="text/plain",
                        headers={"Cache-Control": "no-store"})


def rc4_hex(key, data):
    """RC4 keystream XOR, hex-encoded. Mirrors the Lua loader below byte for byte."""
    S = list(range(256))
    j, kl = 0, len(key)
    for i in range(256):
        j = (j + S[i] + key[i % kl]) & 255
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray(len(data))
    for n, b in enumerate(data):
        i = (i + 1) & 255
        j = (j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
        out[n] = b ^ S[(S[i] + S[j]) & 255]
    return out.hex()


ENC_MAGIC = "TGPENC1:"
PLAIN_MARK = "-- TGP\n"  # first bytes of the plaintext; the loader refuses to inject if decrypt does not produce it


def seal_for(key, code):
    nonce = secrets.token_hex(8)
    return ENC_MAGIC + nonce + ":" + rc4_hex((key + ":" + nonce).encode(), (PLAIN_MARK + code).encode("utf-8"))


LOADER_LUA = """local K=MachoAuthenticationKey()
local R=MachoWebRequest("@URL@/raw/tagapaslang.lua?v=2&key="..K)
if type(R)~="string" or R=="" then return print("[Tagapaslang] no response from server") end
if R:sub(1,8)~="TGPENC1:" then return MachoIsolatedInject(R) end
local n,d=R:sub(9,24),R:sub(26)
local function X(a,b) local r,p=0,1 for _=1,8 do if a%2~=b%2 then r=r+p end a=(a-a%2)/2 b=(b-b%2)/2 p=p*2 end return r end
local S,kb,j={},{(K..":"..n):byte(1,-1)},0
for i=0,255 do S[i]=i end
for i=0,255 do j=(j+S[i]+kb[i%#kb+1])%256 S[i],S[j]=S[j],S[i] end
local o,c,i={},0,0 j=0
for p=1,#d,2 do i=(i+1)%256 j=(j+S[i])%256 S[i],S[j]=S[j],S[i] c=c+1 o[c]=string.char(X(tonumber(d:sub(p,p+1),16),S[(S[i]+S[j])%256])) end
local code=table.concat(o)
if code:sub(1,7)~="-- TGP\\n" then return print("[Tagapaslang] decrypt failed") end
MachoIsolatedInject(code)
"""


# A SELF-DECRYPTING program, built per request with the ciphertext embedded, so the client loader
# can be a single line: MachoIsolatedInject(MachoWebRequest(URL?key=..MachoAuthenticationKey())).
# The HTTPS response is still only ciphertext wrapped in a decrypt stub — never the readable menu.
# It decrypts in-game with the key, then runs the menu via loadstring/load (or nested inject).
# To avoid freezing the game on a big (1 MB) script, the decrypt runs inside a thread and yields
# with Wait(0) every ~16 KB, so the game stays responsive and the menu appears after a moment
# instead of hanging. Speed: C-side hex decode (gsub), native bit.bxor, char() in small safe batches.
SELF_LOADER = """local K=MachoAuthenticationKey()
local n,d="@N@","@D@"
local char,fmt,byte=string.char,string.format,string.byte
local unpack=unpack or table.unpack
local wait=Wait or (Citizen and Citizen.Wait)
local bx=(bit and bit.bxor) or (bit32 and bit32.bxor)
local X
if bx then X=bx else
local N={} for a=0,15 do N[a]={} for b=0,15 do local r,m,x,y=0,1,a,b for _=1,4 do if x%2~=y%2 then r=r+m end x=(x-x%2)/2 y=(y-y%2)/2 m=m*2 end N[a][b]=r end end
X=function(a,b) local p,q=a%16,b%16 return N[p][q]+N[(a-p)/16][(b-q)/16]*16 end
end
local H={} for a=0,255 do H[fmt("%02x",a)]=char(a) end
local raw=(d:gsub("..",H))
local function go()
local S,kb,j={},{(K..":"..n):byte(1,-1)},0
for i=0,255 do S[i]=i end
for i=0,255 do j=(j+S[i]+kb[i%#kb+1])%256 S[i],S[j]=S[j],S[i] end
local o,oc,buf,bc,i={},0,{},0,0 j=0
for p=1,#raw do
i=(i+1)%256 j=(j+S[i])%256 S[i],S[j]=S[j],S[i]
bc=bc+1 buf[bc]=X(byte(raw,p),S[(S[i]+S[j])%256])
if bc==128 then oc=oc+1 o[oc]=char(unpack(buf,1,128)) bc=0 if wait and oc%128==0 then wait(0) end end
end
if bc>0 then oc=oc+1 o[oc]=char(unpack(buf,1,bc)) end
local code=table.concat(o)
if code:sub(1,7)~="-- TGP\\n" then return print("[Tagapaslang] decrypt failed - key not valid here") end
local run=loadstring or load
if run then local f=run(code) if f then return f() end end
if MachoIsolatedInject then return MachoIsolatedInject(code) end
print("[Tagapaslang] cannot run menu (executor has no loadstring/load/inject)")
end
if CreateThread then CreateThread(go)
elseif Citizen and Citizen.CreateThread then Citizen.CreateThread(go)
else go() end
"""


def self_running(key, code):
    """Wrap the encrypted menu in a one-shot self-decrypting Lua program bound to this Macho key."""
    nonce = secrets.token_hex(8)
    hexd = rc4_hex((key + ":" + nonce).encode(), (PLAIN_MARK + code).encode("utf-8"))
    return SELF_LOADER.replace("@N@", nonce).replace("@D@", hexd)


# --------------------------------------------------------------------------- security log -> #logs (Discord webhook)
SECLOG_WEBHOOK = os.environ.get("SECLOG_WEBHOOK", "").strip()  # Discord webhook URL for your private #logs channel
_geo_cache = {}   # ip -> (geo dict, ts)
_open_seen = {}   # machokey -> {"ips": set(), "ts": {ip: last_logged}}


def client_ip(req):
    return req.headers.get("X-Forwarded-For", req.remote or "").split(",")[0].strip()


def _mask(s):
    s = str(s or "")
    return s if len(s) <= 8 else s[:4] + "…" + s[-4:]


async def geo_lookup(session, ip):
    """Best-effort city-level geo. Returns {} on any failure — telemetry must never break a request.
    Note: this sends the user's IP to ip-api.com (keyless, rate-limited). Swap for a local GeoLite2 db if unwanted."""
    if not ip or ip.startswith(("127.", "10.", "192.168.", "172.", "::1")):
        return {}
    hit = _geo_cache.get(ip)
    if hit and time.time() - hit[1] < 86400:
        return hit[0]
    g = {}
    try:
        async with session.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,proxy,hosting",
                               timeout=aiohttp.ClientTimeout(total=4)) as r:
            j = await r.json()
        if j.get("status") == "success":
            g = {"country": j.get("country"), "region": j.get("regionName"), "city": j.get("city"),
                 "isp": j.get("isp"), "vpn": bool(j.get("proxy") or j.get("hosting"))}
    except Exception:
        g = {}
    _geo_cache[ip] = (g, time.time())
    return g


async def seclog_menu_open(app, ip, name, plan, machokey):
    """Fire-and-forget: log a menu open to #logs with name, IP and location. Never blocks the loader."""
    if not SECLOG_WEBHOOK:
        return
    session = app["http"]
    seen = _open_seen.setdefault(machokey, {"ips": set(), "ts": {}})
    new_ip = bool(ip) and ip not in seen["ips"]
    if not new_ip and time.time() - seen["ts"].get(ip, 0) < 1800:
        return  # already logged this account+IP within 30 min — don't spam the channel
    if ip:
        seen["ips"].add(ip)
        seen["ts"][ip] = time.time()
    try:
        g = await geo_lookup(session, ip)
        loc = ", ".join(x for x in (g.get("city"), g.get("region"), g.get("country")) if x) or "unknown"
        distinct = len(seen["ips"])
        moved = new_ip and distinct > 1
        fields = [
            {"name": "👤 Name", "value": name or "—", "inline": True},
            {"name": "📦 Plan", "value": plan or "—", "inline": True},
            {"name": "🔑 Macho key", "value": f"`{_mask(machokey)}`", "inline": True},
            {"name": "🌐 IP", "value": f"`{ip or '—'}`", "inline": True},
            {"name": "📍 Location", "value": loc, "inline": True},
            {"name": "🏢 ISP", "value": (g.get("isp") or "—") + (" ⚠️ VPN/host" if g.get("vpn") else ""), "inline": True},
        ]
        if distinct > 1:
            fields.append({"name": "Distinct IPs on this key", "value": str(distinct) + (" — possible sharing" if distinct > 2 else ""), "inline": False})
        payload = {"username": "Tagapaslang Security", "embeds": [{
            "title": "🌍 Key used from a NEW location" if moved else "🖥️ Menu opened",
            "color": 0xF0B840 if moved else 0x9B6BFF, "fields": fields,
            "footer": {"text": "Tagapaslang Menu • security log"},
            "timestamp": datetime.now(timezone.utc).isoformat()}]}
        async with session.post(SECLOG_WEBHOOK, json=payload, timeout=aiohttp.ClientTimeout(total=8)) as r:
            txt = await r.text()
            if r.status not in (200, 204):
                print(f"[seclog] menu-open POST failed HTTP {r.status}: {txt[:160]}"
                      " (check SECLOG_WEBHOOK in Render — a 404 means the webhook URL is wrong/old/deleted)")
    except Exception as e:
        print("[seclog] menu-open error:", repr(e))


_theft_seen = {}    # (ip, reason) -> last_logged_ts  (so one probe doesn't spam the channel)
_theft_count = {}   # ip -> deque of attempt timestamps (to escalate repeat offenders)


def key_identity(key):
    """Who a Macho key belongs to, if anyone: (account_name, discord_id).
    Empty strings when the key is unknown (a true stranger — we have no name for them, only IP/geo)."""
    if not key:
        return "", ""
    for l in store.licenses:
        if l.get("machokey") == key and l["status"] == "claimed":
            return l.get("user", ""), str(l.get("discord_id", ""))
    for x in store.imports:
        if str(x.get("key")) == key:
            return x.get("user", ""), ""
    return "", ""


async def seclog_theft(app, ip, reason, key="", name="", ua="", acct="", discord_id=""):
    """Fire-and-forget RED alert to #logs: someone tried to PULL or DECRYPT the Lua source
    (opened the loader URL in a browser, used a bad/expired key, or scraped it). The real Lua
    is never served on these paths, so this logs the attempt without ever leaking the script."""
    if not SECLOG_WEBHOOK:
        return
    session = app["http"]
    now_t = time.time()
    q = _theft_count.setdefault(ip or "?", deque(maxlen=60))
    q.append(now_t)
    tries = sum(1 for t in q if now_t - t < 900)          # attempts from this IP in the last 15 min
    last = _theft_seen.get((ip, reason), 0)
    if now_t - last < 300:
        return  # same IP + same reason already alerted within 5 min — count it, but don't spam #logs
    _theft_seen[(ip, reason)] = now_t
    try:
        g = await geo_lookup(session, ip)
        loc = ", ".join(x for x in (g.get("city"), g.get("region"), g.get("country")) if x) or "unknown"
        hot = tries >= 4
        # Who the key belongs to: if a real customer's key was used, name + ping them. A stranger's
        # key maps to nobody — there is no "real name" to show for an IP, only location/ISP below.
        owner = acct or "— unknown key (no account — stranger)"
        if discord_id:
            owner += f"\n<@{discord_id}> · ID `{discord_id}`"
        fields = [
            {"name": "🚨 What they tried", "value": reason, "inline": False},
            {"name": "🧾 Account on this key", "value": owner, "inline": False},
            {"name": "🔑 Key tried", "value": f"`{_mask(key) or '—'}`", "inline": True},
            {"name": "🎮 In-game name", "value": name or "—", "inline": True},
            {"name": "🔁 Attempts (15m)", "value": str(tries) + (" — repeat offender" if hot else ""), "inline": True},
            {"name": "🌐 IP", "value": f"`{ip or '—'}`", "inline": True},
            {"name": "📍 Location", "value": loc, "inline": True},
            {"name": "🏢 ISP", "value": (g.get("isp") or "—") + (" ⚠️ VPN/host" if g.get("vpn") else ""), "inline": True},
        ]
        if ua:
            fields.append({"name": "🧰 Client", "value": f"`{ua[:200]}`", "inline": False})
        payload = {"username": "Tagapaslang Security", "embeds": [{
            "title": "🚨 THEFT ATTEMPT — Lua pull blocked" if hot else "⚠️ Unauthorized Lua access attempt",
            "description": "Someone tried to **pull or decrypt the menu source**. The real Lua was **NOT** served — "
                           "it's only ever sent wire-encrypted to an authorized Macho key.",
            "color": 0xE03131 if hot else 0xF08C00, "fields": fields,
            "footer": {"text": "Tagapaslang Menu • theft watch"},
            "timestamp": datetime.now(timezone.utc).isoformat()}]}
        async with session.post(SECLOG_WEBHOOK, json=payload, timeout=aiohttp.ClientTimeout(total=8)) as r:
            txt = await r.text()
            if r.status not in (200, 204):
                print(f"[seclog-theft] POST failed HTTP {r.status}: {txt[:160]}"
                      " (check SECLOG_WEBHOOK in Render)")
    except Exception as e:
        print("[seclog-theft] error:", repr(e))


async def seclog_selftest(app):
    """On boot: confirm the #logs webhook actually works, and say so in Render logs + #logs.
    This turns a silent misconfiguration (wrong/old SECLOG_WEBHOOK) into a visible one."""
    if not SECLOG_WEBHOOK:
        print("[seclog] SECLOG_WEBHOOK is NOT set — menu-open and theft logging are OFF. "
              "Set it in Render → Environment to your current #logs webhook URL.")
        return
    try:
        payload = {"username": "Tagapaslang Security", "embeds": [{
            "title": "✅ Security log connected",
            "description": "Menu-open and theft logging are live. This is the boot check.",
            "color": 0x57F287, "footer": {"text": "Tagapaslang Menu • boot"},
            "timestamp": datetime.now(timezone.utc).isoformat()}]}
        async with app["http"].post(SECLOG_WEBHOOK, json=payload, timeout=aiohttp.ClientTimeout(total=8)) as r:
            txt = await r.text()
        if r.status in (200, 204):
            print("[seclog] webhook OK — boot test posted to #logs")
        else:
            print(f"[seclog] webhook POST failed HTTP {r.status}: {txt[:200]} "
                  "— the SECLOG_WEBHOOK in Render is likely wrong/old/deleted; paste your current webhook URL")
    except Exception as e:
        print("[seclog] webhook self-test error:", repr(e))


async def raw_script(req):
    """Loader endpoint: MachoIsolatedInject(MachoWebRequest(URL?key=..)). Only active keys receive the script."""
    key = req.query.get("key", "").strip()[:64]
    hd = req.headers
    ip = client_ip(req)
    ua = hd.get("User-Agent", "")
    nm = (store.presence.get(key) or {}).get("name", "") if key else ""
    acct, did = key_identity(key)  # who the key belongs to (customer name + Discord id), empty for a stranger's key
    if hd.get("Sec-Fetch-Mode") or hd.get("Sec-Fetch-Dest") or "text/html" in hd.get("Accept", ""):
        # a web browser (opening the URL in Chrome to read/steal the source) — the in-game loader never sends these
        asyncio.create_task(seclog_theft(req.app, ip, "Opened the loader URL in a web browser to read the source", key, nm, ua, acct, did))
        return web.Response(status=404, text="Not found", content_type="text/plain", headers={"Cache-Control": "no-store"})
    h = store.holder(key) if key else None
    if h and h[3]:  # per-key throttle against scraping: 12 fetches / minute
        q = raw_hits.setdefault(key, deque(maxlen=12))
        if len(q) == 12 and time.time() - q[0] < 60:
            asyncio.create_task(seclog_theft(req.app, ip, "Scraping: hammering the loader (over 12 pulls/min)", key, nm, ua, acct, did))
            return lua_msg("Too many loads. Wait a minute and try again.")
        q.append(time.time())
    if not h or not h[3]:
        why = "Pulled the loader with a key that has no access" if not h else "Pulled the loader with an expired / suspended key"
        asyncio.create_task(seclog_theft(req.app, ip, why, key, nm, ua, acct, did))
        return lua_msg("Key not authorized - get a license first." if not h else "Your key expired or is suspended.")
    if not store.script:
        return lua_msg("Script is not published yet. Try again later.")
    # SECURITY: the HTTPS response is ALWAYS wire-encrypted and bound to this Macho key — never
    # plaintext, even for a license holder who opens the URL directly. Opening /raw in a browser or
    # curl yields only ciphertext, not readable Lua.
    #   default (one-liner loader): a self-decrypting program with the ciphertext embedded, which
    #     decrypts in-game with the key and runs the menu.
    #   v=2 (longer loader): the raw TGPENC1 blob, which that loader decrypts itself.
    # (A determined key holder can still run the same decrypt; unavoidable for client-side code —
    #  this kills casual copy-paste theft and makes every attempt traceable in #logs.)
    loop = asyncio.get_running_loop()
    if req.query.get("v") == "2":
        body = await loop.run_in_executor(None, seal_for, key, store.script)
    else:
        body = await loop.run_in_executor(None, self_running, key, store.script)
    store.loads.append({"user": h[0], "ts": time.time()})
    store.ping(key, "")  # show the user online the moment the script loads; the menu heartbeat keeps it live
    asyncio.create_task(seclog_menu_open(req.app, client_ip(req), h[0], h[1], key))  # -> #logs: name, IP, location
    resp = web.Response(text=body, content_type="text/plain", charset="utf-8", headers={"Cache-Control": "no-store"})
    resp.enable_compression()
    return resp


def public_origin(req):
    base = os.environ.get("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL")
    if base:
        return base.rstrip("/")
    return f"{req.headers.get('X-Forwarded-Proto', req.scheme)}://{req.host}"


def loader_line(req):
    """The short one-liner. Still wire-encrypted: /raw returns a self-decrypting program (ciphertext
    embedded), never plaintext, so opening the URL shows only ciphertext. The key is read at runtime
    and the menu is decrypted + run in-game. (The longer LOADER_LUA via ?v=2 stays as a fallback.)"""
    return f'MachoIsolatedInject(MachoWebRequest("{public_origin(req)}/raw/tagapaslang.lua?key="..MachoAuthenticationKey()))'


def script_info(req):
    return {**store.script_meta, "has_script": bool(store.script),
            "lua_enabled": bool(store.settings.get("lua_enabled", True)), "encrypted": bool(_FERNET),
            "lua_plain": False, "loader": loader_line(req),
            "lua_note": store.settings.get("lua_note", ""),
            "claims": store.lua_claims_total(), "loads": len(store.loads),
            "recent": list(store.lua_log)[::-1][:12]}


async def script_get(req):
    need_admin(req)
    return web.json_response(script_info(req), headers=NOCACHE)


async def summary(req):
    """Everything the dashboard header/overview needs in ONE request (replaces 4 separate polls)."""
    need_admin(req)
    return web.json_response({"time": fmt_exp(now()), "stats": store.stats(), "online": store.online_list(),
                              "expiring": store.expiring(72), "script": script_info(req)}, headers=NOCACHE)


async def keys_page(req):
    """Server-side filter / search / sort / paging so the browser never downloads every key."""
    need_admin(req)
    q = req.query
    st, needle = q.get("status", ""), q.get("q", "").strip().lower()[:80]
    try:
        limit, off = max(1, min(int(q.get("limit", 50)), 200)), max(0, int(q.get("offset", 0)))
    except ValueError:
        limit, off = 50, 0
    rows = [l for l in store.licenses
            if (not st or st == "All" or store.status(l) == st)
            and (not needle or needle in " ".join((l["key"], l["user"], l["machokey"], l["plan"], str(l.get("discord_id", "")))).lower())]
    sorts = {"created": lambda l: l.get("created", ""), "user": lambda l: (l["user"] or "~").lower(),
             "plan": lambda l: (l.get("days", 0) or 10 ** 9), "status": lambda l: store.status(l),
             "expires": lambda l: "~" if l.get("expires") == "LIFETIME" else (l.get("expires") or "")}
    rows.sort(key=sorts.get(q.get("sort", "created"), sorts["created"]), reverse=q.get("dir", "desc") != "asc")
    return web.json_response({"total": len(rows), "rows": [lic_view(l) for l in rows[off:off + limit]]}, headers=NOCACHE)


async def audit_get(req):
    need_admin(req)
    return web.json_response(list(store.audit)[::-1][:200], headers=NOCACHE)


async def script_put(req):
    need_owner(req)
    code = await req.text()
    if len(code.strip()) < 50:
        return web.json_response({"error": "script looks empty"}, status=400)
    async with store.lock:
        store.actor = req["actor"]
        store._aud("script", f"published {len(code.encode()) // 1024} KB")
        store.set_script(code)
    return web.json_response({**store.script_meta, "has_script": True}, headers=NOCACHE)


async def history(req):
    need_admin(req)
    return web.json_response({"points": [{"ts": t, "n": n} for t, n in store.hist]}, headers=NOCACHE)


async def diag(req):
    need_admin(req)
    return web.json_response(store.diag(), headers=NOCACHE)


async def activity(req):
    need_admin(req)
    return web.json_response(store.activity_view(), headers=NOCACHE)


async def online(req):
    need_admin(req)
    return web.json_response(store.online_list(), headers=NOCACHE)


async def bot_api(req):
    """Used by bot.py running on another host (Discord blocks Render's IPs)."""
    k = req.headers.get("X-Bot-Key", "")
    if not BOT_API_KEY or not hmac.compare_digest(k, BOT_API_KEY):
        return web.json_response({"error": "unauthorized"}, status=401)
    act = req.match_info["act"]
    d = await req.json()
    S = lambda k, n=64: str(d.get(k, ""))[:n]
    async with store.lock:
        store.actor = "discord bot"
        if act == "redeem":
            lic, err = store.redeem(S("license"), S("machokey"), S("user", 32) or "?", S("discord_id"))
        elif act == "genkey":
            days = max(0, min(int(d.get("days", 0)), 3650))
            amount = max(1, min(int(d.get("amount", 1)), 25))
            return web.json_response({"keys": store.generate(days, amount), "plan": plan_label(days)})
        elif act == "revoke":
            return web.json_response({"ok": store.revoke(S("key"))})
        elif act == "keyinfo":
            l = store.find(S("key"))
            return web.json_response({"license": lic_view(l)} if l else {"error": "Key not found."})
        elif act == "lua":
            lic, err = store.claim_lua(S("discord_id"), S("user", 32))
            if err:
                return web.json_response({"error": err})
            return web.json_response({"license": lic_view(lic), "loader": loader_line(req),
                                      "wire_encrypted": True,
                                      "note": store.settings.get("lua_note", ""),
                                      "sha": store.script_meta.get("sha", ""), "size": store.script_meta.get("size", 0)})
        elif act == "mykey":
            return web.json_response({"licenses": [lic_view(l) for l in store.by_discord(S("discord_id"))]})
        elif act == "resetkey":
            lic, err = store.reset_machokey(S("discord_id"), S("machokey"))
        elif act == "adduser":
            try:
                months = int(d.get("months", 0))
            except (TypeError, ValueError):
                months = -1
            if not 0 <= months <= 120:
                return web.json_response({"error": "months must be 0-120 (0 = lifetime)"})
            lic, err = store.add_user(S("user", 32), S("machokey"), months, d.get("admin", True))
        elif act == "extend":
            lic, err = store.extend(S("key"), max(1, min(int(d.get("days", 1)), 3650)))
        elif act == "suspend":
            lic, err = store.suspend(S("key"), d.get("flag", True))
        elif act == "list":
            want = S("status")
            rows = [lic_view(l) for l in reversed(store.licenses) if not want or store.status(l) == want]
            return web.json_response({"licenses": rows[:int(d.get("limit", 15))], "total": len(rows)})
        elif act == "stats":
            return web.json_response(store.stats())
        elif act == "activity":
            return web.json_response(store.activity_view(int(d.get("limit", 15))))
        elif act == "online":
            return web.json_response({"users": store.online_list()})
        elif act == "announce":
            store.settings["announcement"] = S("text", 300)
            store.changed()
            return web.json_response({"ok": True, "announcement": store.settings["announcement"]})
        elif act == "maintenance":
            store.settings["maintenance"] = bool(d.get("on"))
            if S("msg", 200):
                store.settings["maint_msg"] = S("msg", 200)
            store.changed()
            return web.json_response({"ok": True, **store.settings})
        else:
            return web.json_response({"error": "unknown action"}, status=404)
    return web.json_response({"error": err} if err else {"license": lic_view(lic)})


async def config(req):
    store.hits["config"] += 1
    store.hits["config_ts"] = time.time()
    st = store.settings
    return web.json_response({"announcement": st["announcement"], "maintenance": st["maintenance"],
                              "maint_msg": st["maint_msg"]}, headers=NOCACHE)


async def settings_get(req):
    need_admin(req)
    return web.json_response(store.settings, headers=NOCACHE)


async def settings_set(req):
    need_admin(req)
    d = await req.json()
    async with store.lock:
        store.actor = req["actor"]
        store._aud("settings", ", ".join(sorted(k for k in d if k in ("announcement", "maintenance", "maint_msg", "lua_enabled", "lua_plain", "lua_note"))))
        if "announcement" in d:
            store.settings["announcement"] = str(d["announcement"])[:300]
        if "maintenance" in d:
            store.settings["maintenance"] = bool(d["maintenance"])
        if str(d.get("maint_msg", "")).strip():
            store.settings["maint_msg"] = str(d["maint_msg"])[:200]
        if "lua_enabled" in d:
            store.settings["lua_enabled"] = bool(d["lua_enabled"])
        if "lua_plain" in d:
            store.settings["lua_plain"] = bool(d["lua_plain"])
        if "lua_note" in d:
            store.settings["lua_note"] = str(d["lua_note"]).strip()[:400]
        store.changed()
    return web.json_response({"ok": True, **store.settings}, headers=NOCACHE)


async def suspend_ep(req):
    need_admin(req)
    d = await req.json()
    async with store.lock:
        store.actor = req["actor"]
        lic, err = store.suspend(str(d.get("key", "")), d.get("flag", True))
    return web.json_response({"error": err} if err else {"ok": True})


async def login(req):
    ip = req.headers.get("X-Forwarded-For", req.remote or "").split(",")[0].strip()
    c, t = fails.get(ip, (0, time.time()))
    if time.time() - t > 600:
        c, t = 0, time.time()
    if c >= 8:
        return web.json_response({"error": "too many attempts, try later"}, status=429)
    d = await req.json()
    u = store.check_user(str(d.get("user", "")), str(d.get("password", "")))
    if not u:
        fails[ip] = (c + 1, t)
        return web.json_response({"error": "wrong username or password"}, status=401)
    resp = web.json_response({"user": u["name"], "role": u["role"]})
    resp.set_cookie("amn", make_token(u["name"]), max_age=7 * 86400, httponly=True, samesite="Strict",
                    secure=req.headers.get("X-Forwarded-Proto", req.scheme) == "https")
    return resp


async def logout(req):
    resp = web.json_response({"ok": True})
    resp.del_cookie("amn")
    return resp


async def me(req):
    u = session_user(req)
    return web.json_response({"user": u, "role": role_of(u)}, headers=NOCACHE)


def need_owner(req):
    u = need_admin(req)
    if role_of(u) != "owner":
        raise web.HTTPForbidden(text=json.dumps({"error": "owner only"}), content_type="application/json")
    return u


async def users_list(req):
    need_owner(req)
    return web.json_response([{"name": u["name"], "role": u["role"]} for u in store.users.values()])


async def users_add(req):
    need_owner(req)
    d = await req.json()
    name, pw = str(d.get("name", "")).strip(), str(d.get("password", ""))
    if not (2 <= len(name) <= 24) or not name.replace("_", "").replace("-", "").isalnum():
        return web.json_response({"error": "username: 2-24 letters/numbers"}, status=400)
    if len(pw) < 6:
        return web.json_response({"error": "password min 6 chars"}, status=400)
    if name.lower() in store.users:
        return web.json_response({"error": "username taken"}, status=400)
    async with store.lock:
        store.set_user(name, pw, "admin")
        store.actor = req["actor"]
        store._aud("admin added", name)
        store.changed()
    return web.json_response({"ok": True})


async def users_del(req):
    me_ = need_owner(req)
    d = await req.json()
    n = str(d.get("name", "")).lower()
    if n == me_.lower() or n not in store.users:
        return web.json_response({"error": "cannot remove that user"}, status=400)
    async with store.lock:
        del store.users[n]
        store.actor = req["actor"]
        store._aud("admin removed", n)
        store.changed()
    return web.json_response({"ok": True})


def lic_view(l):
    return {**l, "status": store.status(l)}


async def licenses(req):
    need_admin(req)
    return web.json_response([lic_view(l) for l in reversed(store.licenses)], headers=NOCACHE)


async def generate(req):
    need_admin(req)
    d = await req.json()
    plan = str(d.get("plan", "3"))
    if plan not in PLANS:
        return web.json_response({"error": "bad plan"}, status=400)
    count = max(1, min(int(d.get("count", 1)), 50))
    async with store.lock:
        store.actor = req["actor"]
        made = store.generate(PLANS[plan], count)
    return web.json_response({"keys": made}, headers=NOCACHE)


async def add_user(req):
    need_admin(req)
    d = await req.json()
    try:
        months = int(d.get("months", 0))
    except (TypeError, ValueError):
        months = -1
    if not 0 <= months <= 120:
        return web.json_response({"error": "months must be 0-120 (0 = lifetime)"}, status=400)
    async with store.lock:
        store.actor = req["actor"]
        lic, err = store.add_user(str(d.get("user", "")), str(d.get("machokey", "")), months, d.get("admin", True))
    if err:
        return web.json_response({"error": err}, status=400)
    return web.json_response({"ok": True, "license": lic_view(lic)}, headers=NOCACHE)


async def revoke(req):
    need_admin(req)
    d = await req.json()
    async with store.lock:
        store.actor = req["actor"]
        ok = store.revoke(d.get("key", ""))
    return web.json_response({"ok": ok}, headers=NOCACHE)


# --------------------------------------------------------------------------- discord
intents = discord.Intents.none()
client = discord.Client(intents=intents)
tree = app_commands.CommandTree(client)


def is_admin(i: discord.Interaction):
    if str(i.user.id) in ADMIN_IDS:
        return True
    return bool(i.permissions.administrator)


@tree.command(name="redeem", description="Redeem a license key for the menu")
@app_commands.describe(license="Your license key (TGP-XXX-XXXX-XXXX)", machokey="Your Macho authentication key")
async def redeem(i: discord.Interaction, license: str, machokey: str):
    async with store.lock:
        lic, err = store.redeem(license, machokey, i.user.name, i.user.id)
    if err:
        return await i.response.send_message(f"❌ {err}", ephemeral=True)
    exp = "never (Lifetime)" if lic["expires"] == "LIFETIME" else f"{lic['expires']} PHT"
    await i.response.send_message(
        f"✅ Redeemed **{lic['key']}**\nPlan: **{lic['plan']}**\nExpires: **{exp}**\n"
        f"Active na agad sa menu mo.", ephemeral=True)


@tree.command(name="genkey", description="(Admin) Generate license keys")
@app_commands.describe(days="Days the menu can be used (0 = lifetime)", amount="How many keys (1-25)")
@app_commands.default_permissions(administrator=True)
async def genkey(i: discord.Interaction, days: app_commands.Range[int, 0, 3650], amount: app_commands.Range[int, 1, 25] = 1):
    if not is_admin(i):
        return await i.response.send_message("❌ Admins only.", ephemeral=True)
    async with store.lock:
        made = store.generate(days, amount)
    await i.response.send_message(f"🔑 **{plan_label(days)}** x{amount}\n```\n" + "\n".join(made) + "\n```",
                                  ephemeral=True)


@tree.command(name="revoke", description="(Admin) Revoke a license key")
@app_commands.default_permissions(administrator=True)
async def revoke_cmd(i: discord.Interaction, key: str):
    if not is_admin(i):
        return await i.response.send_message("❌ Admins only.", ephemeral=True)
    async with store.lock:
        ok = store.revoke(key)
    await i.response.send_message("✅ Revoked." if ok else "❌ Key not found.", ephemeral=True)


@tree.command(name="keyinfo", description="(Admin) Look up a license key")
@app_commands.default_permissions(administrator=True)
async def keyinfo(i: discord.Interaction, key: str):
    if not is_admin(i):
        return await i.response.send_message("❌ Admins only.", ephemeral=True)
    l = store.find(key)
    if not l:
        return await i.response.send_message("❌ Key not found.", ephemeral=True)
    await i.response.send_message(
        f"**{l['key']}** · {l['plan']} · {store.status(l)}\nUser: {l['user'] or '-'}\n"
        f"Macho key: {l['machokey'] or '-'}\nExpires: {l['expires'] or '-'}", ephemeral=True)


@client.event
async def on_ready():
    if GUILD_ID:
        g = discord.Object(id=int(GUILD_ID))
        tree.copy_global_to(guild=g)
        await tree.sync(guild=g)
    else:
        await tree.sync()
    print(f"[bot] online as {client.user}  (guild sync: {GUILD_ID or 'global'})")


# --------------------------------------------------------------------------- main
async def watchdog():
    for sec in (20, 60, 180):
        await asyncio.sleep(sec if sec == 20 else sec)
        if client.is_ready():
            return
        print(f"[bot] still not connected after ~{sec}s (see discord logs above; Discord may be rate-limiting this host)")


async def probe_discord():
    """Direct HTTP check so the logs show exactly what Discord answers this host."""
    try:
        async with aiohttp.ClientSession() as ss:
            for name, url, hdr in (
                ("gateway", "https://discord.com/api/v10/gateway", {}),
                ("login", "https://discord.com/api/v10/users/@me", {"Authorization": "Bot " + DISCORD_TOKEN}),
            ):
                async with ss.get(url, headers=hdr, timeout=aiohttp.ClientTimeout(total=15)) as r:
                    text = (await r.text())[:160].replace(chr(10), " ")
                    if name == "login" and r.status == 200:
                        text = "token OK"
                    print("[probe] " + name + ": HTTP " + str(r.status) + " " + text, flush=True)
    except Exception as e:
        print("[probe] failed: " + repr(e), flush=True)


async def run_bot():
    import logging
    await probe_discord()
    discord.utils.setup_logging(level=logging.INFO)
    asyncio.create_task(watchdog())
    try:
        await client.start(DISCORD_TOKEN)
    except discord.LoginFailure:
        print("[bot] LOGIN FAILED - DISCORD_TOKEN is invalid/expired. Reset it in the Developer Portal and update Render.")
    except Exception as e:
        print("[bot] crashed:", repr(e))


async def keepalive(session):
    """Ping our own public URL so Render's free tier doesn't spin the service (and bot) down.
    Render sleeps a free instance after ~15 min with no inbound traffic; a 4-min self-ping keeps it
    awake so the menu loads instantly instead of waiting out a cold start."""
    url = os.environ.get("RENDER_EXTERNAL_URL")
    if not url:
        return
    while True:
        await asyncio.sleep(240)
        try:
            async with session.get(url.rstrip("/") + "/health") as r:
                await r.read()
        except Exception as e:
            print("[keepalive]", e)


async def sampler():
    while True:
        try:
            store.hist.append((int(time.time()), sum(1 for u in store.online_list() if u["online"])))
        except Exception as e:
            print("[sampler]", e)
        await asyncio.sleep(30)


async def on_startup(app):
    app["http"] = aiohttp.ClientSession()
    await store.load(app["http"])
    await store.load_script()
    if ADMIN_PASSWORD:  # env is the source of truth for the owner account
        store.set_user(ADMIN_USER, ADMIN_PASSWORD, "owner")
        store._save_local()
    app["tasks"] = [asyncio.create_task(store.pusher()), asyncio.create_task(keepalive(app["http"])),
                    asyncio.create_task(sampler()), asyncio.create_task(seclog_selftest(app))]
    print(f"[bot] DISCORD_TOKEN present: {bool(DISCORD_TOKEN)} (length {len(DISCORD_TOKEN)}, expected ~70)")
    if DISCORD_TOKEN:
        app["tasks"].append(asyncio.create_task(run_bot()))
    else:
        print("[bot] DISCORD_TOKEN not set - bot disabled")
    if not ADMIN_PASSWORD:
        print("[warn] ADMIN_PASSWORD not set - owner login disabled")
    if not SCRIPT_KEY:
        print("[warn] SCRIPT_KEY not set - the Lua is stored as plain text. Set it on Render to encrypt it at rest.")


async def on_cleanup(app):
    for t in app["tasks"]:
        t.cancel()
    await client.close()
    await app["http"].close()


def make_app():
    app = web.Application(client_max_size=12 * 1024 * 1024, middlewares=[harden])
    app.add_routes([
        web.get("/", index), web.get("/keys.json", keys_json), web.get("/banner.png", banner), web.get("/logo.png", logo), web.get("/logo-sm.png", logo_sm), web.get("/api/summary", summary), web.get("/api/keys", keys_page), web.get("/api/audit", audit_get), web.get("/health", health),
        web.get("/api/validate", validate), web.get("/api/ping", ping), web.get("/api/event", event), web.get("/api/history", history), web.get("/raw/tagapaslang.lua", raw_script),
        web.get("/api/script", script_get), web.post("/api/script", script_put), web.get("/api/diag", diag), web.get("/api/activity", activity), web.get("/api/online", online), web.post("/api/bot/{act}", bot_api), web.get("/api/config", config), web.get("/api/settings", settings_get),
        web.post("/api/settings", settings_set), web.post("/api/suspend", suspend_ep), web.post("/api/login", login), web.post("/api/logout", logout),
        web.get("/api/me", me), web.get("/api/users", users_list), web.post("/api/users/add", users_add), web.post("/api/users/del", users_del), web.get("/api/licenses", licenses), web.post("/api/generate", generate),
        web.post("/api/revoke", revoke), web.post("/api/adduser", add_user),
    ])
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), port=PORT, print=lambda *_: print(f"[web] listening on :{PORT}"))
