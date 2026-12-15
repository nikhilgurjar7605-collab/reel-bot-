import os
import re
import json
import time
import hmac
import html
import base64
import hashlib
import secrets
import logging
import threading
import asyncio
import ipaddress
import socket
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx
from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from starlette.middleware.sessions import SessionMiddleware

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("botforge")

APP_NAME = "BotForge"
DATA_PATH = Path(os.getenv("DATA_PATH", "data.json"))
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
FERNET_KEY = os.getenv("FERNET_KEY", "")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"
DATA_LOCK = threading.RLock()
COMMAND_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
ALLOWED_ACTIONS = {"text", "photo", "video", "document", "ban", "mute", "unmute",
                   "delete", "pin", "api"}
MAX_TEXT = 4000

if not SESSION_SECRET or not FERNET_KEY or not PUBLIC_BASE_URL.startswith("https://"):
    log.warning("Configure SESSION_SECRET, FERNET_KEY and an HTTPS PUBLIC_BASE_URL before production.")

cipher = Fernet(FERNET_KEY.encode()) if FERNET_KEY else None
app = FastAPI(title=APP_NAME, version="2.0.0")
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET or secrets.token_urlsafe(48),
                   https_only=COOKIE_SECURE, same_site="lax", max_age=604800)


def empty_store():
    return {"version": 2, "next_ids": {"user": 1, "bot": 1, "command": 1, "job": 1},
            "users": [], "bots": [], "commands": [], "jobs": []}


def load_store():
    if not DATA_PATH.exists():
        return empty_store()
    try:
        data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Root must be an object")
        for key in ("users", "bots", "commands"):
            if not isinstance(data.get(key), list):
                raise ValueError("Missing or invalid " + key)
        data.setdefault("jobs", [])
        data.setdefault("version", 2)
        data.setdefault("next_ids", {})
        for key in ("user", "bot", "command", "job"):
            data["next_ids"].setdefault(key, 1)
        return data
    except Exception as exc:
        log.exception("JSON storage is unreadable")
        raise RuntimeError("data.json is unreadable; refusing to overwrite it") from exc


def save_store(data):
    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = DATA_PATH.with_name(DATA_PATH.name + ".tmp")
    with temp.open("w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temp, DATA_PATH)


def init_storage():
    with DATA_LOCK:
        if not DATA_PATH.exists():
            save_store(empty_store())
        else:
            data = load_store()
            if not isinstance(data.get("jobs"), list):
                data["jobs"] = []
                save_store(data)


def read_store():
    with DATA_LOCK:
        return load_store()


def update_store(mutator):
    with DATA_LOCK:
        data = load_store()
        result = mutator(data)
        save_store(data)
        return result


def next_id(data, kind):
    value = int(data["next_ids"].get(kind, 1))
    data["next_ids"][kind] = value + 1
    return value


def password_hash(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return base64.urlsafe_b64encode(salt + digest).decode()


def password_matches(password: str, stored: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(stored.encode())
        actual = hashlib.scrypt(password.encode(), salt=raw[:16], n=2**14, r=8, p=1)
        return hmac.compare_digest(actual, raw[16:])
    except Exception:
        return False


def encrypt_secret(value: str) -> str:
    if cipher is None:
        raise RuntimeError("FERNET_KEY is not configured")
    return cipher.encrypt(value.encode()).decode()


def decrypt_secret(value: str) -> str:
    if cipher is None:
        raise RuntimeError("FERNET_KEY is not configured")
    return cipher.decrypt(value.encode()).decode()


def find_user(uid):
    if uid is None:
        return None
    data = read_store()
    return next((dict(x) for x in data["users"] if x["id"] == int(uid)), None)


def find_bot(bot_id):
    data = read_store()
    return next((dict(x) for x in data["bots"] if x["id"] == int(bot_id)), None)


def find_owned_bot(bot_id, user_id):
    data = read_store()
    return next((dict(x) for x in data["bots"]
                 if x["id"] == int(bot_id) and x["user_id"] == int(user_id)), None)


def find_command(bot_id, name):
    data = read_store()
    return next((dict(x) for x in data["commands"]
                 if x["bot_id"] == int(bot_id) and x["name"] == name), None)


def current_user(request):
    return find_user(request.session.get("uid"))


def csrf_value(request):
    return html.escape(request.session.setdefault("csrf", secrets.token_urlsafe(24)))


def check_csrf(request, value):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, value):
        raise HTTPException(403, "Session expired. Refresh the page and try again.")


def page(title, body, request, status=200):
    user = html.escape(str(request.session.get("email", "")))
    nav = ('<a href="/dashboard">Dashboard</a><form class="navform" method="post" action="/logout">'
           '<input type="hidden" name="csrf" value="' + csrf_value(request) + '"><button>Log out</button></form>'
           if request.session.get("uid") else
           '<a href="/login">Log in</a><a href="/register">Create account</a>')
    doc = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>""" + html.escape(title) + """ · BotForge</title>
<style>
:root{color-scheme:dark;--bg:#090f1e;--panel:#121d32;--line:#293957;--txt:#eff4ff;--muted:#9aabc8;--accent:#86aaff;--good:#8bd7b1}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 15% 0,#1b3157 0,transparent 38%),var(--bg);color:var(--txt);font:15px system-ui}
header{display:flex;align-items:center;justify-content:space-between;padding:16px max(5vw,18px);border-bottom:1px solid var(--line);position:sticky;top:0;background:#0b1324ee;backdrop-filter:blur(12px);z-index:2}
header strong{font-size:20px}nav{display:flex;align-items:center;gap:14px}a{color:var(--accent);text-decoration:none}main{max-width:980px;margin:34px auto;padding:0 18px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:22px;margin:16px 0;box-shadow:0 12px 34px #0002}
h1{font-size:30px;margin:0 0 8px}h2{font-size:19px;margin:0 0 12px}.muted,small{color:var(--muted)}label{display:block;margin:13px 0 6px;color:#cbd7ec}
input,textarea,select{width:100%;padding:12px;border:1px solid var(--line);border-radius:10px;background:#0b1427;color:var(--txt);font:inherit}
textarea{min-height:92px;resize:vertical}button,.btn{display:inline-block;background:var(--accent);color:#071126;border:0;border-radius:10px;padding:11px 16px;font-weight:700;cursor:pointer;margin-top:12px}
button.secondary{background:#263957;color:var(--txt)}button.danger{background:#a84c5a;color:white}.row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1;min-width:220px}
.item{padding:14px 0;border-top:1px solid var(--line)}.notice{padding:12px;border-radius:10px;background:#203452;margin:12px 0}
.pill{display:inline-block;border:1px solid var(--line);border-radius:30px;padding:4px 9px;color:var(--muted);font-size:12px}
.navform{display:inline}.navform button{margin:0;background:transparent;color:var(--accent);padding:0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}.feature{padding:14px;border:1px solid var(--line);border-radius:12px}
footer{text-align:center;color:var(--muted);padding:30px}
</style></head><body><header><strong>⚡ BotForge</strong><nav>""" + nav + """</nav></header>
<main><div class="muted">""" + user + """</div>""" + body + """</main><footer>Connect only bots that you own. Keep your bot tokens private.</footer></body></html>"""
    return HTMLResponse(doc, status_code=status)


async def telegram_api(token, method, payload):
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post("https://api.telegram.org/bot" + token + "/" + method, json=payload)
        try:
            data = response.json()
        except Exception:
            raise ValueError("Telegram returned an invalid response")
        if response.status_code >= 400 or not data.get("ok"):
            raise ValueError(data.get("description", "Telegram API request failed"))
        return data.get("result")


def parse_buttons(raw):
    buttons = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        if "|" not in line:
            raise ValueError("Each button line must be: Button text | https://example.com")
        label, url = [part.strip() for part in line.split("|", 1)]
        if not label or len(label) > 64 or not url.lower().startswith("https://"):
            raise ValueError("Buttons need a label (max 64 chars) and an HTTPS URL")
        buttons.append({"text": label, "url": url})
    if len(buttons) > 12:
        raise ValueError("Maximum 12 buttons per command")
    return buttons


def validate_public_https_url(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Only public HTTPS URLs are allowed")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        for item in addresses:
            ip = ipaddress.ip_address(item[4][0])
            if not ip.is_global:
                raise ValueError("Private or local network URLs are not allowed")
    except socket.gaierror as exc:
        raise ValueError("Could not resolve the API host") from exc
    return parsed


async def call_user_api(url, method, body):
    validate_public_https_url(url)
    if method not in {"GET", "POST"}:
        raise ValueError("Only GET and POST API requests are supported")
    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        if method == "GET":
            response = await client.get(url)
        else:
            response = await client.post(url, json=body)
        return "API returned HTTP " + str(response.status_code)


def command_markup(command):
    buttons = command.get("buttons") or []
    if not buttons:
        return None
    return {"inline_keyboard": [[{"text": item["text"], "url": item["url"]}] for item in buttons]}


async def send_command_reply(token, message, command):
    chat_id = message["chat"]["id"]
    action = command.get("action", "text")
    response = command.get("response", "")
    if action in {"text", "photo", "video", "document"}:
        media = command.get("media", "").strip()
        markup = command_markup(command)
        if action == "text":
            payload = {"chat_id": chat_id, "text": response or " "}
            if markup:
                payload["reply_markup"] = markup
            await telegram_api(token, "sendMessage", payload)
        else:
            if not media:
                raise ValueError("This command has no media file ID or HTTPS media URL")
            method = {"photo": "sendPhoto", "video": "sendVideo", "document": "sendDocument"}[action]
            payload = {"chat_id": chat_id, action: media, "caption": response[:1024]}
            if markup:
                payload["reply_markup"] = markup
            await telegram_api(token, method, payload)
        return
    if action in {"ban", "mute", "unmute"}:
        chat = message.get("chat", {})
        actor = message.get("from", {})
        target = (message.get("reply_to_message") or {}).get("from") or {}
        if chat.get("type") not in {"group", "supergroup"} or not target.get("id"):
            await telegram_api(token, "sendMessage", {"chat_id": chat_id,
                "text": "Use this moderation command in a group as a reply to the target user's message."})
            return
        actor_member = await telegram_api(token, "getChatMember", {"chat_id": chat_id, "user_id": actor["id"]})
        if actor_member.get("status") not in {"creator", "administrator"}:
            await telegram_api(token, "sendMessage", {"chat_id": chat_id, "text": "Only group admins can use this command."})
            return
        if target.get("is_bot"):
            return
        if action == "ban":
            await telegram_api(token, "banChatMember", {"chat_id": chat_id, "user_id": target["id"]})
        else:
            permissions = {"can_send_messages": action == "unmute",
                "can_send_audios": action == "unmute", "can_send_documents": action == "unmute",
                "can_send_photos": action == "unmute", "can_send_videos": action == "unmute",
                "can_send_video_notes": action == "unmute", "can_send_voice_notes": action == "unmute",
                "can_send_polls": action == "unmute", "can_send_other_messages": action == "unmute",
                "can_add_web_page_previews": action == "unmute"}
            await telegram_api(token, "restrictChatMember", {"chat_id": chat_id,
                "user_id": target["id"], "permissions": permissions})
        await telegram_api(token, "sendMessage", {"chat_id": chat_id,
            "text": response or (action.capitalize() + " action completed.")})
        return
    if action in {"delete", "pin"}:
        chat = message.get("chat", {})
        actor = message.get("from", {})
        target_message = message.get("reply_to_message")
        if chat.get("type") not in {"group", "supergroup"} or not target_message:
            await telegram_api(token, "sendMessage", {"chat_id": chat_id,
                "text": "Use this action in a group as a reply to the target message."})
            return
        actor_member = await telegram_api(token, "getChatMember", {"chat_id": chat_id, "user_id": actor["id"]})
        if actor_member.get("status") not in {"creator", "administrator"}:
            await telegram_api(token, "sendMessage", {"chat_id": chat_id, "text": "Only group admins can use this action."})
            return
        method = "deleteMessage" if action == "delete" else "pinChatMessage"
        await telegram_api(token, method, {"chat_id": chat_id,
            "message_id": target_message["message_id"]})
        return
    if action == "api":
        result = await call_user_api(command.get("api_url", ""),
                                     command.get("api_method", "GET"),
                                     command.get("api_body", {}))
        if response:
            await telegram_api(token, "sendMessage", {"chat_id": chat_id, "text": response + "\n" + result})
        return


async def automation_loop():
    while True:
        try:
            now = int(time.time())
            data = read_store()
            due = [dict(job) for job in data.get("jobs", [])
                   if job.get("enabled", True) and int(job.get("next_run", 0)) <= now]
            for job in due:
                bot = next((b for b in data["bots"] if b["id"] == job["bot_id"] and b["user_id"] == job["user_id"]), None)
                if not bot:
                    continue
                try:
                    token = decrypt_secret(bot["token_enc"])
                    await telegram_api(token, "sendMessage", {"chat_id": job["chat_id"], "text": job["message"]})
                    def advance(store, jid=job["id"], interval=int(job["interval_minutes"])):
                        for saved in store["jobs"]:
                            if saved["id"] == jid:
                                saved["next_run"] = int(time.time()) + interval * 60
                    update_store(advance)
                except Exception as exc:
                    log.warning("Automation job %s failed: %s", job["id"], type(exc).__name__)
                    def retry(store, jid=job["id"]):
                        for saved in store["jobs"]:
                            if saved["id"] == jid:
                                saved["next_run"] = int(time.time()) + 300
                    update_store(retry)
        except Exception:
            log.exception("Automation scheduler iteration failed")
        await asyncio.sleep(20)


@app.on_event("startup")
async def startup():
    init_storage()
    app.state.scheduler_task = asyncio.create_task(automation_loop())


@app.on_event("shutdown")
async def shutdown():
    task = getattr(app.state, "scheduler_task", None)
    if task:
        task.cancel()


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    if request.session.get("uid"):
        return RedirectResponse("/dashboard", status_code=303)
    body = """<section class="panel"><span class="pill">MULTI-BOT PLATFORM</span><h1>Your bots. Your rules.</h1>
<p class="muted">Connect a Telegram bot you own. Build commands and automations from a mobile-friendly dashboard—no coding required.</p>
<div class="row"><a class="btn" href="/register">Create free account</a><a class="btn" href="/login">Sign in</a></div></section>
<section class="panel"><h2>One command builder, more possibilities</h2><div class="grid">
<div class="feature"><b>Replies and media</b><p class="muted">Text, photos, videos, documents and inline buttons.</p></div>
<div class="feature"><b>Group moderation</b><p class="muted">Ban, mute, unmute, delete and pin with permission checks.</p></div>
<div class="feature"><b>API actions</b><p class="muted">Trigger safe HTTPS GET/POST integrations.</p></div>
<div class="feature"><b>Automations</b><p class="muted">Schedule recurring messages for your groups.</p></div>
</div></section>"""
    return page("Home", body, request)


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    body = """<section class="panel"><h1>Create account</h1><form method="post" action="/register">
<input type="hidden" name="csrf" value='""" + csrf_value(request) + """'>
<label>Email</label><input name="email" type="email" maxlength="254" required>
<label>Password (at least 10 characters)</label><input name="password" type="password" minlength="10" required>
<button>Create account</button></form></section>"""
    return page("Register", body, request)


@app.post("/register")
async def register(request: Request, email: str = Form(...), password: str = Form(...), csrf: str = Form(...)):
    check_csrf(request, csrf)
    email = email.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(password) < 10:
        return page("Register", "<div class='notice'>Enter a valid email and password of at least 10 characters.</div>", request, 400)
    def add(data):
        if any(x["email"] == email for x in data["users"]):
            return None
        uid = next_id(data, "user")
        data["users"].append({"id": uid, "email": email, "password_hash": password_hash(password),
                              "created_at": int(time.time())})
        return uid
    uid = update_store(add)
    if uid is None:
        return page("Register", "<div class='notice'>That email already has an account. Please log in.</div>", request, 409)
    request.session.clear()
    request.session.update({"uid": uid, "email": email, "csrf": secrets.token_urlsafe(24)})
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    body = """<section class="panel"><h1>Welcome back</h1><form method="post" action="/login">
<input type="hidden" name="csrf" value='""" + csrf_value(request) + """'>
<label>Email</label><input name="email" type="email" required>
<label>Password</label><input name="password" type="password" required><button>Log in</button></form></section>"""
    return page("Login", body, request)


@app.post("/login")
async def login(request: Request, email: str = Form(...), password: str = Form(...), csrf: str = Form(...)):
    check_csrf(request, csrf)
    data = read_store()
    user = next((x for x in data["users"] if x["email"] == email.strip().lower()), None)
    if not user or not password_matches(password, user["password_hash"]):
        return page("Login", "<div class='notice'>Email or password is incorrect.</div>", request, 401)
    request.session.clear()
    request.session.update({"uid": user["id"], "email": user["email"], "csrf": secrets.token_urlsafe(24)})
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/logout")
async def logout(request: Request, csrf: str = Form(...)):
    check_csrf(request, csrf)
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    data, csrf = read_store(), csrf_value(request)
    bots = [b for b in data["bots"] if b["user_id"] == user["id"]]
    cards = ""
    for bot in sorted(bots, key=lambda x: x["id"], reverse=True):
        bid = bot["id"]
        count = sum(1 for c in data["commands"] if c["bot_id"] == bid)
        jobs = sum(1 for j in data.get("jobs", []) if j["bot_id"] == bid)
        cards += "<div class='item'><b>@" + html.escape(bot["bot_username"]) + "</b> · " + html.escape(bot["bot_name"])
        cards += "<p class='muted'>" + str(count) + " commands · " + str(jobs) + " automations</p>"
        cards += "<a href='/bots/" + str(bid) + "'>Open builder</a> "
        cards += "<form class='navform' method='post' action='/bots/" + str(bid) + "/delete'><input type='hidden' name='csrf' value='" + csrf + "'><button class='danger'>Remove bot</button></form></div>"
    if not cards:
        cards = "<p class='muted'>No connected bots yet. Connect your first bot below.</p>"
    body = """<h1>Dashboard</h1><p class="muted">Every bot you connect runs independently under your account.</p>
<section class="panel"><h2>Connect your own Telegram bot</h2><form method="post" action="/bots/connect">
<input type="hidden" name="csrf" value='""" + csrf + """'>
<label>BotFather token</label><input name="token" type="password" autocomplete="off" placeholder="Paste your bot token" required>
<button>Verify and connect</button></form><small>Token is verified with Telegram and encrypted before storage. It will not be shown again.</small></section>
<section class="panel"><h2>Your bots</h2>""" + cards + """</section>"""
    return page("Dashboard", body, request)


@app.post("/bots/connect")
async def connect_bot(request: Request, token: str = Form(...), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    token = token.strip()
    if len(token) > 200 or not re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{20,}", token):
        return page("Connect bot", "<div class='notice'>The token format looks invalid. Copy it from @BotFather.</div>", request, 400)
    try:
        info = await telegram_api(token, "getMe", {})
        username = info.get("username", "")
        if not username:
            raise ValueError("Telegram did not return a bot username")
        secret = secrets.token_urlsafe(32)
        encrypted = encrypt_secret(token)
        def add_bot(data):
            if any(b["bot_username"].lower() == username.lower() for b in data["bots"]):
                return None
            bid = next_id(data, "bot")
            data["bots"].append({"id": bid, "user_id": user["id"], "bot_username": username,
                "bot_name": info.get("first_name", username), "token_enc": encrypted,
                "webhook_secret": secret, "created_at": int(time.time())})
            return bid
        bid = update_store(add_bot)
        if bid is None:
            return page("Connect bot", "<div class='notice'>This bot is already connected to an account. Remove it from that account first.</div>", request, 409)
        try:
            if not PUBLIC_BASE_URL.startswith("https://"):
                raise ValueError("PUBLIC_BASE_URL must be an HTTPS URL")
            await telegram_api(token, "setWebhook", {"url": PUBLIC_BASE_URL + "/webhook/" + str(bid),
                "secret_token": secret, "allowed_updates": ["message"]})
        except Exception:
            update_store(lambda data: data.update(bots=[b for b in data["bots"] if b["id"] != bid]))
            raise
        return RedirectResponse("/bots/" + str(bid), status_code=303)
    except Exception as exc:
        log.warning("Bot connection failed: %s", type(exc).__name__)
        return page("Connect bot", "<div class='notice'>Could not connect. Check your token and the service HTTPS URL, then retry.</div>", request, 400)


@app.get("/bots/{bot_id}", response_class=HTMLResponse)
async def bot_page(bot_id: int, request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    bot = find_owned_bot(bot_id, user["id"])
    if not bot:
        raise HTTPException(404, "Bot not found")
    data, csrf = read_store(), csrf_value(request)
    commands = sorted([c for c in data["commands"] if c["bot_id"] == bot_id], key=lambda c: c["name"])
    rows = ""
    for cmd in commands:
        rows += "<div class='item'><b>/" + html.escape(cmd["name"]) + "</b> <span class='pill'>" + html.escape(cmd.get("action", "text")) + "</span>"
        rows += "<p class='muted'>" + html.escape(cmd.get("response", "")[:180]) + "</p>"
        rows += "<form method='post' action='/bots/" + str(bot_id) + "/commands/" + str(cmd["id"]) + "/delete'><input type='hidden' name='csrf' value='" + csrf + "'><button class='danger'>Delete</button></form></div>"
    if not rows:
        rows = "<p class='muted'>No commands created yet.</p>"
    jobs = [j for j in data.get("jobs", []) if j["bot_id"] == bot_id and j["user_id"] == user["id"]]
    job_rows = ""
    for job in jobs:
        job_rows += "<div class='item'><b>" + html.escape(job["message"][:80]) + "</b><p class='muted'>Chat " + html.escape(str(job["chat_id"])) + " · every " + str(job["interval_minutes"]) + " minutes</p>"
        job_rows += "<form method='post' action='/bots/" + str(bot_id) + "/jobs/" + str(job["id"]) + "/delete'><input type='hidden' name='csrf' value='" + csrf + "'><button class='danger'>Delete automation</button></form></div>"
    if not job_rows:
        job_rows = "<p class='muted'>No scheduled messages yet.</p>"
    body = "<h1>@" + html.escape(bot["bot_username"]) + "</h1><p><a href='/dashboard'>← Dashboard</a></p>"
    body += """<section class="panel"><h2>Command builder</h2><p class="muted">Create a command with one action. Media accepts a Telegram file_id or a public HTTPS media URL. Button lines use: label | https://example.com</p>
<form method="post" action="/bots/""" + str(bot_id) + """/commands">
<input type="hidden" name="csrf" value='""" + csrf + """'>
<div class="row"><div><label>Command name (without slash)</label><input name="name" placeholder="rules" pattern="[a-z][a-z0-9_]{1,31}" required></div>
<div><label>Action type</label><select name="action">
<option value="text">Text reply</option><option value="photo">Send photo</option><option value="video">Send video</option><option value="document">Send document</option>
<option value="ban">Ban replied user</option><option value="mute">Mute replied user</option><option value="unmute">Unmute replied user</option>
<option value="delete">Delete replied message</option><option value="pin">Pin replied message</option><option value="api">Call HTTPS API</option></select></div></div>
<label>Reply text or media caption</label><textarea name="response" maxlength="4000" placeholder="Your command response..."></textarea>
<label>Media file_id or HTTPS URL (photo/video/document only)</label><input name="media" placeholder="Telegram file_id or https://...">
<label>Inline buttons (one per line: label | https://example.com)</label><textarea name="buttons" placeholder="Visit website | https://example.com&#10;Join channel | https://t.me/example"></textarea>
<div class="row"><div><label>API URL (API action only)</label><input name="api_url" type="url" placeholder="https://api.example.com/endpoint"></div>
<div><label>API method</label><select name="api_method"><option>GET</option><option>POST</option></select></div></div>
<label>API JSON body (POST only)</label><textarea name="api_body" placeholder='{"event":"telegram-command"}'></textarea>
<button>Save command</button></form>
<small>Moderation and delete/pin commands require group context and the bot's relevant admin permissions. Moderation also requires the person invoking the command to be a group admin.</small></section>
<section class="panel"><h2>Your commands</h2>""" + rows + """</section>
<section class="panel"><h2>Recurring message automation</h2><p class="muted">The bot must already be in the target chat. Use a numeric chat ID, for example a group ID beginning with -100.</p>
<form method="post" action="/bots/""" + str(bot_id) + """/jobs">
<input type="hidden" name="csrf" value='""" + csrf + """'><label>Target chat ID</label><input name="chat_id" placeholder="-1001234567890" required>
<label>Message</label><textarea name="message" maxlength="4000" required></textarea>
<label>Repeat every (minutes; minimum 5)</label><input name="interval_minutes" type="number" min="5" max="10080" value="60" required>
<button>Create automation</button></form><h3>Scheduled jobs</h3>""" + job_rows + """</section>"""
    return page("Bot builder", body, request)


@app.post("/bots/{bot_id}/commands")
async def save_command(bot_id: int, request: Request, name: str = Form(...), action: str = Form("text"),
    response: str = Form(""), media: str = Form(""), buttons: str = Form(""),
    api_url: str = Form(""), api_method: str = Form("GET"), api_body: str = Form("{}"),
    csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    if not find_owned_bot(bot_id, user["id"]):
        raise HTTPException(404, "Bot not found")
    name, action = name.strip().lower().lstrip("/"), action.strip().lower()
    response, media = response.strip(), media.strip()
    if not COMMAND_RE.fullmatch(name) or action not in ALLOWED_ACTIONS:
        raise HTTPException(400, "Invalid command name or action")
    if len(response) > MAX_TEXT or len(media) > 1000:
        raise HTTPException(400, "Command content is too long")
    try:
        parsed_buttons = parse_buttons(buttons)
        parsed_body = json.loads(api_body or "{}")
        if not isinstance(parsed_body, dict):
            raise ValueError("API JSON body must be an object")
        if action == "api":
            validate_public_https_url(api_url)
            if api_method not in {"GET", "POST"}:
                raise ValueError("API method must be GET or POST")
        if action in {"photo", "video", "document"} and not media:
            raise ValueError("Add a media file_id or HTTPS URL for this action")
        if action == "text" and not response and not parsed_buttons:
            raise ValueError("Text replies need text or at least one button")
    except Exception as exc:
        return page("Command builder", "<div class='notice'>" + html.escape(str(exc)) + "</div><p><a href='/bots/" + str(bot_id) + "'>Go back</a></p>", request, 400)
    values = {"response": response, "action": action, "media": media, "buttons": parsed_buttons,
              "api_url": api_url.strip(), "api_method": api_method, "api_body": parsed_body}
    def upsert(data):
        existing = next((c for c in data["commands"] if c["bot_id"] == bot_id and c["name"] == name), None)
        if existing:
            existing.update(values)
        else:
            values.update({"id": next_id(data, "command"), "bot_id": bot_id, "name": name})
            data["commands"].append(values)
    update_store(upsert)
    return RedirectResponse("/bots/" + str(bot_id), status_code=303)


@app.post("/bots/{bot_id}/commands/{command_id}/delete")
async def delete_command(bot_id: int, command_id: int, request: Request, csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    if not find_owned_bot(bot_id, user["id"]):
        raise HTTPException(404, "Bot not found")
    update_store(lambda data: data.update(commands=[c for c in data["commands"]
        if not (c["id"] == command_id and c["bot_id"] == bot_id)]))
    return RedirectResponse("/bots/" + str(bot_id), status_code=303)


@app.post("/bots/{bot_id}/jobs")
async def create_job(bot_id: int, request: Request, chat_id: str = Form(...),
    message: str = Form(...), interval_minutes: int = Form(...), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    if not find_owned_bot(bot_id, user["id"]):
        raise HTTPException(404, "Bot not found")
    if not re.fullmatch(r"-?[0-9]{5,20}", chat_id.strip()) or not message.strip() or len(message) > MAX_TEXT:
        raise HTTPException(400, "Enter a valid numeric chat ID and message")
    if interval_minutes < 5 or interval_minutes > 10080:
        raise HTTPException(400, "Interval must be between 5 and 10080 minutes")
    def add(data):
        jid = next_id(data, "job")
        data.setdefault("jobs", []).append({"id": jid, "user_id": user["id"], "bot_id": bot_id,
            "chat_id": chat_id.strip(), "message": message.strip(), "interval_minutes": interval_minutes,
            "next_run": int(time.time()) + interval_minutes * 60, "enabled": True})
    update_store(add)
    return RedirectResponse("/bots/" + str(bot_id), status_code=303)


@app.post("/bots/{bot_id}/jobs/{job_id}/delete")
async def delete_job(bot_id: int, job_id: int, request: Request, csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    if not find_owned_bot(bot_id, user["id"]):
        raise HTTPException(404, "Bot not found")
    update_store(lambda data: data.update(jobs=[j for j in data.get("jobs", [])
        if not (j["id"] == job_id and j["bot_id"] == bot_id and j["user_id"] == user["id"])]))
    return RedirectResponse("/bots/" + str(bot_id), status_code=303)


@app.post("/bots/{bot_id}/delete")
async def remove_bot(bot_id: int, request: Request, csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    bot = find_owned_bot(bot_id, user["id"])
    if bot:
        try:
            await telegram_api(decrypt_secret(bot["token_enc"]), "deleteWebhook", {"drop_pending_updates": True})
        except Exception:
            log.warning("Could not remove webhook for bot id %s", bot_id)
        def remove(data):
            data["bots"] = [b for b in data["bots"] if not (b["id"] == bot_id and b["user_id"] == user["id"])]
            data["commands"] = [c for c in data["commands"] if c["bot_id"] != bot_id]
            data["jobs"] = [j for j in data.get("jobs", []) if j["bot_id"] != bot_id]
        update_store(remove)
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/webhook/{bot_id}")
async def telegram_webhook(bot_id: int, request: Request):
    bot = find_bot(bot_id)
    if not bot:
        raise HTTPException(404, "Unknown bot")
    supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(supplied, bot["webhook_secret"]):
        raise HTTPException(403, "Invalid webhook secret")
    update = await request.json()
    message = update.get("message") or {}
    text_value = message.get("text") or message.get("caption") or ""
    if not text_value.startswith("/"):
        return {"ok": True}
    match = re.match(r"^/([a-zA-Z0-9_]+)(?:@[A-Za-z0-9_]+)?(?:\s|$)", text_value)
    if not match:
        return {"ok": True}
    command = find_command(bot_id, match.group(1).lower())
    if not command:
        return {"ok": True}
    try:
        await send_command_reply(decrypt_secret(bot["token_enc"]), message, command)
    except Exception as exc:
        log.warning("Command execution failed for bot %s: %s", bot_id, type(exc).__name__)
    return {"ok": True}


@app.get("/health")
async def health():
    data = read_store()
    return {"status": "ok", "service": APP_NAME, "storage": "json",
            "connected_bots": len(data["bots"]), "version": "2.0.0"}


@app.get("/robots.txt")
async def robots():
    return PlainTextResponse("User-agent: *\nDisallow: /\n")
