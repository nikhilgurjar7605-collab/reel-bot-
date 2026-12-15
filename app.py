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
from pathlib import Path
from typing import Optional

import httpx
from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from starlette.middleware.sessions import SessionMiddleware

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("botbuilder")

APP_NAME = "BotForge"
DATA_PATH = Path(os.getenv("DATA_PATH", "data.json"))
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
FERNET_KEY = os.getenv("FERNET_KEY", "")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"
DATA_LOCK = threading.RLock()

if not SESSION_SECRET or not FERNET_KEY or not PUBLIC_BASE_URL.startswith("https://"):
    log.warning("Set SESSION_SECRET, FERNET_KEY and an HTTPS PUBLIC_BASE_URL before production use.")

cipher = Fernet(FERNET_KEY.encode()) if FERNET_KEY else None
app = FastAPI(title=APP_NAME)
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET or secrets.token_urlsafe(32),
                   https_only=COOKIE_SECURE, same_site="lax", max_age=60 * 60 * 24 * 7)

COMMAND_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
ACTIONS = {"reply", "ban", "mute", "unmute"}

def empty_store():
    return {"version": 1, "next_ids": {"user": 1, "bot": 1, "command": 1},
            "users": [], "bots": [], "commands": []}

def load_store():
    if not DATA_PATH.exists():
        return empty_store()
    try:
        data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not all(isinstance(data.get(k), list) for k in ("users", "bots", "commands")):
            raise ValueError("Invalid data.json structure")
        data.setdefault("version", 1)
        data.setdefault("next_ids", {})
        for key in ("user", "bot", "command"):
            data["next_ids"].setdefault(key, 1)
        return data
    except (OSError, json.JSONDecodeError, ValueError):
        log.exception("Could not load JSON storage")
        raise RuntimeError("data.json is unreadable. Refusing to overwrite it.")

def save_store(data):
    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = DATA_PATH.with_name(DATA_PATH.name + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporary, DATA_PATH)

def init_storage():
    with DATA_LOCK:
        if not DATA_PATH.exists():
            save_store(empty_store())
        else:
            load_store()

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

def find_user_by_id(uid):
    if uid is None:
        return None
    data = read_store()
    return next((dict(x) for x in data["users"] if x["id"] == int(uid)), None)

def find_bot_for_user(bot_id, user_id):
    data = read_store()
    return next((dict(x) for x in data["bots"] if x["id"] == int(bot_id) and x["user_id"] == int(user_id)), None)

def find_bot(bot_id):
    data = read_store()
    return next((dict(x) for x in data["bots"] if x["id"] == int(bot_id)), None)

def find_command(bot_id, name):
    data = read_store()
    return next((dict(x) for x in data["commands"] if x["bot_id"] == int(bot_id) and x["name"] == name), None)

def password_hash(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return base64.urlsafe_b64encode(salt + digest).decode()

def password_matches(password: str, stored: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(stored.encode())
        salt, expected = raw[:16], raw[16:]
        actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def encrypt_token(token: str) -> str:
    if cipher is None:
        raise RuntimeError("FERNET_KEY is not configured")
    return cipher.encrypt(token.encode()).decode()

def decrypt_token(value: str) -> str:
    if cipher is None:
        raise RuntimeError("FERNET_KEY is not configured")
    return cipher.decrypt(value.encode()).decode()

def page(title: str, body: str, request: Request, status_code: int = 200) -> HTMLResponse:
    user = html.escape(str(request.session.get("email", "")))
    nav = ('<a href="/dashboard">Dashboard</a> <a href="/logout">Log out</a>'
           if request.session.get("uid") else '<a href="/login">Log in</a> <a href="/register">Create account</a>')
    document = """<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>""" + html.escape(title) + """ · BotForge</title>
    <style>
    :root{color-scheme:dark;--bg:#0b1020;--panel:#141c31;--line:#293653;--txt:#eef3ff;--muted:#9aa9c4;--accent:#79a7ff}
    *{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 15% 0,#1b2c50 0,transparent 35%),var(--bg);color:var(--txt);font:15px system-ui}
    header{display:flex;justify-content:space-between;align-items:center;padding:18px max(5vw,18px);border-bottom:1px solid var(--line)}
    header strong{font-size:20px}a{color:var(--accent);text-decoration:none;margin-left:12px}
    main{max-width:900px;margin:38px auto;padding:0 18px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:22px;margin:16px 0}
    h1{font-size:30px;margin:0 0 8px}h2{font-size:19px;margin-top:0}.muted{color:var(--muted)}
    label{display:block;margin:13px 0 6px;color:#c8d4eb}input,textarea,select{width:100%;padding:12px;border:1px solid var(--line);border-radius:10px;background:#0d1528;color:var(--txt);font:inherit}
    textarea{min-height:100px;resize:vertical}button,.btn{display:inline-block;background:var(--accent);color:#071126;border:0;border-radius:10px;padding:11px 16px;font-weight:700;cursor:pointer;margin-top:14px}
    button.danger{background:#f08c8c}.row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1;min-width:220px}
    .item{padding:13px 0;border-top:1px solid var(--line)}code{color:#b9d1ff}.notice{padding:12px;border-radius:10px;background:#203452;margin:12px 0}
    small{color:var(--muted)}form.inline{display:inline}footer{color:var(--muted);text-align:center;padding:30px}
    </style></head><body><header><strong>⚡ BotForge</strong><nav>""" + nav + """</nav></header>
    <main><div class="muted">""" + user + """</div>""" + body + """</main><footer>Each connected bot stays under its owner's account.</footer></body></html>"""
    return HTMLResponse(document, status_code=status_code)

def csrf_value(request: Request):
    return html.escape(request.session.setdefault("csrf", secrets.token_urlsafe(24)))

def require_csrf(request: Request, value: str):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, value):
        raise HTTPException(403, "Invalid form session. Refresh and try again.")

def current_user(request: Request):
    return find_user_by_id(request.session.get("uid"))

def get_bot_for_user(bot_id: int, user_id: int):
    return find_bot_for_user(bot_id, user_id)

async def telegram_api(token: str, method: str, payload: dict):
    async with httpx.AsyncClient(timeout=15) as client:
        response = await client.post("https://api.telegram.org/bot" + token + "/" + method, json=payload)
        data = response.json()
        if response.status_code >= 400 or not data.get("ok"):
            raise ValueError(data.get("description", "Telegram API request failed"))
        return data.get("result")

def command_markup(command):
    if command["button_text"] and command["button_url"]:
        return {"inline_keyboard": [[{"text": command["button_text"], "url": command["button_url"]}]]}
    return None

@app.on_event("startup")
def startup():
    init_storage()

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    body = """<section class="panel"><h1>Your bots. Your rules.</h1>
    <p class="muted">Connect Telegram bots you own, build commands without code, and manage them from one dashboard.</p>
    <div class="row"><a class="btn" href="/register">Get started</a><a class="btn" href="/login">Sign in</a></div></section>
    <section class="panel"><h2>What you can build</h2><p>Text replies, inline buttons, and admin-checked group moderation commands such as ban, mute and unmute.</p>
    <small>Bot tokens are encrypted at rest in JSON storage.</small></section>"""
    if request.session.get("uid"):
        return RedirectResponse("/dashboard", status_code=303)
    return page("Home", body, request)

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    body = """<section class="panel"><h1>Create account</h1><form method="post" action="/register">
    <input type="hidden" name="csrf" value='""" + csrf_value(request) + """'>
    <label>Email</label><input name="email" type="email" required maxlength="254">
    <label>Password (minimum 10 characters)</label><input name="password" type="password" minlength="10" required>
    <button>Create account</button></form></section>"""
    return page("Register", body, request)

@app.post("/register")
async def register(request: Request, email: str = Form(...), password: str = Form(...), csrf: str = Form(...)):
    require_csrf(request, csrf)
    email = email.strip().lower()
    if len(email) > 254 or "@" not in email or len(password) < 10:
        return page("Register", "<div class='notice'>Enter a valid email and a password of at least 10 characters.</div>", request, 400)
    def add(data):
        if any(x["email"] == email for x in data["users"]):
            return None
        uid = next_id(data, "user")
        data["users"].append({"id": uid, "email": email, "password_hash": password_hash(password), "created_at": int(time.time())})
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
    <input type="hidden" name="csrf" value='""" + csrf_value(request) + """'><label>Email</label><input name="email" type="email" required>
    <label>Password</label><input name="password" type="password" required><button>Log in</button></form></section>"""
    return page("Login", body, request)

@app.post("/login")
async def login(request: Request, email: str = Form(...), password: str = Form(...), csrf: str = Form(...)):
    require_csrf(request, csrf)
    data = read_store()
    user = next((x for x in data["users"] if x["email"] == email.strip().lower()), None)
    if not user or not password_matches(password, user["password_hash"]):
        return page("Login", "<div class='notice'>Email or password is incorrect.</div>", request, 401)
    request.session.clear()
    request.session.update({"uid": user["id"], "email": user["email"], "csrf": secrets.token_urlsafe(24)})
    return RedirectResponse("/dashboard", status_code=303)

@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    csrf = csrf_value(request)
    data = read_store()
    bots = [x for x in data["bots"] if x["user_id"] == user["id"]]
    items = ""
    for bot in sorted(bots, key=lambda x: x["id"], reverse=True):
        count = sum(1 for cmd in data["commands"] if cmd["bot_id"] == bot["id"])
        bid = bot["id"]
        items += "<div class='item'><b>@" + html.escape(bot["bot_username"]) + "</b> · " + html.escape(bot["bot_name"]) + " · " + str(count) + " commands<br><a href='/bots/" + str(bid) + "'>Manage commands</a> <form class='inline' method='post' action='/bots/" + str(bid) + "/delete'><input type='hidden' name='csrf' value='" + csrf + "'><button class='danger'>Remove bot</button></form></div>"
    if not items:
        items = "<p class='muted'>No bots connected yet.</p>"
    body = """<h1>Dashboard</h1><p class="muted">Connect a bot token created with @BotFather. Do not use a token belonging to someone else.</p>
    <section class="panel"><h2>Connect your Telegram bot</h2><form method="post" action="/bots/connect">
    <input type="hidden" name="csrf" value='""" + csrf + """'><label>Bot token</label><input name="token" type="password" autocomplete="off" placeholder="123456:ABC..." required>
    <button>Verify and connect bot</button></form><small>The token is encrypted before it is stored. It is never displayed again.</small></section>
    <section class="panel"><h2>Your connected bots</h2>""" + items + """</section>"""
    return page("Dashboard", body, request)

@app.post("/bots/connect")
async def connect_bot(request: Request, token: str = Form(...), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    require_csrf(request, csrf)
    token = token.strip()
    if len(token) > 200 or not re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{20,}", token):
        return page("Connect bot", "<div class='notice'>That token format does not look valid. Copy it from BotFather.</div>", request, 400)
    try:
        info = await telegram_api(token, "getMe", {})
        username = info.get("username", "")
        if not username:
            raise ValueError("Telegram did not return a bot username.")
        secret = secrets.token_urlsafe(32)
        encrypted = encrypt_token(token)
        def add_bot(data):
            if any(x["user_id"] == user["id"] and x["bot_username"].lower() == username.lower() for x in data["bots"]):
                return None
            bot_id = next_id(data, "bot")
            data["bots"].append({"id": bot_id, "user_id": user["id"], "bot_username": username,
                "bot_name": info.get("first_name", username), "token_enc": encrypted,
                "webhook_secret": secret, "created_at": int(time.time())})
            return bot_id
        bot_id = update_store(add_bot)
        if bot_id is None:
            return page("Connect bot", "<div class='notice'>You have already connected this bot.</div>", request, 409)
        webhook_url = PUBLIC_BASE_URL + "/webhook/" + str(bot_id)
        await telegram_api(token, "setWebhook", {"url": webhook_url, "secret_token": secret,
                                                 "allowed_updates": ["message"]})
        return RedirectResponse("/bots/" + str(bot_id), status_code=303)
    except Exception as exc:
        log.warning("Bot connection failed: %s", type(exc).__name__)
        return page("Connect bot", "<div class='notice'>Could not connect this bot. Check the token and PUBLIC_BASE_URL, then try again.</div>", request, 400)

@app.get("/bots/{bot_id}", response_class=HTMLResponse)
async def bot_page(bot_id: int, request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    bot = get_bot_for_user(bot_id, user["id"])
    if not bot:
        raise HTTPException(404, "Bot not found")
    csrf = csrf_value(request)
    data = read_store()
    commands = sorted([x for x in data["commands"] if x["bot_id"] == bot_id], key=lambda x: x["name"])
    rows = ""
    for cmd in commands:
        rows += "<div class='item'><b>/" + html.escape(cmd["name"]) + "</b> · " + html.escape(cmd["action"]) + "<p>" + html.escape(cmd["response"][:300]) + "</p><form method='post' action='/bots/" + str(bot_id) + "/commands/" + str(cmd["id"]) + "/delete'><input type='hidden' name='csrf' value='" + csrf + "'><button class='danger'>Delete</button></form></div>"
    if not rows:
        rows = "<p class='muted'>No commands yet. Add your first command below.</p>"
    body = "<h1>@" + html.escape(bot["bot_username"]) + "</h1><p><a href='/dashboard'>← Back to dashboard</a></p>"
    body += """<section class="panel"><h2>Create or update command</h2><form method="post" action="/bots/""" + str(bot_id) + """/commands">
    <input type="hidden" name="csrf" value='""" + csrf + """'><div class="row"><div><label>Command name (without /)</label><input name="name" placeholder="rules" pattern="[a-z][a-z0-9_]{1,31}" required></div>
    <div><label>Action</label><select name="action"><option value="reply">Reply with text / button</option><option value="ban">Ban user (reply to their message)</option><option value="mute">Mute user (reply to their message)</option><option value="unmute">Unmute user (reply to their message)</option></select></div></div>
    <label>Reply text</label><textarea name="response" placeholder="Welcome! Please read the rules..."></textarea>
    <div class="row"><div><label>Button text (optional)</label><input name="button_text" maxlength="64" placeholder="Open website"></div>
    <div><label>Button URL (optional)</label><input name="button_url" type="url" placeholder="https://example.com"></div></div>
    <button>Save command</button></form><small>For ban/mute/unmute, the command must be used in a group by a group administrator, as a reply to the target user's message. The bot must have appropriate admin permissions.</small></section>
    <section class="panel"><h2>Commands</h2>""" + rows + """</section>"""
    return page("Manage bot", body, request)

@app.post("/bots/{bot_id}/commands")
async def save_command(bot_id: int, request: Request, name: str = Form(...), response: str = Form(""),
                       action: str = Form("reply"), button_text: str = Form(""),
                       button_url: str = Form(""), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    require_csrf(request, csrf)
    if not get_bot_for_user(bot_id, user["id"]):
        raise HTTPException(404, "Bot not found")
    name, action = name.strip().lower().lstrip("/"), action.strip().lower()
    button_text, button_url = button_text.strip(), button_url.strip()
    if not COMMAND_RE.fullmatch(name) or action not in ACTIONS:
        raise HTTPException(400, "Invalid command name or action")
    if len(response) > 4000 or len(button_text) > 64:
        raise HTTPException(400, "Command content is too long")
    if bool(button_text) != bool(button_url):
        raise HTTPException(400, "Provide both button text and URL, or neither")
    if button_url and not re.match(r"^https://", button_url, re.I):
        raise HTTPException(400, "Buttons must use HTTPS URLs")
    if action == "reply" and not response and not button_url:
        raise HTTPException(400, "A reply command needs text or a button")
    def upsert(data):
        existing = next((x for x in data["commands"] if x["bot_id"] == bot_id and x["name"] == name), None)
        values = {"response": response, "action": action, "button_text": button_text, "button_url": button_url}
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
    require_csrf(request, csrf)
    if not get_bot_for_user(bot_id, user["id"]):
        raise HTTPException(404, "Bot not found")
    update_store(lambda data: data.update(commands=[x for x in data["commands"]
        if not (x["id"] == command_id and x["bot_id"] == bot_id)]))
    return RedirectResponse("/bots/" + str(bot_id), status_code=303)

@app.post("/bots/{bot_id}/delete")
async def remove_bot(bot_id: int, request: Request, csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    require_csrf(request, csrf)
    bot = get_bot_for_user(bot_id, user["id"])
    if bot:
        try:
            await telegram_api(decrypt_token(bot["token_enc"]), "deleteWebhook", {"drop_pending_updates": True})
        except Exception:
            pass
        def remove(data):
            data["bots"] = [x for x in data["bots"] if not (x["id"] == bot_id and x["user_id"] == user["id"])]
            data["commands"] = [x for x in data["commands"] if x["bot_id"] != bot_id]
        update_store(remove)
    return RedirectResponse("/dashboard", status_code=303)

async def is_group_admin(token: str, chat_id: int, user_id: int) -> bool:
    member = await telegram_api(token, "getChatMember", {"chat_id": chat_id, "user_id": user_id})
    return member.get("status") in {"creator", "administrator"}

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
    text_value = message.get("text") or ""
    chat, sender = message.get("chat") or {}, message.get("from") or {}
    if not text_value.startswith("/") or not chat.get("id"):
        return {"ok": True}
    match = re.match(r"^/([a-zA-Z0-9_]+)(?:@[A-Za-z0-9_]+)?(?:\s|$)", text_value)
    if not match:
        return {"ok": True}
    command = find_command(bot_id, match.group(1).lower())
    if not command:
        return {"ok": True}
    try:
        token, action = decrypt_token(bot["token_enc"]), command["action"]
        if action == "reply":
            payload = {"chat_id": chat["id"], "text": command["response"] or " "}
            markup = command_markup(command)
            if markup:
                payload["reply_markup"] = markup
            await telegram_api(token, "sendMessage", payload)
        else:
            target = (message.get("reply_to_message") or {}).get("from") or {}
            if chat.get("type") not in {"group", "supergroup"} or not target.get("id"):
                await telegram_api(token, "sendMessage", {"chat_id": chat["id"], "text": "Use this command in a group as a reply to the target user's message."})
                return {"ok": True}
            if not sender.get("id") or not await is_group_admin(token, chat["id"], sender["id"]):
                await telegram_api(token, "sendMessage", {"chat_id": chat["id"], "text": "Only group administrators can use this moderation command."})
                return {"ok": True}
            if target.get("is_bot"):
                return {"ok": True}
            if action == "ban":
                await telegram_api(token, "banChatMember", {"chat_id": chat["id"], "user_id": target["id"]})
            elif action == "mute":
                await telegram_api(token, "restrictChatMember", {"chat_id": chat["id"], "user_id": target["id"],
                    "permissions": {"can_send_messages": False, "can_send_audios": False, "can_send_documents": False,
                                    "can_send_photos": False, "can_send_videos": False, "can_send_video_notes": False,
                                    "can_send_voice_notes": False, "can_send_polls": False, "can_send_other_messages": False,
                                    "can_add_web_page_previews": False}})
            elif action == "unmute":
                await telegram_api(token, "restrictChatMember", {"chat_id": chat["id"], "user_id": target["id"],
                    "permissions": {"can_send_messages": True, "can_send_audios": True, "can_send_documents": True,
                                    "can_send_photos": True, "can_send_videos": True, "can_send_video_notes": True,
                                    "can_send_voice_notes": True, "can_send_polls": True, "can_send_other_messages": True,
                                    "can_add_web_page_previews": True}})
            await telegram_api(token, "sendMessage", {"chat_id": chat["id"],
                "text": command["response"] or (action.capitalize() + " action completed.")})
    except Exception as exc:
        log.warning("Webhook action failed for bot %s: %s", bot_id, type(exc).__name__)
    return {"ok": True}

@app.get("/health")
async def health():
    return {"status": "ok", "service": APP_NAME, "storage": "json"}

@app.get("/robots.txt")
async def robots():
    return PlainTextResponse("User-agent: *\nDisallow: /\n")
