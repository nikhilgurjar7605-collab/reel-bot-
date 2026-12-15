# BotForge — Multi-user Telegram Bot Builder

BotForge lets multiple users connect Telegram bots they own and configure commands from a web dashboard. Each account's bot tokens and command definitions are isolated.

## Current features

- Account registration and login.
- Connect a bot using its BotFather token; the token is verified with Telegram `getMe`.
- Store all accounts, bots and command configurations in `data.json`.
- Encrypt bot tokens at rest with Fernet before writing them to JSON.
- Atomic JSON writes using a temporary file and replace.
- Register a separate Telegram webhook for each connected bot.
- Create/update/delete text commands and optional HTTPS inline buttons.
- Configure `ban`, `mute`, and `unmute` commands with group-admin checks.
- Health endpoint at `/health`.

## JSON storage notes

The application creates `data.json` automatically on first startup. Its structure contains `users`, `bots`, `commands`, and ID counters. Passwords are stored as salted scrypt hashes; bot tokens are encrypted and are not stored as plaintext.

**Important:** JSON storage is intended for development or a small, single-instance deployment. Do not run multiple application workers or multiple service instances against the same JSON file. The in-process lock does not coordinate writes across processes. For a public multi-user production service, use a persistent disk and backups; for larger traffic or multiple instances, migrate to a database.

A free hosting filesystem may be erased during restart or redeploy. If deploying on Render, use persistent storage mounted to the service and set `DATA_PATH` to a file on that mount. Keep the encryption key backed up separately.

## Run locally

Requires Python 3.11+.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Generate secrets:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Set environment variables before starting. `PUBLIC_BASE_URL` must be a publicly reachable HTTPS URL for Telegram webhooks.

```bash
uvicorn app:app --reload --port 8000
```

Open `http://127.0.0.1:8000` to register and connect a bot from @BotFather.

## Deploy on Render

1. Create a Blueprint instance from this repository and review `render.yaml`.
2. Set `PUBLIC_BASE_URL` to the final HTTPS service URL.
3. Generate and set `FERNET_KEY`. Back it up securely; losing it makes saved bot tokens unrecoverable.
4. Set `DATA_PATH` to `/var/data/data.json` after attaching a persistent disk mounted at `/var/data`.
5. Do not use the free ephemeral filesystem for user data. Keep one application instance and one worker when using JSON storage.
6. Test registration, bot connection, command replies and persistence after a restart.

## Security notes

- Passwords use salted scrypt hashes.
- Bot tokens are encrypted at rest and never rendered back into the dashboard.
- Webhook requests are checked against Telegram's per-bot secret-token header.
- Dashboard operations check bot ownership.
- Moderation commands check the invoking user's group-admin status and require a replied-to target.
- Keep `SESSION_SECRET` and `FERNET_KEY` outside source control.
- Add rate limiting, email verification, password reset, audit logs, backups and security review before public launch.
- API integrations and arbitrary user-defined code are not enabled. Never execute Python or shell code supplied by dashboard users.
