# BotForge — Multi-user Telegram Bot Builder

BotForge lets multiple users connect Telegram bots they own and configure commands from a web dashboard. Each account's bot tokens and command definitions are isolated.

## Current features

- Account registration and login.
- Connect a bot using its BotFather token; the token is verified with Telegram `getMe`.
- Encrypt bot tokens at rest with Fernet.
- Register a separate Telegram webhook for each connected bot.
- Create/update/delete text commands and optional HTTPS inline buttons.
- Configure `ban`, `mute`, and `unmute` commands. These require a group, a reply to the target user's message, the command sender to be a group administrator, and the bot to have the required group admin permissions.
- Health endpoint at `/health`.

## Important limitations in this first release

- This is an MVP, not a finished commercial SaaS. It does not yet include email verification, password reset, billing, API-action blocks, media upload, audit logs, or automated backups.
- Do not expose the service publicly until HTTPS, persistent database storage, strong secrets, backups, and operational monitoring are configured.
- Do not use a free ephemeral filesystem for production SQLite data. Attach a persistent disk or migrate to PostgreSQL before real users depend on it.
- API integrations and arbitrary user-defined code are intentionally not enabled. Never execute Python or shell code supplied by dashboard users.
- Bot owners must only connect bots they own. Telegram bot tokens are credentials; keep them private and rotate a token immediately if it is exposed.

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

Set environment variables before starting. `PUBLIC_BASE_URL` must be a publicly reachable HTTPS URL for Telegram webhooks. For local development, use an HTTPS tunnel and set its URL as `PUBLIC_BASE_URL`.

```bash
uvicorn app:app --reload --port 8000
```

Open `http://127.0.0.1:8000` to register. Then connect a bot token from @BotFather. Telegram will send updates to the configured webhook.

## Deploy on Render

1. Push this repository to GitHub.
2. In Render, create a new Blueprint instance from the repository and review `render.yaml`.
3. Set `PUBLIC_BASE_URL` to the final HTTPS service URL.
4. Generate a Fernet key using the command above and set it as `FERNET_KEY`. Save it securely; losing it makes stored bot tokens unrecoverable.
5. Ensure a persistent disk is attached and set `DATABASE_PATH` to a path on that disk, or migrate the database to managed PostgreSQL. Do not rely on an ephemeral free filesystem for production data.
6. Deploy and test `/health`, account registration, bot connection, and a test command.

## Security notes

- Passwords are stored as salted scrypt hashes.
- Bot tokens are encrypted at rest. They are never rendered back into the dashboard.
- Webhook requests are checked against Telegram's per-bot secret-token header.
- Database queries are parameterized and each dashboard operation checks bot ownership.
- Moderation commands check the invoking user's group-admin status and require a replied-to target.
- Use HTTPS only. Set a strong `SESSION_SECRET` and keep `FERNET_KEY` outside source control.
- Add rate limiting, email verification, CSRF testing, security review, persistent storage, backups, and monitoring before production launch.
