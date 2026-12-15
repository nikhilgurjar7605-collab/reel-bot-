# BotForge — Universal Telegram Bot Builder

BotForge is a multi-user web platform: each account connects its own Telegram bot token from @BotFather and builds commands for that bot. Bot tokens are encrypted at rest and each bot receives its own webhook.

## Included in this version

- Account registration and login.
- Connect and verify a user's own bot with Telegram getMe.
- JSON file storage in data.json, with atomic replacement writes.
- Fernet encryption for connected bot tokens; scrypt password hashes.
- Independent per-bot webhooks authenticated with Telegram's secret-token header.
- No-code command builder: text, photo, video, document, multiple HTTPS inline buttons.
- Group actions: ban, mute, unmute, delete a replied-to message, and pin a replied-to message.
- HTTPS API actions using GET or POST with a JSON body; private/local network destinations are blocked.
- Recurring scheduled messages with a minimum five-minute interval.
- Dashboard, bot/command/job deletion, and health endpoint.

## Run locally

Python 3.11 or newer is recommended.

Install dependencies:

    pip install -r requirements.txt

Generate a Fernet encryption key:

    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

Generate a session secret:

    python -c "import secrets; print(secrets.token_urlsafe(48))"

Set these environment variables before launch:

- PUBLIC_BASE_URL: publicly reachable HTTPS URL of this service. Telegram webhooks cannot call localhost.
- SESSION_SECRET: long random session-signing secret.
- FERNET_KEY: generated Fernet key. Back it up securely; losing it makes stored bot tokens unrecoverable.
- DATA_PATH: path to the JSON data file. Defaults to data.json.
- COOKIE_SECURE: true in production HTTPS; set false only for local HTTP development.

Start the server:

    uvicorn app:app --host 0.0.0.0 --port 8000

Open the local address in a browser, register, then paste a bot token created with @BotFather. For local webhook testing, expose the server through an HTTPS tunnel and set PUBLIC_BASE_URL to that HTTPS address.

## Deploy

The Render blueprint is a starter configuration. Set PUBLIC_BASE_URL to the deployed HTTPS URL and FERNET_KEY to a generated key. For durable user data, attach persistent storage and set DATA_PATH to a file on its mount. Do not assume the free ephemeral filesystem preserves data across restarts or deploys.

Run exactly one application instance and one worker with JSON storage. The in-process lock protects writes within one process only; multiple instances/workers can overwrite one another. For a larger public service, move storage to a transactional database or implement a cross-process locking strategy.

## Command setup

- Text: enter a reply.
- Photo/video/document: enter a Telegram file_id or a public HTTPS media URL; optional caption supported.
- Buttons: add one per line in the form: Button label | https://example.com
- Moderation: the command sender must be a group administrator; use moderation commands as a reply to the target message. The bot itself must have the required admin rights.
- Delete/pin: use the command as a reply to the target message; the bot needs the relevant permission.
- API: configure an HTTPS endpoint and GET or POST JSON. Only public HTTPS destinations are allowed; redirects are disabled. Do not put private credentials or sensitive data into URLs or request bodies unless you understand the endpoint's security.
- Automation: enter a numeric chat ID and message; the bot must be a member of that chat.

## Production-readiness limitations

This is a functional MVP, not yet a hardened commercial SaaS. It does not yet include email verification, password reset, billing, user quotas, audit history, media uploads, API authentication-secret management, distributed scheduling, cross-process JSON locking, or a formal security audit. Add rate limits, backups, monitoring, abuse controls and persistent storage before inviting the public. Do not execute arbitrary Python, shell commands or user-supplied code.
