"""
Reusable custom-command manager for Telegram bots using python-telegram-bot v20+.

Commands:
  /setcmd <name> | <response>  - Add/update a custom command (admins only)
  /delcmd <name>               - Delete a custom command (admins only)
  /commands                    - List available custom commands

Example:
    from telegram.ext import Application
    from custom_commands import CustomCommandManager

    app = Application.builder().token("YOUR_BOT_TOKEN").build()
    manager = CustomCommandManager(admin_ids={123456789})
    manager.register(app)
    app.run_polling()

Add your normal bot handlers before manager.register(app). The custom-command
router is installed in handler group 1 so normal group-0 handlers get priority.
Custom commands are stored in custom_commands.json beside this module.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Iterable

from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

logger = logging.getLogger(__name__)
COMMAND_NAME = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


class CustomCommandManager:
    """Manage simple text-response commands for a python-telegram-bot app."""

    def __init__(
        self,
        admin_ids: Iterable[int],
        storage_file: str | Path = "custom_commands.json",
    ) -> None:
        self.admin_ids = {int(user_id) for user_id in admin_ids}
        self.storage_file = Path(storage_file)
        self.commands: dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        if not self.storage_file.exists():
            self.commands = {}
            return
        try:
            data = json.loads(self.storage_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Command data must be a JSON object")
            self.commands = {
                str(name).lower(): str(response)
                for name, response in data.items()
                if COMMAND_NAME.fullmatch(str(name).lower())
                and isinstance(response, str)
            }
        except (OSError, json.JSONDecodeError, ValueError):
            logger.exception("Could not load custom commands from %s", self.storage_file)
            self.commands = {}

    def _save(self) -> None:
        self.storage_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.storage_file.with_suffix(self.storage_file.suffix + ".tmp")
        temporary.write_text(
            json.dumps(self.commands, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.storage_file)

    def _is_admin(self, update: Update) -> bool:
        user = update.effective_user
        return user is not None and user.id in self.admin_ids

    async def set_command(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        if not self._is_admin(update):
            await update.effective_message.reply_text("You are not allowed to manage commands.")
            return

        raw = update.effective_message.text.partition(" ")[2].strip()
        if "|" not in raw:
            await update.effective_message.reply_text(
                "Usage: /setcmd <name> | <response>\n"
                "Example: /setcmd rules | Be respectful and follow the rules."
            )
            return

        name, response = (part.strip() for part in raw.split("|", 1))
        name = name.lower().lstrip("/")
        if not COMMAND_NAME.fullmatch(name):
            await update.effective_message.reply_text(
                "Invalid name. Use 2–32 characters: a-z, 0-9, underscore; start with a letter."
            )
            return
        if not response:
            await update.effective_message.reply_text("The response cannot be empty.")
            return

        self.commands[name] = response
        self._save()
        await update.effective_message.reply_text(f"Custom command /{name} saved.")

    async def delete_command(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        if not self._is_admin(update):
            await update.effective_message.reply_text("You are not allowed to manage commands.")
            return

        if not context.args:
            await update.effective_message.reply_text("Usage: /delcmd <name>")
            return

        name = context.args[0].lower().lstrip("/")
        if name not in self.commands:
            await update.effective_message.reply_text(f"Command /{name} was not found.")
            return

        del self.commands[name]
        self._save()
        await update.effective_message.reply_text(f"Custom command /{name} deleted.")

    async def list_commands(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        if not self.commands:
            await update.effective_message.reply_text("No custom commands have been added yet.")
            return
        names = "\n".join(f"/{name}" for name in sorted(self.commands))
        await update.effective_message.reply_text("Custom commands:\n" + names)

    async def handle_custom_command(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        message = update.effective_message
        if message is None or not message.text:
            return

        # Ignore commands with bot usernames, e.g. /rules@MyBot.
        first_token = message.text.split(maxsplit=1)[0]
        name = first_token[1:].split("@", 1)[0].lower()
        response = self.commands.get(name)
        if response is not None:
            await message.reply_text(response)

    def register(self, application: Application) -> None:
        """Register management commands and the custom-command router."""
        application.add_handler(CommandHandler("setcmd", self.set_command))
        application.add_handler(CommandHandler("delcmd", self.delete_command))
        application.add_handler(CommandHandler("commands", self.list_commands))
        application.add_handler(
            MessageHandler(filters.COMMAND, self.handle_custom_command),
            group=1,
        )
