import tempfile
import unittest
from pathlib import Path

import app


class BotForgeTests(unittest.TestCase):
    def test_password_hash(self):
        saved = app.password_hash("correct horse battery staple")
        self.assertTrue(app.password_matches("correct horse battery staple", saved))
        self.assertFalse(app.password_matches("wrong password", saved))

    def test_parse_buttons(self):
        buttons = app.parse_buttons("Website | https://example.com\nDocs | https://docs.example.com")
        self.assertEqual(len(buttons), 2)
        self.assertEqual(buttons[0]["text"], "Website")

    def test_rejects_invalid_button(self):
        with self.assertRaises(ValueError):
            app.parse_buttons("Bad | http://example.com")

    def test_json_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            original = app.DATA_PATH
            try:
                app.DATA_PATH = Path(folder) / "data.json"
                app.init_storage()
                app.update_store(lambda data: data["users"].append({"id": 1, "email": "test@example.com"}))
                saved = app.read_store()
                self.assertEqual(saved["users"][0]["email"], "test@example.com")
                self.assertTrue(app.DATA_PATH.exists())
                self.assertFalse(Path(str(app.DATA_PATH) + ".tmp").exists())
            finally:
                app.DATA_PATH = original

    def test_rejects_private_api_hosts(self):
        for url in ("http://example.com", "https://127.0.0.1", "https://localhost"):
            with self.assertRaises(ValueError):
                app.validate_public_https_url(url)


if __name__ == "__main__":
    unittest.main()
