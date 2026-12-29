import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules.security_guards import is_authorized_target, load_hardened_config


class SecurityGuardsTests(unittest.TestCase):
    def test_env_overrides_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "settings.yaml"
            cfg_path.write_text(
                "metasploit:\n  rpc_pass: changeme\n"
                "burp:\n  api_key: placeholder\n"
                "monitor:\n  telegram:\n    bot_token: tok\n    chat_id: cid\n",
                encoding="utf-8",
            )
            with patch.dict(
                os.environ,
                {
                    "MSF_RPC_PASS": "env-msf-pass",
                    "BURP_API_KEY": "env-burp-key",
                    "TELEGRAM_BOT_TOKEN": "env-tg-token",
                    "TELEGRAM_CHAT_ID": "env-tg-chat",
                },
                clear=False,
            ):
                cfg = load_hardened_config(str(cfg_path))
            self.assertEqual(cfg["metasploit"]["rpc_pass"], "env-msf-pass")
            self.assertEqual(cfg["burp"]["api_key"], "env-burp-key")
            self.assertEqual(cfg["monitor"]["telegram"]["bot_token"], "env-tg-token")
            self.assertEqual(cfg["monitor"]["telegram"]["chat_id"], "env-tg-chat")

    def test_authorized_and_unauthorized_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "settings.yaml"
            cfg_path.write_text(
                "target:\n  authorized_ips:\n    - 127.0.0.1/32\n    - 192.168.8.0/24\n",
                encoding="utf-8",
            )
            ok_in, _ = is_authorized_target("192.168.8.15", str(cfg_path))
            ok_out, reason_out = is_authorized_target("8.8.8.8", str(cfg_path))
            ok_empty, _ = is_authorized_target("", str(cfg_path))
            self.assertTrue(ok_in)
            self.assertFalse(ok_out)
            self.assertIn("outside authorized_ips", reason_out)
            self.assertFalse(ok_empty)


if __name__ == "__main__":
    unittest.main()
