import ast
import ipaddress
import unittest

from modules.ai_hacker import _check_script_safety


def _valid_target(target: str) -> bool:
    t = target.strip()
    if not t:
        return False
    try:
        net = ipaddress.ip_network(t, strict=False)
        if net.version == 4 and net.prefixlen < 24:
            return False
        return True
    except ValueError:
        return "." in t and " " not in t


class GuardrailTests(unittest.TestCase):
    def test_ast_blocks_dangerous_calls(self):
        ok, _ = _check_script_safety('import os; os.system("id")')
        self.assertFalse(ok)
        ok2, _ = _check_script_safety('eval("1+1")')
        self.assertFalse(ok2)

    def test_ast_allows_safe_socket_check(self):
        ok, reason = _check_script_safety("import socket\nprint('NO_ISSUE')")
        self.assertTrue(ok, reason)

    def test_target_validation_guardrail(self):
        self.assertTrue(_valid_target("192.168.8.1"))
        self.assertTrue(_valid_target("192.168.8.0/24"))
        self.assertFalse(_valid_target("10.0.0.0/16"))
        self.assertTrue(_valid_target("example.internal"))


if __name__ == "__main__":
    unittest.main()
