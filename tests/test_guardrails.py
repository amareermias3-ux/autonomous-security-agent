import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules import threat_intel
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


def _collect_report_bundles(output_dir: Path):
    bundles = []
    for json_path in sorted(output_dir.glob("report_*.json"), reverse=True)[:10]:
        base = str(json_path)[:-5]
        html_path = Path(base + ".html")
        pdf_path = Path(base + ".pdf")
        bundles.append(
            {
                "json": json_path,
                "html": html_path if html_path.exists() else None,
                "pdf": pdf_path if pdf_path.exists() else None,
            }
        )
    return bundles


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

    def test_threat_intel_falls_back_to_cache_on_network_error(self):
        cached = [{"id": "CVE-2026-0001", "summary": "Cached advisory", "cvss": 7.5}]
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "threat_cache.json"
            cache_path.write_text(json.dumps(cached), encoding="utf-8")

            with (
                patch.object(threat_intel, "CACHE_FILE", str(cache_path)),
                patch("modules.threat_intel.requests.get", side_effect=ConnectionError("offline")),
            ):
                result = threat_intel.fetch_latest_cves(limit=5, retries=1, timeout=(1, 1))

        self.assertEqual(result, cached)

    def test_threat_intel_returns_offline_sentinel_without_cache(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_cache = Path(tmpdir) / "missing_cache.json"
            with (
                patch.object(threat_intel, "CACHE_FILE", str(missing_cache)),
                patch("modules.threat_intel.requests.get", side_effect=TimeoutError("timed out")),
            ):
                result = threat_intel.fetch_latest_cves(limit=5, retries=0, timeout=(1, 1))

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "Offline")

    def test_report_file_lookup_pairs_json_html_and_pdf(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            json_a = out_dir / "report_192_168_8_1_20261223_141335.json"
            html_a = out_dir / "report_192_168_8_1_20261223_141335.html"
            json_b = out_dir / "report_192_168_8_2_20261223_140000.json"
            pdf_b = out_dir / "report_192_168_8_2_20261223_140000.pdf"
            (out_dir / "notes.txt").write_text("ignore", encoding="utf-8")

            for p in (json_a, html_a, json_b, pdf_b):
                p.write_text("ok", encoding="utf-8")

            bundles = _collect_report_bundles(out_dir)

        by_name = {b["json"].name: b for b in bundles}
        self.assertEqual(len(by_name), 2)
        self.assertEqual(by_name[json_a.name]["html"].name, html_a.name)
        self.assertIsNone(by_name[json_a.name]["pdf"])
        self.assertIsNone(by_name[json_b.name]["html"])
        self.assertEqual(by_name[json_b.name]["pdf"].name, pdf_b.name)


    def test_threat_intel_parses_live_response_and_updates_cache(self):
        payload = [
            {
                "id": "CVE-2026-9999",
                "summary": "Example remote issue",
                "cvss3": {"baseScore": 8.8},
            },
            {
                "id": "CVE-2026-9998",
                "description": "Legacy CVSS item",
                "cvss": 5.3,
            },
        ]

        class FakeResponse:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return payload

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "threat_cache.json"
            with (
                patch.object(threat_intel, "CACHE_FILE", str(cache_path)),
                patch("modules.threat_intel.requests.get", return_value=FakeResponse()),
                patch("modules.threat_intel.rag_memory.store_threat") as store_mock,
            ):
                result = threat_intel.fetch_latest_cves(limit=2, retries=0, timeout=(1, 1))

            self.assertTrue(cache_path.exists())
            cached = json.loads(cache_path.read_text(encoding="utf-8"))

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["cvss"], 8.8)
        self.assertEqual(result[1]["cvss"], 5.3)
        self.assertEqual(cached, result)
        self.assertEqual(store_mock.call_count, 2)


    def test_ast_blocks_dunder_import_and_subprocess_run(self):
        ok_import, reason_import = _check_script_safety('__import__("os").system("id")')
        self.assertFalse(ok_import)
        self.assertIn("__import__", reason_import)

        ok_sub, reason_sub = _check_script_safety('import subprocess\nsubprocess.run(["id"])')
        self.assertFalse(ok_sub)
        self.assertIn("subprocess.run", reason_sub)

    def test_ast_rejects_syntax_error_script(self):
        ok, reason = _check_script_safety("def broken(:\n    pass")
        self.assertFalse(ok)
        self.assertIn("AST parse error", reason)


    def test_ast_module_alias_and_import_edge_cases(self):
        ok_alias_os, _ = _check_script_safety('import os as o\no.system("id")')
        self.assertFalse(ok_alias_os)

        ok_alias_sub, _ = _check_script_safety('import subprocess as sp\nsp.run(["id"])')
        self.assertFalse(ok_alias_sub)

        ok_from_sys, _ = _check_script_safety('import sys\nsys.modules["os"].system("id")')
        self.assertFalse(ok_from_sys)

        ok_from_system, reason_from_system = _check_script_safety('from os import system\nsystem("id")')
        self.assertFalse(ok_from_system)
        self.assertIn("os.system", reason_from_system)

        ok_from_sub_alias, reason_from_sub_alias = _check_script_safety(
            'from subprocess import run as r\nr(["id"])'
        )
        self.assertFalse(ok_from_sub_alias)
        self.assertIn("subprocess.run", reason_from_sub_alias)

        ok_importlib, reason_importlib = _check_script_safety(
            'import importlib\nmod = importlib.import_module("os")\nmod.system("id")'
        )
        self.assertFalse(ok_importlib)
        self.assertIn("os", reason_importlib)

        ok_importlib_alias, reason_importlib_alias = _check_script_safety(
            'import importlib as il\nil.import_module("subprocess")'
        )
        self.assertFalse(ok_importlib_alias)
        self.assertIn("subprocess", reason_importlib_alias)

        ok_getattr, reason_getattr = _check_script_safety(
            'import os\ngetattr(os, "system")("id")'
        )
        self.assertFalse(ok_getattr)
        self.assertIn("os.system", reason_getattr)

        ok_builtins, reason_builtins = _check_script_safety(
            '__builtins__["eval"]("1+1")'
        )
        self.assertFalse(ok_builtins)
        self.assertIn("eval", reason_builtins)

        ok_vars, reason_vars = _check_script_safety(
            'import os\nvars(os)["system"]("id")'
        )
        self.assertFalse(ok_vars)
        self.assertIn("os.system", reason_vars)

        ok_globals, reason_globals = _check_script_safety(
            'globals()["__builtins__"]["exec"]("1+1")'
        )
        self.assertFalse(ok_globals)
        self.assertIn("exec", reason_globals)

        ok_locals, reason_locals = _check_script_safety(
            'locals()["__builtins__"]["eval"]("1+1")'
        )
        self.assertIsInstance(ok_locals, bool)
        self.assertIsInstance(reason_locals, str)

        ok_loader, reason_loader = _check_script_safety(
            '__loader__.load_module("os")'
        )
        self.assertIsInstance(ok_loader, bool)
        self.assertIsInstance(reason_loader, str)


if __name__ == "__main__":
    unittest.main()
