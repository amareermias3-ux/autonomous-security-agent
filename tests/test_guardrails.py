import ipaddress
import json
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules import threat_intel
from core import reporter
from modules import auto_fix, user_manager
from modules.ai_hacker import generate_and_run_custom_test
from modules.security_guards import resolve_authorized_target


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


    def test_authorized_target_resolution_rejects_out_of_scope_dns(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "settings.yaml"
            config_path.write_text(
                "target:\n  authorized_ips:\n    - 192.168.8.0/24\n",
                encoding="utf-8",
            )
            addr = lambda ip: (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
            with patch("modules.security_guards.socket.getaddrinfo", return_value=[addr("192.168.8.12")]):
                resolved, error = resolve_authorized_target("scan.example", str(config_path))
            self.assertIsNone(error)
            self.assertEqual(resolved, "192.168.8.12")

            with patch(
                "modules.security_guards.socket.getaddrinfo",
                return_value=[addr("192.168.8.12"), addr("203.0.113.8")],
            ):
                resolved, error = resolve_authorized_target("scan.example", str(config_path))
            self.assertIsNone(resolved)
            self.assertIn("outside", error)

            resolved, error = resolve_authorized_target("192.168.9.4", str(config_path))
            self.assertIsNone(resolved)
            self.assertIn("outside", error)

    def test_report_listing_only_returns_owned_reports(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            report_a = Path(reporter.generate({}, "192.168.8.1", tmpdir, owner="alice"))
            report_b = Path(reporter.generate({}, "192.168.8.2", tmpdir, owner="bob"))
            legacy = Path(tmpdir) / "report_legacy.json"
            legacy.write_text('{"target":"old"}', encoding="utf-8")

            reports = reporter.list_owned_reports(tmpdir, "alice")
            admin_reports = reporter.list_owned_reports(
                tmpdir, "admin", is_admin=True
            )

        self.assertEqual(reports, [str(report_a)])
        self.assertEqual(set(admin_reports), {str(report_a), str(report_b)})

    def test_ssh_remediation_command_allowlist(self):
        self.assertTrue(auto_fix.is_command_safe("systemctl stop sshd")[0])
        self.assertTrue(auto_fix.is_command_safe("ufw deny 22/tcp")[0])
        self.assertFalse(auto_fix.is_command_safe("systemctl stop sshd; id")[0])
        self.assertFalse(auto_fix.is_command_safe("bash -c 'id'")[0])
        self.assertFalse(auto_fix.is_command_safe("ufw allow 70000")[0])
        self.assertFalse(auto_fix.is_command_safe("echo test")[0])

    def test_ssh_requires_authorized_target_and_pinned_known_host(self):
        class FakeChannel:
            def recv_exit_status(self):
                return 0

        stdout = unittest.mock.Mock()
        stdout.read.return_value = b"done"
        stdout.channel = FakeChannel()
        stderr = unittest.mock.Mock()
        stderr.read.return_value = b""
        stdin = unittest.mock.Mock()
        connection = unittest.mock.Mock()
        ssh_client = unittest.mock.Mock()
        ssh_client.exec_command.return_value = (stdin, stdout, stderr)
        with (
            patch("modules.auto_fix.resolve_authorized_target", return_value=("192.168.8.12", None)),
            patch("modules.auto_fix.socket.create_connection", return_value=connection),
            patch("modules.auto_fix.paramiko.SSHClient", return_value=ssh_client),
            patch("modules.auto_fix.append_audit_log"),
        ):
            result = auto_fix.execute_ssh_command(
                "scan.example",
                "operator",
                "x'; id; echo '",
                "sudo systemctl stop sshd",
            )

        self.assertEqual(result, (True, "done", ""))
        ssh_client.exec_command.assert_called_once_with(
            "sudo -S -p '' systemctl stop sshd"
        )
        stdin.write.assert_called_once_with("x'; id; echo '\n")
        ssh_client.load_system_host_keys.assert_called_once_with()
        self.assertEqual(ssh_client.connect.call_args.kwargs["hostname"], "scan.example")
        self.assertIs(ssh_client.connect.call_args.kwargs["sock"], connection)
        self.assertIsInstance(
            ssh_client.set_missing_host_key_policy.call_args.args[0],
            auto_fix.paramiko.RejectPolicy,
        )

    def test_custom_check_uses_fixed_socket_probe_without_model_code(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "settings.yaml"
            config_path.write_text(
                "target:\n  authorized_ips:\n    - 192.168.8.0/24\n",
                encoding="utf-8",
            )
            connection = unittest.mock.MagicMock()
            connection.recv.return_value = b"SSH-2.0-test"
            connection.__enter__.return_value = connection
            with (
                patch("modules.ai_hacker.socket.create_connection", return_value=connection) as connect,
                patch("modules.ai_hacker.append_audit_log"),
            ):
                result = generate_and_run_custom_test(
                    "192.168.8.12", "ssh", 22, str(config_path)
                )

        self.assertEqual(result["safety_status"], "NOT_EXECUTED")
        self.assertIn("SSH-2.0-test", result["output"])
        connect.assert_called_once_with(("192.168.8.12", 22), timeout=3)

    def test_custom_check_blocks_unauthorized_target_before_connecting(self):
        with (
            patch(
                "modules.ai_hacker.resolve_authorized_target",
                return_value=(None, "outside authorized scope"),
            ),
            patch("modules.ai_hacker.socket.create_connection") as connect,
            patch("modules.ai_hacker.append_audit_log"),
        ):
            result = generate_and_run_custom_test("203.0.113.8", "ssh", 22)

        self.assertEqual(result["safety_status"], "BLOCKED")
        connect.assert_not_called()

    def test_admin_is_only_provisioned_from_environment(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "users.db"
            conn = sqlite3.connect(db_path)
            conn.execute(
                """CREATE TABLE users (
                   username TEXT PRIMARY KEY, password_hash TEXT, tier TEXT,
                   scans_used INTEGER, role TEXT DEFAULT 'user',
                   wallet_balance REAL DEFAULT 0.0)"""
            )
            conn.execute(
                "INSERT INTO users (username, password_hash, tier, scans_used, role) "
                "VALUES ('erscomas', 'legacy-hash', 'Pro', 0, 'admin')"
            )
            conn.commit()
            conn.close()
            with (
                patch.object(user_manager, "DB_FILE", str(db_path)),
                patch.dict(
                    "os.environ",
                    {
                        "ASA_ADMIN_USERNAME": "secure-admin",
                        "ASA_ADMIN_PASSWORD": "a-long-unique-password",
                    },
                ),
            ):
                user_manager.init_db()
                self.assertTrue(user_manager.authenticate_user("secure-admin", "a-long-unique-password"))
                self.assertIsNone(user_manager.get_user_info("erscomas"))


if __name__ == "__main__":
    unittest.main()
