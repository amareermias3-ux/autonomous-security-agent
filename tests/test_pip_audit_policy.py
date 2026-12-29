import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from scripts.run_pip_audit import active_exceptions


class PipAuditPolicyTests(unittest.TestCase):
    def _write_allowlist(self, directory, entries):
        path = Path(directory) / "allowlist.json"
        path.write_text(json.dumps({"exceptions": entries}), encoding="utf-8")
        return path

    def _entry(self, **overrides):
        entry = {
            "advisory_id": "PYSEC-2026-311",
            "package": "chromadb",
            "version": "1.5.9",
            "expires_on": "2027-03-29",
            "issue": "https://github.com/example/repo/issues/3",
            "rationale": "Temporary exception for upstream patch tracking.",
        }
        entry.update(overrides)
        return entry

    def test_only_exact_installed_version_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = self._write_allowlist(tmpdir, [self._entry()])
            with patch("scripts.run_pip_audit.metadata.version", return_value="1.5.9"):
                active = active_exceptions(path, today=date(2026, 12, 29))

        self.assertEqual([entry["advisory_id"] for entry in active], ["PYSEC-2026-311"])

        with tempfile.TemporaryDirectory() as tmpdir:
            path = self._write_allowlist(tmpdir, [self._entry()])
            with patch("scripts.run_pip_audit.metadata.version", return_value="1.6.0"):
                active = active_exceptions(path, today=date(2026, 12, 29))

        self.assertEqual(active, [])

    def test_expired_allowlist_entry_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = self._write_allowlist(
                tmpdir, [self._entry(expires_on="2026-12-28")]
            )
            with self.assertRaisesRegex(ValueError, "expired"):
                active_exceptions(path, today=date(2026, 12, 29))

    def test_duplicate_advisories_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = self._write_allowlist(
                tmpdir, [self._entry(), self._entry(package="other-package")]
            )
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                active_exceptions(path, today=date(2026, 12, 29))


if __name__ == "__main__":
    unittest.main()
