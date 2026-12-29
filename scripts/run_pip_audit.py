import json
import re
import subprocess
import sys
from datetime import date
from importlib import metadata
from pathlib import Path


ALLOWLIST_PATH = (
    Path(__file__).resolve().parent.parent / "security" / "pip-audit-allowlist.json"
)
ADVISORY_ID = re.compile(r"[A-Z][A-Z0-9-]{2,63}\Z")
PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
REQUIRED_FIELDS = {
    "advisory_id",
    "package",
    "version",
    "expires_on",
    "issue",
    "rationale",
}


def active_exceptions(path=ALLOWLIST_PATH, today=None):
    today = today or date.today()
    with path.open(encoding="utf-8") as allowlist_file:
        data = json.load(allowlist_file)

    entries = data.get("exceptions") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Allowlist must contain an exceptions list.")

    active = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != REQUIRED_FIELDS:
            raise ValueError("Each allowlist entry must contain the required fields only.")
        advisory_id = entry["advisory_id"]
        package = entry["package"]
        version = entry["version"]
        if not isinstance(advisory_id, str) or not ADVISORY_ID.fullmatch(advisory_id):
            raise ValueError("Invalid advisory ID in allowlist.")
        if not isinstance(package, str) or not PACKAGE_NAME.fullmatch(package):
            raise ValueError("Invalid package name in allowlist.")
        if not all(
            isinstance(entry[field], str) and entry[field].strip()
            for field in ("version", "issue", "rationale")
        ):
            raise ValueError(f"Allowlist entry {advisory_id} has empty metadata.")
        try:
            expires_on = date.fromisoformat(entry["expires_on"])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid expiry date for {advisory_id}.") from exc
        if expires_on <= today:
            raise ValueError(f"Allowlist entry {advisory_id} expired on {expires_on}.")
        if advisory_id in seen:
            raise ValueError(f"Duplicate advisory ID in allowlist: {advisory_id}.")
        seen.add(advisory_id)

        try:
            installed_version = metadata.version(package)
        except metadata.PackageNotFoundError:
            continue
        if installed_version == version:
            active.append(entry)

    return active


def main():
    try:
        exceptions = active_exceptions()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Invalid pip-audit allowlist: {exc}", file=sys.stderr)
        return 2

    ignore_args = []
    for entry in exceptions:
        print(
            "TEMPORARY pip-audit exception: "
            f"{entry['package']}=={entry['version']} {entry['advisory_id']} "
            f"expires {entry['expires_on']} ({entry['issue']})",
            file=sys.stderr,
        )
        ignore_args.extend(["--ignore-vuln", entry["advisory_id"]])

    return subprocess.run(
        [sys.executable, "-m", "pip_audit", "--strict", *ignore_args],
        check=False,
    ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
