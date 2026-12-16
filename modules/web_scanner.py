import json
import os
import shutil
import subprocess


def run_nuclei(target_url):
    """Runs Nuclei against target_url if installed and parses JSON output."""
    print(f"[*] Running Web Vulnerability Scan (nuclei) on {target_url}...")

    if not shutil.which("nuclei"):
        return {
            "skipped": True,
            "reason": "nuclei binary not found in PATH",
            "vulnerabilities": [],
            "count": 0,
        }

    os.makedirs("logs", exist_ok=True)
    out_file = "logs/nuclei_output.json"
    if os.path.exists(out_file):
        os.remove(out_file)

    cmd = [
        "nuclei",
        "-u",
        target_url,
        "-jsonl",
        "-o",
        out_file,
        "-silent",
    ]

    vulnerabilities = []
    try:
        subprocess.run(cmd, timeout=180, check=False)
        if os.path.exists(out_file):
            with open(out_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                        info = item.get("info", {})
                        vulnerabilities.append({
                            "name": info.get("name", item.get("template-id", "Unknown")),
                            "severity": info.get("severity", "unknown"),
                            "matched_at": item.get("matched-at", target_url),
                        })
                    except json.JSONDecodeError:
                        continue
            os.remove(out_file)

        return {
            "vulnerabilities": vulnerabilities,
            "count": len(vulnerabilities),
        }
    except subprocess.TimeoutExpired:
        return {
            "error": "Nuclei scan timed out",
            "vulnerabilities": vulnerabilities,
            "count": len(vulnerabilities),
        }
    except Exception as e:
        return {
            "error": str(e),
            "vulnerabilities": [],
            "count": 0,
        }


def run_directory_fuzzing(target_url):
    """Uses ffuf to find hidden directories (e.g., /admin, /backup)."""
    print(f"[*] Running Directory Fuzzing (ffuf) on {target_url}...")

    if not shutil.which("ffuf"):
        return {
            "skipped": True,
            "reason": "ffuf binary not found in PATH",
            "findings": [],
            "count": 0,
        }

    wordlist = "/usr/share/wordlists/dirb/common.txt"
    if not os.path.exists(wordlist):
        return {"error": "Wordlist not found. Please install dirb.", "findings": [], "count": 0}

    os.makedirs("logs", exist_ok=True)
    out_file = "logs/ffuf_output.json"
    if os.path.exists(out_file):
        os.remove(out_file)

    cmd = [
        "ffuf",
        "-u",
        f"{target_url}/FUZZ",
        "-w",
        wordlist,
        "-mc",
        "200,301,302,403",
        "-o",
        out_file,
        "-of",
        "json",
        "-s",
    ]

    try:
        subprocess.run(cmd, timeout=120, check=False)
        findings = []
        if os.path.exists(out_file):
            with open(out_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                for res in data.get("results", []):
                    findings.append({
                        "path": res.get("input", {}).get("FUZZ", ""),
                        "status": res.get("status", 0),
                        "length": res.get("length", 0),
                    })
            os.remove(out_file)
        return {"findings": findings, "count": len(findings)}
    except Exception as e:
        return {"error": str(e), "findings": [], "count": 0}
