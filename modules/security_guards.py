import ipaddress
import os
import socket
from pathlib import Path
import yaml


def load_hardened_config(config_path="config/settings.yaml"):
    path = Path(config_path)
    cfg = {}
    if path.exists():
        with path.open("r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}

    msf = cfg.setdefault("metasploit", {})
    if os.getenv("MSF_RPC_PASS"):
        msf["rpc_pass"] = os.environ["MSF_RPC_PASS"]

    burp = cfg.setdefault("burp", {})
    if os.getenv("BURP_API_KEY"):
        burp["api_key"] = os.environ["BURP_API_KEY"]

    monitor = cfg.setdefault("monitor", {})
    telegram = monitor.setdefault("telegram", {})
    if os.getenv("TELEGRAM_BOT_TOKEN"):
        telegram["bot_token"] = os.environ["TELEGRAM_BOT_TOKEN"]
    if os.getenv("TELEGRAM_CHAT_ID"):
        telegram["chat_id"] = os.environ["TELEGRAM_CHAT_ID"]

    return cfg


def get_authorized_networks(config_path="config/settings.yaml"):
    cfg = load_hardened_config(config_path)
    raw_entries = cfg.get("target", {}).get("authorized_ips", [])
    networks = []
    for entry in raw_entries:
        try:
            networks.append(ipaddress.ip_network(str(entry), strict=False))
        except ValueError:
            continue
    return networks


def is_authorized_target(target, config_path="config/settings.yaml"):
    if not target:
        return False, "Empty target"

    networks = get_authorized_networks(config_path)
    if not networks:
        return False, "No authorized_ips configured"

    host = str(target).strip()
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]

    candidates = []
    try:
        candidates.append(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                ip_str = info[4][0].split("%", 1)[0]
                candidates.append(ipaddress.ip_address(ip_str))
        except socket.gaierror:
            return False, f"Unable to resolve target: {host}"

    for ip_obj in candidates:
        if not any(ip_obj in net for net in networks):
            return False, f"Target {ip_obj} outside authorized_ips"

    return True, "Authorized"


def append_audit_log(actor, action, target, allowed, reason="", log_path="logs/security_audit.jsonl"):
    import json
    from datetime import datetime, timezone

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": str(actor),
        "action": str(action),
        "target": str(target),
        "allowed": bool(allowed),
        "reason": str(reason),
    }
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record
