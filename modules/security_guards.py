import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml


def load_hardened_config(config_path="config/settings.yaml"):
    path = Path(config_path)
    if path.exists():
        with path.open("r", encoding="utf-8") as config_file:
            config = yaml.safe_load(config_file) or {}
    else:
        config = {}
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a mapping.")

    metasploit = config.setdefault("metasploit", {})
    if not isinstance(metasploit, dict):
        raise ValueError("Metasploit configuration must be a mapping.")
    rpc_password = os.getenv("ASA_MSF_RPC_PASSWORD") or os.getenv("MSF_RPC_PASS")
    if rpc_password:
        metasploit["rpc_pass"] = rpc_password

    burp = config.setdefault("burp", {})
    if os.getenv("BURP_API_KEY"):
        burp["api_key"] = os.environ["BURP_API_KEY"]

    monitor = config.setdefault("monitor", {})
    telegram = monitor.setdefault("telegram", {})
    if os.getenv("TELEGRAM_BOT_TOKEN"):
        telegram["bot_token"] = os.environ["TELEGRAM_BOT_TOKEN"]
    if os.getenv("TELEGRAM_CHAT_ID"):
        telegram["chat_id"] = os.environ["TELEGRAM_CHAT_ID"]

    return config


def resolve_authorized_target(target, config_path="config/settings.yaml"):
    """Return a scope-approved IP/CIDR, pinning hostnames to an approved IP."""
    try:
        config = load_hardened_config(config_path)
        target_settings = config.get("target") or {}
        if not isinstance(target_settings, dict):
            return None, "Target settings must be a mapping."
        configured_networks = target_settings.get("authorized_ips") or []
        if not isinstance(configured_networks, list):
            return None, "Authorized target networks must be configured as a list."
        networks = [
            ipaddress.ip_network(value, strict=False)
            for value in configured_networks
        ]
    except (OSError, TypeError, ValueError, yaml.YAMLError) as exc:
        return None, f"Could not load authorized target scope: {exc}"

    if not networks:
        return None, "No authorized target networks are configured."
    if not isinstance(target, str):
        return None, "Target must be a non-empty IP, CIDR, or hostname."

    host = target.strip()
    if "://" in host:
        host = urlparse(host).hostname or ""
    if not host or any(character.isspace() for character in host):
        return None, "Target must be a non-empty IP, CIDR, or hostname."

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            network = None

        if network is not None:
            if any(
                network.version == allowed.version and network.subnet_of(allowed)
                for allowed in networks
            ):
                return str(network), None
            return None, "Target network is outside the authorized scope."

        try:
            addresses = {
                ipaddress.ip_address(item[4][0].split("%", 1)[0])
                for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            }
        except (OSError, ValueError) as exc:
            return None, f"Could not resolve target: {exc}"
        if not addresses:
            return None, "Target did not resolve to an IP address."
        if not all(
            any(
                address.version == allowed.version and address in allowed
                for allowed in networks
            )
            for address in addresses
        ):
            return None, "Resolved target is outside the authorized scope."
        return str(sorted(addresses, key=lambda item: (item.version, int(item)))[0]), None

    if any(
        address.version == allowed.version and address in allowed
        for allowed in networks
    ):
        return str(address), None
    return None, "Target IP is outside authorized_ips scope."


def get_authorized_networks(config_path="config/settings.yaml"):
    config = load_hardened_config(config_path)
    configured_networks = config.get("target", {}).get("authorized_ips", [])
    networks = []
    for entry in configured_networks:
        try:
            networks.append(ipaddress.ip_network(str(entry), strict=False))
        except ValueError:
            continue
    return networks


def is_authorized_target(target, config_path="config/settings.yaml"):
    _, reason = resolve_authorized_target(target, config_path)
    if reason:
        return False, reason
    return True, "Authorized"


def append_audit_log(
    actor, action, target, allowed, reason="", log_path="logs/security_audit.jsonl"
):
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
    with path.open("a", encoding="utf-8") as audit_file:
        audit_file.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record
