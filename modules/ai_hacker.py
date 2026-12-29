import socket

from modules.security_guards import append_audit_log, resolve_authorized_target


def generate_and_run_custom_test(
    target_ip, service_name, port, config_path="config/settings.yaml"
):
    """Run a fixed, read-only TCP check without executing model-generated code."""
    target, error = resolve_authorized_target(target_ip, config_path)
    if error:
        append_audit_log("ai_hacker", "service_check", target_ip, False, error)
        return {"safety_status": "BLOCKED", "output": f"Blocked target: {error}"}

    try:
        port = int(port)
    except (TypeError, ValueError):
        return {"safety_status": "BLOCKED", "output": "Invalid port"}

    if not 1 <= port <= 65535:
        return {"safety_status": "BLOCKED", "output": "Invalid port"}

    try:
        with socket.create_connection((target, port), timeout=3) as connection:
            connection.settimeout(3)
            try:
                banner = connection.recv(1024).decode("utf-8", errors="replace").strip()
            except socket.timeout:
                banner = ""
    except OSError as exc:
        detail = f"Connection failed: {exc}"
        append_audit_log("ai_hacker", "service_check", target, False, detail)
        return {"safety_status": "NOT_EXECUTED", "output": detail}

    detail = banner or f"TCP connection established to {service_name} on port {port}"
    append_audit_log("ai_hacker", "service_check", target, True, detail)
    return {"safety_status": "NOT_EXECUTED", "output": detail}
