import re
import shlex
import socket

import paramiko
from core import llm
from modules.security_guards import (
    append_audit_log,
    resolve_authorized_target,
)


_SERVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\Z")
_PORT_SPEC = re.compile(r"([0-9]{1,5})(?:/(tcp|udp))?\Z")


def is_command_safe(command):
    """Allow only narrowly structured remediation commands."""
    if not isinstance(command, str) or len(command) > 256:
        return False, "Command must be a short string."
    try:
        parts = shlex.split(command, posix=True)
    except ValueError:
        return False, "Command has invalid quoting."

    if parts and parts[0] == "sudo":
        parts = parts[1:]
    if len(parts) == 3 and parts[0] == "systemctl":
        if parts[1] in {"stop", "disable"} and _SERVICE_NAME.fullmatch(parts[2]):
            return True, "Safe"
    if len(parts) == 3 and parts[:2] == ["ufw", "deny"]:
        match = _PORT_SPEC.fullmatch(parts[2])
        if match and 1 <= int(match.group(1)) <= 65535:
            return True, "Safe"
    return False, "Command is not in the remediation allowlist."


def execute_ssh_command(host, username, password, command):
    """Execute an allowlisted remediation on a scope-authorized SSH host."""
    safe, reason = is_command_safe(command)
    if not safe:
        append_audit_log("auto_fix", "ssh_exec", host, False, reason)
        return False, "", reason

    resolved_host, error = resolve_authorized_target(host)
    if error:
        append_audit_log("auto_fix", "ssh_exec", host, False, error)
        return False, "", f"Blocked SSH target: {error}"

    parts = shlex.split(command, posix=True)
    needs_sudo = parts[0] == "sudo"
    if needs_sudo:
        parts = parts[1:]

    sock = None
    ssh = paramiko.SSHClient()
    try:
        sock = socket.create_connection((resolved_host, 22), timeout=10)
        ssh.load_system_host_keys()
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
        ssh.connect(
            hostname=host,
            sock=sock,
            username=username,
            password=password,
            timeout=10,
        )

        remote_command = shlex.join(parts)
        if needs_sudo:
            remote_command = f"sudo -S -p '' {remote_command}"
        # Paramiko invokes a remote shell; the allowlist and quoting constrain its input.
        stdin, stdout, stderr = ssh.exec_command(remote_command)  # nosec B601
        if needs_sudo:
            stdin.write(password + "\n")
            stdin.flush()
        output = stdout.read().decode("utf-8", errors="replace")
        error = stderr.read().decode("utf-8", errors="replace")
        exit_code = stdout.channel.recv_exit_status()
        success = exit_code == 0
        append_audit_log(
            "auto_fix",
            "ssh_exec",
            resolved_host,
            success,
            error or f"exit status {exit_code}",
        )
        return success, output, error if error else ("" if success else f"Command exited with {exit_code}")
    except (OSError, paramiko.SSHException, socket.error) as exc:
        append_audit_log("auto_fix", "ssh_exec", resolved_host, False, str(exc))
        return False, "", str(exc)
    finally:
        ssh.close()
        if sock is not None:
            sock.close()


def generate_fix_command(target_ip, vulnerability_info):
    """Ask the model for a remediation suggestion; execution remains allowlisted."""
    print(f"[*] AI is writing a fix for {target_ip}...")

    prompt = f"""
    You are an expert Linux System Administrator.
    Based on this vulnerability: {vulnerability_info}
    Write one remediation command from this allowlist only:
    - systemctl stop SERVICE
    - systemctl disable SERVICE
    - ufw deny PORT[/tcp|/udp]
    Do not use sudo, shell operators, pipes, or additional commands.
    Output ONLY the command.
    """
    fix_command = llm.query(prompt).strip().replace("```bash", "").replace("```", "").strip()
    return fix_command
