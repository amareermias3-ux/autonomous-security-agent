import paramiko
import yaml
import time
import os
from core import llm
from modules.security_guards import append_audit_log, is_authorized_target

# አደገኛ ትዕዛዞች ዝርዝር
FORBIDDEN_COMMANDS = [
    "iptables -j drop", "rm -rf /", "shutdown", "reboot", "mkfs", 
    "ssh-keygen", "~/.ssh/", "authorized_keys"
]

def is_command_safe(command):
    """Checks if the AI generated command is safe to run."""
    cmd_lower = command.lower()
    for forbidden in FORBIDDEN_COMMANDS:
        if forbidden in cmd_lower:
            return False, f"Blocked dangerous command pattern: {forbidden}"
    return True, "Safe"

def execute_ssh_command(host, username, password, command):
    """Executes a bash command on a remote server via SSH."""
    try:
        ssh = paramiko.SSHClient()
        allowed, reason = is_authorized_target(host)
        if not allowed:
            append_audit_log('auto_fix', 'ssh_exec', host, False, reason)
            return False, '', f'Blocked SSH target: {reason}'
        ssh.load_system_host_keys()
        strict = os.environ.get('ASA_SSH_STRICT_HOST_KEYS', 'true').lower() != 'false'
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy() if strict else paramiko.WarningPolicy())
        ssh.connect(host, username=username, password=password, timeout=10)
        
        # sudo ፓስወርድ ችግር መፍታት
        if "sudo " in command:
            command = command.replace("sudo ", f"echo '{password}' | sudo -S ")
            
        stdin, stdout, stderr = ssh.exec_command(command)
        output = stdout.read().decode('utf-8')
        error = stderr.read().decode('utf-8')
        ssh.close()
        
        return True, output, error
    except Exception as e:
        return False, "", str(e)

def generate_fix_command(target_ip, vulnerability_info):
    """Asks AI to write a fix script (Does not execute yet)."""
    print(f"[*] AI is writing a fix for {target_ip}...")
    
    prompt = f"""
    You are an expert Linux System Administrator. 
    Based on this vulnerability: {vulnerability_info}
    Write a SINGLE safe Linux bash command to secure the server.
    
    CRITICAL RULES:
    1. Do not include markdown, just the raw bash command.
    2. Do NOT use 'sudo'.
    3. NEVER modify client-side SSH keys.
    4. NEVER use 'iptables -j DROP'.
    5. Use correct UFW syntax (e.g., `ufw allow 22/tcp` or `ufw deny 23`).
    6. Example: `systemctl stop telnet` or `apt-get update && apt-get upgrade -y`.
    
    Output ONLY the command.
    """    
    fix_command = llm.query(prompt).strip().replace("```bash", "").replace("```", "").strip()
    return fix_command
