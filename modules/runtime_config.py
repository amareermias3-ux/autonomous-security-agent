import os


def metasploit_rpc_password(config):
    password = os.environ.get("ASA_MSF_RPC_PASSWORD")
    if password is None:
        password = config.get("metasploit", {}).get("rpc_pass", "")
    if not password or password == "changeme" or password.startswith("change_this"):
        raise ValueError("Set ASA_MSF_RPC_PASSWORD before using Metasploit RPC.")
    return password
