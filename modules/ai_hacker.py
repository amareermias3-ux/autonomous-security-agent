import os
import py_compile
import subprocess
from core import llm
import ast

BLOCKED_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "input",
    "breakpoint",
}
BLOCKED_ATTR_PREFIXES = (
    "os.system",
    "os.popen",
    "os.spawn",
    "os.exec",
    "subprocess.",
    "shutil.rmtree",
    "pty.spawn",
)


def _check_script_safety(code: str):
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return False, f"AST parse error: {exc}"

    module_aliases = {}
    from_aliases = {}
    blocked_from_targets = set(BLOCKED_ATTR_PREFIXES)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                module_aliases[bound] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                bound = alias.asname or alias.name
                full_target = f"{node.module}.{alias.name}"
                from_aliases[bound] = full_target

    def _resolve_attr(attr_node):
        parts = []
        cur = attr_node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if (
            isinstance(cur, ast.Subscript)
            and isinstance(cur.value, ast.Attribute)
            and cur.value.attr == "modules"
            and isinstance(cur.value.value, ast.Name)
            and module_aliases.get(cur.value.value.id, cur.value.value.id) == "sys"
        ):
            mod_name = None
            if isinstance(cur.slice, ast.Constant) and isinstance(cur.slice.value, str):
                mod_name = cur.slice.value
            if mod_name:
                parts.append(mod_name)
                return ".".join(reversed(parts))
            return "sys.modules." + ".".join(reversed(parts))
        if isinstance(cur, ast.Name):
            root = module_aliases.get(cur.id, cur.id)
            parts.append(root)
            return ".".join(reversed(parts))
        return ".".join(reversed(parts))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                resolved_name = from_aliases.get(node.func.id, node.func.id)
                if node.func.id in BLOCKED_CALLS or resolved_name in blocked_from_targets:
                    return False, f"Blocked call: {resolved_name}"
                if resolved_name.startswith(BLOCKED_ATTR_PREFIXES):
                    return False, f"Blocked call: {resolved_name}"
            elif isinstance(node.func, ast.Attribute):
                full_name = _resolve_attr(node.func)
                if full_name.startswith(BLOCKED_ATTR_PREFIXES):
                    return False, f"Blocked attribute call: {full_name}"
    return True, "OK"

def generate_and_run_custom_test(target_ip, service_name, port, config_path="config/settings.yaml"):
    """Asks the LLM to generate a non-destructive Python check, validates syntax, and runs it."""
    print(f"[*] AI is writing a custom check script for {service_name} on port {port}...")

    historical_context = rag_memory.query_relevant_threats(
        f"{service_name} port {port} exposure", n_results=2
    )
    context_str = "\n".join(historical_context) if historical_context else "No prior context."

    prompt = f"""You are a defensive security engineer.
Write a short, safe, non-destructive Python 3 script to check banner/service response on {target_ip}:{port} ({service_name}).

Rules:
1. Read-only / non-destructive checks only (short socket timeout like 3s).
2. Do NOT mark a normal TCP connection alone as VULNERABLE.
3. If a clear banner or misconfiguration indicator is observed, print "FINDING: <detail>"; otherwise print "NO_ISSUE".
4. Output ONLY valid Python code with no markdown fences.

Context:
{context_str}
"""

    script_code = llm.query(prompt, config_path).strip()
    script_code = script_code.replace("```python", "").replace("```", "").strip()

    # Strip stray markdown bold headers or non-code preamble lines before Python code
    cleaned_lines = []
    code_started = False
    for line in script_code.splitlines():
        s = line.strip()
        if not code_started:
            if s.startswith("**") and s.endswith("**"):
                continue
            if s.startswith(("import ", "from ", "def ", "class ", "#")):
                code_started = True
                cleaned_lines.append(line)
        else:
            cleaned_lines.append(line)

    if cleaned_lines:
        script_code = "\n".join(cleaned_lines).strip()

    os.makedirs("logs/ai_scripts", exist_ok=True)
    safe_svc = "".join(c if c.isalnum() or c in ("_", "-") else "_" for c in str(service_name))
    script_path = f"logs/ai_scripts/ai_test_{port}_{safe_svc}.py"

    with open(script_path, "w", encoding="utf-8") as f:
        f.write(script_code)

    print(f"[✓] AI generated a custom script: {script_path}")

    # Validate syntax before executing
    try:
        py_compile.compile(script_path, doraise=True)
    except py_compile.PyCompileError as e:
        return {
            "port": port,
            "service": service_name,
            "script_path": script_path,
            "output": f"Syntax validation failed (skipped execution): {e}",
        }

    safe, reason = _check_script_safety(script_code)
    if not safe:
        return {
            "port": port,
            "service": service_name,
            "script_path": script_path,
            "safety_status": "BLOCKED",
            "safety_reason": reason,
            "output": f"Static safety check blocked execution ({reason}).",
        }

    try:
        result = subprocess.run(
            ["python3", script_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
        output = output or "Script executed with no output."
        return {
            "port": port,
            "service": service_name,
            "script_path": script_path,
            "safety_status": "PASS",
            "safety_reason": reason,
            "output": output,
        }
    except subprocess.TimeoutExpired:
        return {
            "port": port,
            "service": service_name,
            "script_path": script_path,
            "output": "Script timed out.",
        }
    except Exception as e:
        return {
            "port": port,
            "service": service_name,
            "script_path": script_path,
            "output": f"Execution error: {e}",
        }
