import os
from modules.security_guards import append_audit_log
from modules.threat_intel import wrap_untrusted_intel

def _sandbox_exec_enabled() -> bool:
    return os.environ.get('ASA_ALLOW_SANDBOX_EXEC', '').strip().lower() in ('1', 'true', 'yes')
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

    dynamic_module_aliases = {}
    callable_aliases = {}
    blocked_roots = tuple(
        prefix.split(".")[0] for prefix in BLOCKED_ATTR_PREFIXES if prefix
    )

    def _extract_module_arg(call_node):
        if call_node.args:
            arg0 = call_node.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                return arg0.value
        for kw in call_node.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return kw.value.value
        return None

    def _is_blocked_module(mod_name):
        if not mod_name:
            return False
        root = mod_name.split(".")[0]
        return (
            mod_name in blocked_from_targets
            or root in blocked_roots
            or any(mod_name.startswith(prefix) for prefix in BLOCKED_ATTR_PREFIXES)
        )

    def _resolve_getattr_target(call_node):
        if not isinstance(call_node.func, ast.Name) or call_node.func.id != "getattr":
            return None
        if len(call_node.args) < 2:
            return None
        obj_node, attr_node = call_node.args[0], call_node.args[1]
        if not (isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str)):
            return None
        attr_name = attr_node.value
        if isinstance(obj_node, ast.Name):
            if obj_node.id in dynamic_module_aliases:
                return f"{dynamic_module_aliases[obj_node.id]}.{attr_name}"
            root = module_aliases.get(obj_node.id, obj_node.id)
            return f"{root}.{attr_name}"
        if isinstance(obj_node, ast.Attribute):
            resolved_obj = _resolve_attr(obj_node)
            return f"{resolved_obj}.{attr_name}"
        return None

    def _resolve_builtins_subscript(sub_node):
        if not isinstance(sub_node, ast.Subscript):
            return None
        if not (isinstance(sub_node.slice, ast.Constant) and isinstance(sub_node.slice.value, str)):
            return None
        key = sub_node.slice.value
        if isinstance(sub_node.value, ast.Name) and sub_node.value.id == "__builtins__":
            return key
        if (
            isinstance(sub_node.value, ast.Call)
            and isinstance(sub_node.value.func, ast.Name)
            and sub_node.value.func.id in {"globals", "locals"}
            and not sub_node.value.args
        ):
            return key
        return None

    def _resolve_vars_subscript(sub_node):
        if not isinstance(sub_node, ast.Subscript):
            return None
        if not (isinstance(sub_node.slice, ast.Constant) and isinstance(sub_node.slice.value, str)):
            return None
        attr_name = sub_node.slice.value
        base = sub_node.value
        if (
            isinstance(base, ast.Call)
            and isinstance(base.func, ast.Name)
            and base.func.id == "vars"
            and len(base.args) == 1
        ):
            obj_node = base.args[0]
            if isinstance(obj_node, ast.Name):
                if obj_node.id in dynamic_module_aliases:
                    return f"{dynamic_module_aliases[obj_node.id]}.{attr_name}"
                root = module_aliases.get(obj_node.id, obj_node.id)
                return f"{root}.{attr_name}"
            if isinstance(obj_node, ast.Attribute):
                return f"{_resolve_attr(obj_node)}.{attr_name}"
        if (
            isinstance(base, ast.Subscript)
            and isinstance(base.value, ast.Call)
            and isinstance(base.value.func, ast.Name)
            and base.value.func.id in {"globals", "locals"}
            and not base.value.args
            and isinstance(base.slice, ast.Constant)
            and base.slice.value == "__builtins__"
        ):
            return attr_name
        return None

    def _check_loader_call(call_node):
        if not isinstance(call_node.func, ast.Attribute):
            return None
        root = _resolve_attr(call_node.func)
        if root.startswith("__loader__."):
            mod_name = _extract_module_arg(call_node)
            if _is_blocked_module(mod_name):
                return mod_name
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            call_target = None
            if isinstance(call.func, ast.Attribute):
                call_target = _resolve_attr(call.func)
            elif isinstance(call.func, ast.Name):
                call_target = from_aliases.get(call.func.id, call.func.id)
            if call_target == "importlib.import_module":
                mod_name = _extract_module_arg(call)
                if _is_blocked_module(mod_name):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            dynamic_module_aliases[target.id] = mod_name
                    return False, f"Blocked importlib.import_module: {mod_name}"
            loader_mod = _check_loader_call(call)
            if loader_mod:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        dynamic_module_aliases[target.id] = loader_mod
                return False, f"Blocked __loader__ module load: {loader_mod}"
            getattr_target = _resolve_getattr_target(call)
            if getattr_target and (
                getattr_target.startswith(BLOCKED_ATTR_PREFIXES)
                or _is_blocked_module(getattr_target)
            ):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        callable_aliases[target.id] = getattr_target
                return False, f"Blocked getattr call: {getattr_target}"
            builtin_key = _resolve_builtins_subscript(call.func)
            if builtin_key and builtin_key in BLOCKED_CALLS:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        callable_aliases[target.id] = builtin_key
                return False, f"Blocked __builtins__/globals/locals call: {builtin_key}"
            vars_target = _resolve_vars_subscript(call.func)
            if vars_target and (
                vars_target in BLOCKED_CALLS
                or vars_target.startswith(BLOCKED_ATTR_PREFIXES)
                or _is_blocked_module(vars_target)
            ):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        callable_aliases[target.id] = vars_target
                return False, f"Blocked vars/globals/locals call: {vars_target}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            loader_mod = _check_loader_call(node)
            if loader_mod:
                return False, f"Blocked __loader__ module load: {loader_mod}"

            getattr_target = _resolve_getattr_target(node)
            if getattr_target and (
                getattr_target.startswith(BLOCKED_ATTR_PREFIXES)
                or _is_blocked_module(getattr_target)
            ):
                return False, f"Blocked getattr call: {getattr_target}"

            builtin_key = _resolve_builtins_subscript(node.func)
            if builtin_key and builtin_key in BLOCKED_CALLS:
                return False, f"Blocked __builtins__/globals/locals call: {builtin_key}"

            vars_target = _resolve_vars_subscript(node.func)
            if vars_target and (
                vars_target in BLOCKED_CALLS
                or vars_target.startswith(BLOCKED_ATTR_PREFIXES)
                or _is_blocked_module(vars_target)
            ):
                return False, f"Blocked vars/globals/locals call: {vars_target}"

            if isinstance(node.func, ast.Name):
                alias_target = callable_aliases.get(node.func.id)
                if alias_target in BLOCKED_CALLS or (
                    alias_target and alias_target.startswith(BLOCKED_ATTR_PREFIXES)
                ):
                    return False, f"Blocked aliased call: {alias_target}"
                resolved_name = from_aliases.get(node.func.id, node.func.id)
                if node.func.id in BLOCKED_CALLS or resolved_name in blocked_from_targets:
                    return False, f"Blocked call: {resolved_name}"
                if resolved_name.startswith(BLOCKED_ATTR_PREFIXES):
                    return False, f"Blocked call: {resolved_name}"
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id in dynamic_module_aliases:
                    bound_mod = dynamic_module_aliases[node.func.value.id]
                    full_name = f"{bound_mod}.{node.func.attr}"
                    if full_name.startswith(BLOCKED_ATTR_PREFIXES) or _is_blocked_module(bound_mod):
                        return False, f"Blocked attribute call: {full_name}"
                full_name = _resolve_attr(node.func)
                if full_name == "importlib.import_module":
                    mod_name = _extract_module_arg(node)
                    if _is_blocked_module(mod_name):
                        return False, f"Blocked importlib.import_module: {mod_name}"
                if full_name.startswith(BLOCKED_ATTR_PREFIXES):
                    return False, f"Blocked attribute call: {full_name}"
    return True, "OK"

def generate_and_run_custom_test(target_ip, service_name, port, config_path="config/settings.yaml"):
    """Asks the LLM to generate a non-destructive Python check, validates syntax, and runs it."""
    print(f"[*] AI is writing a custom check script for {service_name} on port {port}...")

    historical_context = rag_memory.query_relevant_threats(
        f"{service_name} port {port} exposure", n_results=2
    )
    raw_ctx = "\n".join(historical_context) if historical_context else "No prior context."
    context_str = wrap_untrusted_intel(raw_ctx)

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

    if not _sandbox_exec_enabled():
        append_audit_log('ai_hacker', 'script_exec', f'{target_ip}:{port}', False, 'Sandbox execution disabled (dry-run)')
        return {
            'port': port,
            'service': service_name,
            'script_path': script_path,
            'safety_status': 'DRY_RUN',
            'output': 'Dry-run only: set ASA_ALLOW_SANDBOX_EXEC=1 to execute generated check script.',
        }
    append_audit_log('ai_hacker', 'script_exec', f'{target_ip}:{port}', True, 'Sandbox execution enabled')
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
