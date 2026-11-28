import subprocess
import os
from core import llm
from modules import rag_memory

def generate_and_run_custom_test(target_ip, service_name, port, config_path="config/settings.yaml"):
    """Asks the LLM to write a custom python script to test a specific service."""
    print(f"[*] AI is writing a custom script to test {service_name} on port {port}...")
    
    # --- NEW: Ask the Vector DB for relevant historical threats ---
    historical_context = rag_memory.query_relevant_threats(f"{service_name} port {port} exploit", n_results=2)
    context_str = "\n".join(historical_context) if historical_context else "No previous context found."
    
    # ለ AI የሚሰጥ ትእዛዝ (Prompt)
    prompt = f"""
    You are an elite offensive security AI. Write a very short Python script to test if a {service_name} service on {target_ip}:{port} is vulnerable.
    
    Here is some recent historical threat intelligence that might be relevant:
    {context_str}
    
    Use ONLY the standard Python 'socket' or 'requests' library.
    
    CRITICAL RULES:
    1. The script must NOT perform destructive actions.
    2. It should check for common misconfigurations (e.g., default credentials, open directories, or bad headers).
    3. Print "VULNERABLE: <reason>" if it finds a flaw. Otherwise, print "SECURE".
    4. Return ONLY raw Python code. DO NOT wrap it in markdown ```python ... ```.
    """
    
    script_code = llm.query(prompt, config_path).strip()
    
    # ማርክዳውን (Markdown) ምልክቶች ካሉ አጽዳ
    script_code = script_code.replace("```python", "").replace("```", "").strip()

    # ኮዱን በ logs/ ፎልደር ውስጥ አስቀምጥ
    os.makedirs("logs/ai_scripts", exist_ok=True)
    script_path = f"logs/ai_scripts/ai_test_{port}_{service_name}.py"
    with open(script_path, "w") as f:
        f.write(script_code)
        
    print(f"[✓] AI generated a custom script: {script_path}")
    
    # የ AI ኮዱን ሮጥ
    try:
        result = subprocess.run(
            ["python", script_path], 
            capture_output=True, 
            text=True, 
            timeout=15
        )
        output = (result.stdout or "") + (result.stderr or "")
        output = output.strip() or "Script executed with no output."
        
        return {
            "port": port,
            "service": service_name,
            "script_path": script_path,
            "output": output
        }
    except subprocess.TimeoutExpired:
        return {"port": port, "service": service_name, "script_path": script_path, "output": "Script timed out."}
    except Exception as e:
        return {"port": port, "service": service_name, "script_path": script_path, "output": f"Execution error: {str(e)}"}
