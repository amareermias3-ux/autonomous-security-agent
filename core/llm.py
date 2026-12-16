import requests
import yaml


def query(prompt, config_path="config/settings.yaml", max_tokens=256, timeout=180):
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    provider = cfg["llm"]["provider"]
    model = cfg["llm"]["model"]
    base_url = cfg["llm"]["base_url"].rstrip("/")

    if provider == "ollama":
        try:
            resp = requests.post(
                f"{base_url}/api/generate",
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "keep_alive": "10m",
                    "options": {
                        "num_predict": max_tokens,
                        "temperature": 0.3,
                    },
                },
                timeout=timeout,
            )
            if resp.status_code == 200:
                text = resp.json().get("response", "").strip()
                return text or "[LLM returned an empty response.]"
            return f"[LLM error: HTTP {resp.status_code}]"
        except requests.exceptions.ConnectionError:
            return "[LLM not available - is Ollama running?]"
        except requests.exceptions.Timeout:
            return "[LLM error: Request timed out]"
        except Exception as e:
            return f"[LLM error: {e}]"
    return "[Unknown LLM provider]"
