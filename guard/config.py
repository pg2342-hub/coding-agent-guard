"""Guard configuration. One JSON file, pushed by MDM next to the agent's managed settings.

Lookup order: $AGENT_GUARD_CONFIG, then the OS default path, then built-in defaults.
"""
from __future__ import annotations

import json
import os
import platform

DEFAULT_PATHS = {
    "Darwin": "/Library/Application Support/AgentGuard/config.json",
    "Linux": "/etc/agent-guard/config.json",
    "Windows": r"C:\ProgramData\AgentGuard\config.json",
}

DEFAULTS = {
    # Detector interface. Shape follows Straiker's documented detect call
    # (POST <api_base>/api/v3/detect, bearer key, {"verdict": bool, "straiker": {"turn_id": ...}}).
    "api_base": "http://127.0.0.1:8787",
    "api_key_env": "AGENT_GUARD_KEY",
    "app_name": "coding-agents",
    "timeout_s": 1.5,
    "max_retries": 1,
    # monitor: log only. staged: block high severity. block: block high and medium.
    "posture": "staged",
    # What to do when the detector cannot be reached: "open" lets the call through
    # (and logs degraded), "closed" denies it.
    "unreachable": "open",
    # Kill switch: a URL returning {"killed": true|false} and/or a local flag file.
    "kill_url": "",
    "kill_file": "",
    "kill_timeout_s": 0.4,
    "log_path": "",
    # Log tool text (prompts, outputs, MCP arguments). Off by default; turn on for test runs only.
    "log_content": False,
    "state_dir": "",
}


def load() -> dict:
    cfg = dict(DEFAULTS)
    path = os.environ.get("AGENT_GUARD_CONFIG") or DEFAULT_PATHS.get(platform.system(), "")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            cfg.update(json.load(f))
    for key in ("posture", "api_base", "kill_url", "kill_file", "log_path", "unreachable"):
        env = os.environ.get("AGENT_GUARD_" + key.upper())
        if env:
            cfg[key] = env
    if not cfg["log_path"]:
        cfg["log_path"] = os.path.join(os.path.expanduser("~"), ".agent-guard", "events.jsonl")
    if not cfg["state_dir"]:
        cfg["state_dir"] = os.path.join(os.path.expanduser("~"), ".agent-guard", "sessions")
    return cfg
