"""Guard configuration. One JSON file, pushed by MDM next to the agent's managed settings.

When the managed file exists at the OS path below, it is the only source: environment
variables cannot override it, so a developer (or a repo's settings "env" block) cannot
set AGENT_GUARD_POSTURE=monitor or point the hook at another detector. Without a managed
file (a developer machine, a test rig) $AGENT_GUARD_CONFIG and AGENT_GUARD_* overrides apply.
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
    # Preferred on managed laptops: a root-owned file holding the key. When set, the env var is ignored.
    "api_key_file": "",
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


class ConfigError(Exception):
    pass


def managed_path() -> str:
    return DEFAULT_PATHS.get(platform.system(), "")


def load() -> dict:
    cfg = dict(DEFAULTS)
    managed = managed_path()
    is_managed = bool(managed) and os.path.exists(managed)
    path = managed if is_managed else os.environ.get("AGENT_GUARD_CONFIG", "")
    if path and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("top level is not an object")
        except (OSError, ValueError) as e:
            raise ConfigError(f"cannot read {path}: {e}") from e
        cfg.update(data)
    cfg["managed"] = is_managed
    if not is_managed:
        for key in ("posture", "api_base", "kill_url", "kill_file", "log_path", "unreachable"):
            env = os.environ.get("AGENT_GUARD_" + key.upper())
            if env:
                cfg[key] = env
    if not cfg["log_path"]:
        cfg["log_path"] = os.path.join(os.path.expanduser("~"), ".agent-guard", "events.jsonl")
    if not cfg["state_dir"]:
        cfg["state_dir"] = os.path.join(os.path.expanduser("~"), ".agent-guard", "sessions")
    return cfg


def api_key(cfg: dict) -> str:
    if cfg.get("api_key_file"):
        try:
            with open(cfg["api_key_file"], encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""
    return os.environ.get(cfg.get("api_key_env", "AGENT_GUARD_KEY"), "")
