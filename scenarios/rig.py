"""Write the guard config for a test run.

When a managed config exists (the record workflow installs one at the OS path, as MDM
would), the hook ignores $AGENT_GUARD_CONFIG, so the run's config has to go into the
managed file itself. CI only: that path is root-owned, so this uses sudo.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
from guard.config import managed_path  # noqa: E402


def install_config(cfg: dict, fallback_path: str, env: dict) -> dict:
    """Write cfg where the hook will read it; return the env to run the hook with."""
    env = dict(env)
    managed = managed_path()
    if managed and os.path.exists(managed):
        subprocess.run(["sudo", "tee", managed], input=json.dumps(cfg), text=True, check=True, capture_output=True)
        env.pop("AGENT_GUARD_CONFIG", None)
    else:
        with open(fallback_path, "w") as f:
            json.dump(cfg, f)
        env["AGENT_GUARD_CONFIG"] = fallback_path
    return env
