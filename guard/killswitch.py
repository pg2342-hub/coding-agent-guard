"""Kill switch: one control that stops every agent at its next hook call.

It cannot stop a command that is already running: the session ends at the next
hook call (the after-hook of that command, or the next tool call), whichever comes first.

Checked on every hook call. A flag file (pushed or touched by MDM / an admin
script) and/or a URL the security team controls. If the URL cannot be reached
the switch is treated as off, so a network blip never freezes developers;
the check result is logged either way.
"""
from __future__ import annotations

import json
import os
import urllib.request


def is_killed(cfg: dict) -> tuple[bool, str]:
    flag = cfg.get("kill_file")
    if flag and os.path.exists(flag):
        try:
            with open(flag, encoding="utf-8") as f:
                reason = f.read().strip()[:200]
        except OSError:
            reason = ""
        return True, reason or "kill switch flag present"
    url = cfg.get("kill_url")
    if url:
        try:
            with urllib.request.urlopen(url, timeout=float(cfg.get("kill_timeout_s", 0.4))) as r:
                data = json.loads(r.read() or b"{}")
            killed = data.get("killed")
            if killed is True or (isinstance(killed, str) and killed.strip().lower() == "true"):
                return True, str(data.get("reason") or "kill switch on")
        except Exception:  # noqa: BLE001 - unreachable switch must never block work
            return False, "kill_url unreachable"
    return False, ""
