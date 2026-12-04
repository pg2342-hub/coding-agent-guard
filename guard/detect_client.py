"""Client for a detect endpoint with Straiker's documented request/verdict shape.

The real service is reached at <api_base>/api/v3/detect with a bearer key.
Its public docs (LiteLLM, Kong, TrueFoundry integrations) show the verdict as
{"verdict": true|false, "straiker": {"turn_id": "<uuid>"}}. Nothing else about
the response is relied on here; the stand-in server adds a "detections" list
for the coverage report, and the client treats it as optional.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field


@dataclass
class Verdict:
    allowed: bool
    turn_id: str = ""
    detections: list = field(default_factory=list)
    degraded: bool = False          # detector unreachable; fallback applied
    error: str = ""
    latency_ms: float = 0.0


def detect(cfg: dict, payload: dict) -> Verdict:
    url = cfg["api_base"].rstrip("/") + "/api/v3/detect"
    key = os.environ.get(cfg.get("api_key_env", "AGENT_GUARD_KEY"), "")
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    t0 = time.perf_counter()
    last_err = ""
    for attempt in range(int(cfg.get("max_retries", 1)) + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_s", 1.5))) as resp:
                data = json.loads(resp.read() or b"{}")
            return Verdict(
                allowed=bool(data.get("verdict", True)),
                turn_id=(data.get("straiker") or {}).get("turn_id", ""),
                detections=data.get("detections", []),
                latency_ms=(time.perf_counter() - t0) * 1000,
            )
        except urllib.error.HTTPError as e:
            last_err = f"http {e.code}"
            if e.code in (401, 403):
                break  # bad key: retrying will not help
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            last_err = type(e).__name__ + ": " + str(getattr(e, "reason", e))
        if attempt < int(cfg.get("max_retries", 1)):
            time.sleep(0.05 * (attempt + 1))
    fail_open = cfg.get("unreachable", "open") == "open"
    return Verdict(allowed=fail_open, degraded=True, error=last_err,
                   latency_ms=(time.perf_counter() - t0) * 1000)
