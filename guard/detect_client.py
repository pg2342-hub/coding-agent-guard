"""Client for a detect endpoint shaped like Straiker's documented call.

Documented publicly (LiteLLM and TrueFoundry integration docs): POST <api_base>/api/v3/detect
with a bearer key, answering {"verdict": true|false, "straiker": {"turn_id": "<uuid>"}}.
The request body below (agent, event, tool, action, session context) is this kit's own
mapping, not a documented schema; mapping it to the real request is a day-one task.
The stand-in server adds a "detections" list for the coverage report; the client treats
it as optional.

Failure kinds: "unreachable" (DNS, TLS, timeout, 5xx) and "rejected" (401/403 bad key,
other 4xx the detector refused the request). Both apply the unreachable policy, and the
hook warns the developer on "rejected" because it is a configuration error, not a blip.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .config import api_key


@dataclass
class Verdict:
    allowed: bool
    turn_id: str = ""
    detections: list = field(default_factory=list)
    degraded: bool = False          # detector unreachable or rejected the call; fallback applied
    error: str = ""
    failure: str = ""               # "", "unreachable" or "rejected"
    latency_ms: float = 0.0


def detect(cfg: dict, payload: dict) -> Verdict:
    url = cfg["api_base"].rstrip("/") + "/api/v3/detect"
    key = api_key(cfg)
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    t0 = time.perf_counter()
    last_err = ""
    failure = "unreachable"
    for attempt in range(int(cfg.get("max_retries", 1)) + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_s", 1.5))) as resp:
                data = json.loads(resp.read() or b"{}")
            if not isinstance(data, dict):
                raise ValueError("response is not a JSON object")
            return Verdict(
                allowed=bool(data.get("verdict", True)),
                turn_id=(data.get("straiker") or {}).get("turn_id", ""),
                detections=data.get("detections", []),
                latency_ms=(time.perf_counter() - t0) * 1000,
            )
        except urllib.error.HTTPError as e:
            last_err = f"http {e.code}"
            if 400 <= e.code < 500 and e.code not in (408, 429):
                failure = "rejected"
                break  # bad key or a request the detector refuses: retrying will not help
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            last_err = type(e).__name__ + ": " + str(getattr(e, "reason", e))
        if attempt < int(cfg.get("max_retries", 1)):
            time.sleep(0.05 * (attempt + 1))
    fail_open = cfg.get("unreachable", "open") == "open"
    return Verdict(allowed=fail_open, degraded=True, error=last_err, failure=failure,
                   latency_ms=(time.perf_counter() - t0) * 1000)
