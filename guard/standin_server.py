"""Stand-in detect service with Straiker's documented interface.

POST /api/v3/detect, Authorization: Bearer <key>
-> 200 {"verdict": bool, "straiker": {"turn_id": "<uuid>"}, "detections": [...]}

"verdict" is false when any finding is high severity, mirroring a console where
only high-severity controls are set to block. "detections" is an extra field
this stand-in adds so the coverage report can say which rule fired.

Run:  python3 -m guard.standin_server --port 8787 --key <key>
"""
from __future__ import annotations

import argparse
import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .normalize import Action
from .policy import evaluate


def make_handler(key: str):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code: int, obj: dict):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/api/v3/detect":
                return self._send(404, {"error": "not found"})
            if key and self.headers.get("Authorization", "") != f"Bearer {key}":
                return self._send(401, {"error": "invalid key"})
            n = int(self.headers.get("Content-Length", "0") or 0)
            try:
                p = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad json"})
            a = p.get("action") or {}
            action = Action(agent=p.get("source", ""), event=p.get("event", ""), session_id=p.get("session_id", ""),
                            cwd=a.get("cwd", ""), tool=p.get("tool", ""), command=a.get("command", ""),
                            path=a.get("path", ""), url=a.get("url", ""), text=a.get("text", ""))
            ctx = p.get("context") or {}
            found = evaluate(action, session_tainted=bool(ctx.get("session_tainted")))
            dets = [f.__dict__ for f in found]
            self._send(200, {"verdict": not any(d["severity"] == "high" for d in dets),
                             "straiker": {"turn_id": str(uuid.uuid4())}, "detections": dets})
    return H


def serve(port: int, key: str) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(key))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--key", default="")
    args = ap.parse_args()
    serve(args.port, args.key).serve_forever()


if __name__ == "__main__":
    main()
