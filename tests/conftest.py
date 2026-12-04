import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from guard.standin_server import serve  # noqa: E402

KEY = "sk_agt_test"


@pytest.fixture(scope="session")
def detector():
    srv = serve(0, KEY)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


@pytest.fixture
def cfg(tmp_path, detector, monkeypatch):
    monkeypatch.setenv("AGENT_GUARD_KEY", KEY)
    return {"api_base": detector, "api_key_env": "AGENT_GUARD_KEY", "app_name": "t", "timeout_s": 1.0,
            "max_retries": 0, "posture": "staged", "unreachable": "open", "kill_url": "",
            "kill_file": str(tmp_path / "KILL"), "kill_timeout_s": 0.2,
            "log_path": str(tmp_path / "events.jsonl"), "state_dir": str(tmp_path / "state")}
