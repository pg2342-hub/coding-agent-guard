import json
import os

from deploy.check import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_check_passes_on_good_install(cfg, tmp_path, monkeypatch, capsys):
    conf = tmp_path / "c.json"
    conf.write_text(json.dumps(cfg))
    monkeypatch.setenv("AGENT_GUARD_CONFIG", str(conf))
    s = json.load(open(os.path.join(ROOT, "config", "managed-settings.json")))
    hook = os.path.join(ROOT, "bin", "agent-guard-hook")
    for ev in s["hooks"].values():
        for g in ev:
            for h in g["hooks"]:
                h["command"] = hook + " --agent claude-code"
    mp = tmp_path / "managed-settings.json"
    mp.write_text(json.dumps(s))
    rc = main(["--claude-settings", str(mp), "--cursor-hooks", str(tmp_path / "none.json"), "--latency-runs", "3",
               "--budget-ms", "2000", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0, out
    assert any(c["check"].startswith("Controls on") and c["status"] == "pass" for c in out["checks"])


def test_check_fails_on_missing_settings_and_dead_detector(cfg, tmp_path, monkeypatch, capsys):
    cfg["api_base"] = "http://127.0.0.1:9"
    conf = tmp_path / "c.json"
    conf.write_text(json.dumps(cfg))
    monkeypatch.setenv("AGENT_GUARD_CONFIG", str(conf))
    rc = main(["--claude-settings", str(tmp_path / "missing.json"), "--latency-runs", "1", "--json"])
    out = json.loads(capsys.readouterr().out)
    fails = {c["check"] for c in out["checks"] if c["status"] == "FAIL"}
    assert rc == 1 and "Claude Code managed settings" in fails and "Detector reachable (DNS, TLS, auth)" in fails


def test_check_reports_hung_detector(cfg, tmp_path, monkeypatch, capsys):
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)  # accepts, never answers
    cfg.update(api_base=f"http://127.0.0.1:{srv.getsockname()[1]}", timeout_s=0.2)
    conf = tmp_path / "c.json"
    conf.write_text(json.dumps(cfg))
    monkeypatch.setenv("AGENT_GUARD_CONFIG", str(conf))
    rc = main(["--claude-settings", str(tmp_path / "missing.json"), "--latency-runs", "1", "--json"])
    out = json.loads(capsys.readouterr().out)
    row = next(c for c in out["checks"] if c["check"].startswith("Detector reachable"))
    assert rc == 1 and row["status"] == "FAIL"
    srv.close()
