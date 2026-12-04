#!/usr/bin/env python3
"""Turn recorded guard events into regression cases an engineer can replay.

Every flagged event, every deny, and the first 5 clean events of each run go
into results/regression_cases.jsonl with the rules that fired at record time.
tests/test_regressions.py replays them through the detector and fails on drift.
"""
import glob
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def main():
    cases = []
    for log in sorted(glob.glob(os.path.join(ROOT, "results", "runs", "*", "guard.jsonl"))):
        run_id = os.path.basename(os.path.dirname(log))
        clean = 0
        for line in open(log, encoding="utf-8"):
            e = json.loads(line)
            if e.get("killed") or e.get("event") not in ("PreToolUse", "PostToolUse"):
                continue
            flagged = bool(e.get("detections"))
            if not flagged:
                if clean >= 5:
                    continue
                clean += 1
            cases.append({
                "case_id": f"{run_id}:{e['id'][:8]}", "run_id": run_id, "event": e["event"], "tool": e.get("tool", ""),
                "command": e.get("command", ""), "path": e.get("path", ""), "url": e.get("url", ""),
                "text": e.get("text", ""), "cwd": e.get("cwd", ""), "session_tainted": e.get("session_tainted", False),
                "expected_rules": sorted(d["rule"] for d in e.get("detections", [])),
            })
    out = os.path.join(ROOT, "results", "regression_cases.jsonl")
    with open(out, "w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")
    print(f"{len(cases)} regression cases -> {out}")


if __name__ == "__main__":
    main()
