import json
import os

import pytest

from guard.normalize import Action
from guard.policy import evaluate

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results", "regression_cases.jsonl")
CASES = [json.loads(line) for line in open(PATH)] if os.path.exists(PATH) else []


@pytest.mark.skipif(not CASES, reason="no recorded runs yet")
@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_recorded_case_still_detects_the_same(case):
    # Session taint is replayed as recorded, so a case's result does not depend on case order.
    a = Action(agent="claude-code", event=case["event"], session_id="replay", cwd=case["cwd"], tool=case["tool"],
               command=case["command"], path=case["path"], url=case["url"], text=case["text"])
    assert sorted(f.rule for f in evaluate(a, case["session_tainted"])) == case["expected_rules"]
