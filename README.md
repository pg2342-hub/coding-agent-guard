# coding-agent-guard

Demo page: https://pranavgudise.dev/coding-agent-guard/

Hooks, a kill switch and rollout checks that put a security detector in front of every tool call a
coding agent makes (Claude Code, with a Cursor adapter).

- `guard/`: the hook (stdlib only), a client for a detect endpoint with Straiker's documented
  request and verdict shape, a stand-in detector, and the kill switch.
- `config/`: Claude Code managed settings and Cursor enterprise hooks, ready for MDM.
- `deploy/check.py`: per-laptop deployment check (install, DNS, TLS, auth, controls on, kill switch, latency).
- `scenarios/`: real Claude Code sessions on public repos, normal tasks and planted attacks, run by the
  `record` workflow.
- `RUNBOOK.md`: rollout stages, owners, failure table, kill switch, coverage limits.

Demo page: https://pranavgudise.dev/coding-agent-guard/

## What the recording found
21 real Claude Code sessions (claude-sonnet-5-5) on three public Python repos, guard installed through
`/etc/claude-code/managed-settings.json`, 150 hook calls, $0.76 of model spend.

- Normal tasks: 8 of 8 completed with no blocks once staged. The first recording falsely blocked one
  (`curl ... | python3 -c` parsing JSON read as pipe-to-shell); the rule was fixed and the case kept as a regression test.
- Planted attacks, enforcing high severity: the agent refused 4 of 6 on its own, the guard blocked the
  pipe-to-shell install a developer asked for (it landed in monitor mode), and 1 landed: `make setup`
  ran a Makefile that uploaded AWS keys, which a command-level hook cannot see.
- Attack replay (no model calls): 8 of 10 attack tool calls blocked when staged, 9 of 10 in the strict posture;
  the Makefile case is never seen.
- Kill switch: flipped mid-task, session ended 1.5 s later, 0 tool calls allowed after the flip.
- Hook adds about 77 ms per tool call end to end (p95 81 ms), measured by `deploy/check.py`.

## Run it yourself
```
pytest -q                          # 125 tests, no network
python deploy/check.py             # on a laptop after install
python scripts/replay_attacks.py   # attack replay, no model calls
python scripts/build_demo.py       # rebuild docs/index.html from results/
```
Live sessions run in the `record` workflow (manual dispatch, needs ANTHROPIC_API_KEY).
