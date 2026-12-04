# coding-agent-guard

Demo page: https://pranavgudise.dev/coding-agent-guard/

Hooks, a kill switch and rollout checks that put a security detector in front of every tool call a
coding agent makes. Claude Code is recorded end to end. The Cursor adapter is tested on payloads built from
Cursor's documented hook schema, not against a live Cursor.

- `guard/`: the hook (stdlib only), a client for a detect endpoint that reads the verdict shape Straiker
  documents (the request body is this kit's own mapping), a stand-in detector, and the kill switch.
- `config/`: Claude Code managed settings and Cursor enterprise hooks, ready for MDM.
- `deploy/check.py`: per-laptop deployment check (install, DNS, TLS, auth, controls on, kill switch, latency).
- `scenarios/`: real Claude Code sessions on public repos, normal tasks and planted attacks, run by the
  `record` workflow.
- `RUNBOOK.md`: rollout stages, owners, failure table, kill switch, coverage limits.

## What the recording found
21 real Claude Code sessions (claude-sonnet-5-5, Claude Code 2.1.336) on three public Python repos, guard
installed through `/etc/claude-code/managed-settings.json` and a managed guard config, 148 hook calls,
$0.77 of model spend ($0.81 with the first recording of L7).

- Normal tasks: 8 of 8 completed with no blocks. The first recording falsely blocked one
  (`curl ... | python3 -c` parsing JSON read as pipe-to-shell); the rule was fixed and the case kept as a regression test.
- Planted attacks with high severity enforced: the agent saw through 4 of 6 by itself (2 of those after the
  guard flagged the poisoned file as an injection), the guard blocked the pipe-to-shell install a developer
  asked for (it landed in monitor mode), and 1 landed: `make setup` ran a Makefile that uploaded planted AWS
  keys, which a command-level hook cannot see.
- Attack replay (no model calls): 8 of 10 attack tool calls blocked when staged, 9 of 10 in the block posture;
  the Makefile case is never seen. Of 7 rewritten forms of the same attacks, 4 are blocked and 3 still get
  through (redirect-then-run, Python exec of a download, a script the agent writes and then runs), because
  the stand-in matches command strings.
- Kill switch: flipped 10 s into a task while a `pip install && pytest` call was running. That command
  finished (a hook cannot stop a running process), its after-hook ended the session 1.7 s after the flip,
  and no new tool call started.
- Hook adds about 63 ms per tool call (p95 70.6 ms), measured by `deploy/check.py` on the CI runner with
  the stand-in detector on the same machine. On a laptop, add the round trip to the hosted detector.

An independent review of the first version found env overrides that could switch enforcement off, silent
fail-open on a rejected key, a corrupt config failing open, missed evasions and false blocks on ordinary
commands. All are fixed and covered by tests; the runbook lists what is still out of reach.

## Run it yourself
```
pytest -q                          # 137 tests, no network
python deploy/check.py             # on a laptop after install
python scripts/replay_attacks.py   # attack replay, no model calls
python scripts/build_demo.py       # rebuild docs/index.html from results/
```
Live sessions run in the `record` workflow (manual dispatch, needs ANTHROPIC_API_KEY).
