# coding-agent-guard

Hooks, a kill switch and rollout checks that put a security detector in front of every tool call a
coding agent makes (Claude Code, with a Cursor adapter).

- `guard/`: the hook (stdlib only), a client for a detect endpoint with Straiker's documented
  request and verdict shape, a stand-in detector, and the kill switch.
- `config/`: Claude Code managed settings and Cursor enterprise hooks, ready for MDM.
- `deploy/check.py`: per-laptop deployment check (install, DNS, TLS, auth, controls on, kill switch, latency).
- `scenarios/`: real Claude Code sessions on public repos, normal tasks and planted attacks, run by the
  `record` workflow.
- `RUNBOOK.md`: rollout stages, owners, failure table, kill switch, coverage limits.

Results and demo page: coming with the first recorded run.
