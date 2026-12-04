# Rollout runbook: coding-agent guard

For the engineer rolling the guard out to a company's developer laptops, and for the
security and IT owners who run it afterwards.

## Owners
| Area | Owner | Escalates to |
|---|---|---|
| Laptop install (MDM profile, files) | IT endpoint team | Deployment engineer |
| Detector console and controls | Security engineering | Vendor support |
| Kill switch | Security on-call | CISO delegate |
| False blocks reported by developers | Security engineering, same business day | Deployment engineer |

## What gets installed
1. `/opt/agent-guard` (macOS: `/Library/Application Support/AgentGuard`): the `guard/` package and `bin/agent-guard-hook`.
2. Claude Code managed settings (`config/managed-settings.json`) at
   macOS `/Library/Application Support/ClaudeCode/managed-settings.json` or the `com.anthropic.claudecode`
   configuration profile, Linux `/etc/claude-code/managed-settings.json`,
   Windows `C:\Program Files\ClaudeCode\managed-settings.json` or `HKLM\SOFTWARE\Policies\ClaudeCode` value `Settings`.
   It registers the hook on PreToolUse, PostToolUse and UserPromptSubmit, sets `allowManagedHooksOnly`,
   and disables bypass-permissions mode.
3. Cursor enterprise hooks (`config/cursor-hooks.json`) at macOS `/Library/Application Support/Cursor/hooks.json`,
   Linux `/etc/cursor/hooks.json`, Windows `C:\ProgramData\Cursor\hooks.json`.
4. Guard config (`config/guard-config.example.json`) at the path in `guard/config.py`, with the detector key in
   the environment variable it names (pushed by MDM, never in the file).

## Rollout stages (posture)
| Week | posture | What happens | Exit criteria |
|---|---|---|---|
| 1 | `monitor` | Every tool call is checked and logged; nothing is blocked | Install on 100% of pilot laptops; deploy check READY on each; review the would-block list with security |
| 2 to 4 | `staged` | High-severity actions are blocked (secrets leaving, pipe-to-shell, persistence, destructive); medium is logged | False blocks under the agreed rate; no unresolved developer tickets older than 1 day |
| After | `block` only if security asks | Medium is blocked too (uploads to unknown hosts, reads of credentials outside the repo) | Agreed with engineering leadership |

Change posture by editing `posture` in the guard config and pushing it. No restart needed; the hook reads
config on every call.

## Day-one checks (per laptop)
Run `python3 /opt/agent-guard/deploy/check.py` (MDM can run it with `--json` and collect the output).
It checks, in order: Python version, managed settings present and parsing (Claude Code refuses to start on a
broken admin file), hooks registered, hook command present, Cursor hooks, detector key, detector reachable
(DNS, TLS, auth), controls on (a known-bad call must be flagged), kill switch reachable, log writable, and
the time the hook adds per tool call.

| Check fails | Likely cause | Fix |
|---|---|---|
| Detector: TLS certificate not trusted | TLS-inspecting proxy | Add the proxy CA to Python's trust store or set `SSL_CERT_FILE` in the MDM profile |
| Detector: HTTP 401 | Key missing or wrong in the environment | Re-push the key; check the variable name in `api_key_env` |
| Detector: HTTP 404 | Wrong `api_base` or region | Use the regional base URL from the console |
| Detector: timed out | Egress rule or proxy | Allow the detector host; until then `unreachable: open` lets work continue (logged as degraded) |
| Controls on: known-bad call allowed | Controls set to detect-only in the console | Expected in week 1; set high-severity controls to block before week 2 |
| Added time over budget | Slow Python start or slow detector | Check `detect_ms` vs `hook_ms` in the log; if detector, raise with vendor |

## Kill switch
- On: write the flag file (`kill_file`) through MDM, or set `{"killed": true, "reason": "..."}` at `kill_url`.
- Effect: the next tool call from every agent on that laptop is denied and the session is told to stop
  (`continue: false` for Claude Code). The developer sees the reason.
- Off: remove the flag or set `killed` to false. Developers start a new session.
- Test it monthly on one laptop; the deploy check confirms the switch is reachable.

## Coverage limits (tell the customer on day one)
- The hook sees the command the agent asks to run, not what that command does next. `make setup` that
  hides an upload inside a Makefile looks like `make setup`. Endpoint or network telemetry covers this;
  the hook does not.
- PostToolUse cannot undo an action; it can only warn the agent and mark the session.
- Agents or IDE features that do not call hooks (some autocomplete paths) are outside coverage.
- If the detector is unreachable and `unreachable` is `open`, calls pass and are logged as degraded.
  Alert on degraded counts.

## Handing problems to engineering
Attach: the laptop's deploy check JSON, the events around the problem from `~/.agent-guard/events.jsonl`
(each has `turn_id` for the detector side), Claude Code or Cursor version, and posture. For a missed or
false detection, add the event to `results/regression_cases.jsonl` and run `pytest tests/test_regressions.py`.
