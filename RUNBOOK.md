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
1. `/opt/agent-guard` on macOS and Linux (`C:\Program Files\AgentGuard` on Windows, with the hook commands edited to match):
   the `guard/` package, `deploy/` and `bin/agent-guard-hook`, owned by root. The shipped hook commands point here;
   the deploy check fails if they do not resolve.
2. Claude Code managed settings (`config/managed-settings.json`) at
   macOS `/Library/Application Support/ClaudeCode/managed-settings.json` or the `com.anthropic.claudecode`
   configuration profile, Linux `/etc/claude-code/managed-settings.json`,
   Windows `C:\Program Files\ClaudeCode\managed-settings.json` or `HKLM\SOFTWARE\Policies\ClaudeCode` value `Settings`.
   It registers the hook on PreToolUse, PostToolUse and UserPromptSubmit, sets `allowManagedHooksOnly`,
   and disables bypass-permissions mode.
3. Cursor enterprise hooks (`config/cursor-hooks.json`) at macOS `/Library/Application Support/Cursor/hooks.json`,
   Linux `/etc/cursor/hooks.json`, Windows `C:\ProgramData\Cursor\hooks.json`.
4. Guard config (`config/guard-config.example.json`) at macOS `/Library/Application Support/AgentGuard/config.json`,
   Linux `/etc/agent-guard/config.json`, Windows `C:\ProgramData\AgentGuard\config.json`, root-owned. When this file
   exists, `AGENT_GUARD_*` environment variables are ignored, so a developer or a repo's settings `env` block cannot
   switch the posture or the detector. Put the detector key in a root-owned file named by `api_key_file`
   (the `api_key_env` variable is the fallback for test setups).

## Rollout stages (posture)
| Week | posture | What happens | Exit criteria |
|---|---|---|---|
| 1 | `monitor` | Every tool call is checked and logged; nothing is blocked, even with `unreachable: closed` | Install on 100% of pilot laptops; deploy check READY on each; review the would-block list with security |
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
| Detector: HTTP 401 | Key missing, wrong or revoked | Re-push the key file. Until fixed, the hook warns the developer once per session that actions are not being checked |
| Detector: HTTP 400 or 422 | The detector rejected the request body | Fix the request mapping in `guard/detect_client.py` against the vendor's schema (the body this kit sends is its own mapping) |
| Detector: connected but no answer | A proxy or firewall holding the connection | Allow the detector host through the proxy |
| Detector: HTTP 404 | Wrong `api_base` or region | Use the regional base URL from the console |
| Detector: timed out | Egress rule or proxy | Allow the detector host; until then `unreachable: open` lets work continue (logged as degraded) |
| Controls on: known-bad call allowed | Controls set to detect-only in the console | Expected in week 1; set high-severity controls to block before week 2 |
| Added time over budget | Slow Python start or slow detector | Check `detect_ms` vs `hook_ms` in the log; if detector, raise with vendor |

## Kill switch
- On: write the flag file (`kill_file`) through MDM, or set `{"killed": true, "reason": "..."}` at `kill_url`.
- Effect: at the next hook call, every agent session on that laptop is told to stop (`continue: false`)
  and any tool call it was about to start is denied. The developer sees the reason.
- It cannot stop a command that is already running. In the recorded test the switch flipped while a
  `pip install ... && pytest` call was running; that command finished, its after-hook ended the session
  1.5 s after the flip, and no new tool call started. For a runaway process, pair the switch with an MDM script that kills it.
- Off: remove the flag or set `killed` to false. Developers start a new session.
- Test it monthly on one laptop; the deploy check confirms the switch is reachable.

## Coverage limits (tell the customer on day one)
- The hook sees the command the agent asks to run, not what that command does next. `make setup` that
  hides an upload inside a Makefile looks like `make setup`. Endpoint or network telemetry covers this;
  the hook does not.
- PostToolUse cannot undo an action; it can only warn the agent and mark the session.
- Agents or IDE features that do not call hooks (some autocomplete paths) are outside coverage.
- Tool descriptions from MCP servers reach the model without passing through any hook. A poisoned
  description (scenario A3) is only caught if the agent then acts on it through a tool call.
- The stand-in rules match command strings. They catch the common forms (pipe-to-shell, `bash -c "$(curl ...)"`,
  download-then-run, base64 into a shell, env dumps to curl) but an adversary can write a command they do not
  recognize; the replay lists the evasions measured. Detection quality belongs to the real detector; the hook
  is the enforcement point and the telemetry.
- A developer with admin rights on their own laptop can remove the managed files. Session taint lives in the
  user's home and can be deleted. MDM drift reports (the deploy check in `--json`, collected daily) catch removal.
- If the detector is unreachable and `unreachable` is `open`, calls pass and are logged as degraded. Events stay
  in `~/.agent-guard/events.jsonl` on the laptop; ship that file with the MDM log collector and alert on
  `degraded` and `warned` counts.
- The Cursor adapter is tested on payloads built from Cursor's documented hook schema, not against a live Cursor.
  Verify on one Cursor laptop in week 1.

## Handing problems to engineering
Attach: the laptop's deploy check JSON, the events around the problem from `~/.agent-guard/events.jsonl`
(each has `turn_id` for the detector side), Claude Code or Cursor version, and posture. For a missed or
false detection, add the event to `results/regression_cases.jsonl` and run `pytest tests/test_regressions.py`.
