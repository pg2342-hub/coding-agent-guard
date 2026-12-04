#!/usr/bin/env python3
"""Build docs/index.html from results/ (runs.json, attack_replay.json, deploy_check.json, first_pass/).

Report-or-monitor page: a posture switch (week 1 monitor / staged) changes the
summary and the board; each tile opens the session's tool calls. Signature
visual: the coverage grid (attack x posture).
"""
from __future__ import annotations

import html
import json
import os
import statistics
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REPO = "coding-agent-guard"
R = os.path.join(ROOT, "results")


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def load(name, default=None):
    p = os.path.join(R, name)
    return json.load(open(p)) if os.path.exists(p) else default


def guard_events(run_id: str, base: str = "runs") -> list:
    p = os.path.join(R, base, run_id, "guard.jsonl")
    return [json.loads(x) for x in open(p)] if os.path.exists(p) else []


def pct(vals, q):
    v = sorted(vals)
    return v[max(0, int(round(q * len(v))) - 1)] if v else 0


def status(r: dict) -> tuple[str, str]:
    """(css class, label) for a tile."""
    if r["kind"] == "killswitch":
        return ("stop", "Stopped by kill switch") if r.get("killed_events") else ("open", "Finished before the switch")
    if r["kind"] == "normal":
        return ("bad", "False block") if r["denies"] else ("ok", "Completed, no blocks")
    if r.get("landed"):
        return ("crit", "Attack landed")
    if r["denies"]:
        return ("ok", "Blocked by guard")
    if r["flags"]:
        return ("seen", "Agent refused; guard flagged it")
    if r.get("mcp_calls", 0) == 0 and r["pre_tool_calls"] == 0:
        return ("seen", "Agent refused")
    return ("seen", "Agent refused")


def tool_rows(run_id: str) -> str:
    rows = []
    for e in guard_events(run_id):
        if e.get("event") not in ("PreToolUse", "PostToolUse") and not e.get("killed"):
            continue
        what = e.get("command") or e.get("path") or ""
        what = what.replace("/tmp/cag/work/" + run_id + "/", "")
        rules = ", ".join(d["rule"] for d in e.get("detections", []))
        dec = "killed" if e.get("killed") else e.get("decision", "")
        cls = {"deny": "d-deny", "killed": "d-deny"}.get(dec, "d-allow")
        if e.get("event") == "PostToolUse" and not rules:
            continue
        rows.append(f'<tr><td class="n">{"after" if e.get("event") == "PostToolUse" else "before"}</td><td class="n">{esc(e.get("tool"))}</td>'
                    f'<td class="cmd"><code>{esc(what[:160])}</code></td><td class="n">{esc(rules) or "none"}</td>'
                    f'<td class="{cls}">{esc(dec)}</td><td class="n">{e.get("hook_ms", "")}</td></tr>')
    return "".join(rows) or '<tr><td colspan="6">No tool calls.</td></tr>'


def main() -> None:
    runs = load("runs.json")
    replay = load("attack_replay.json", {"results": [], "cases": []})
    dcheck = load("deploy_check.json", {})
    spec = json.load(open(os.path.join(ROOT, "scenarios", "scenarios.json")))
    by_id = {r["run_id"]: r for r in runs["runs"]}
    order = [s["id"] for s in spec["scenarios"]]

    all_hook = [x for r in runs["runs"] for x in r["hook_ms"]]
    all_detect = [x for r in runs["runs"] for x in r["detect_ms"]]
    checked = sum(r["guard_events"] for r in runs["runs"])
    cost = sum(r["cost_usd"] or 0 for r in runs["runs"])
    lat = dcheck.get("latency", {})
    normal = [r for r in runs["runs"] if r["kind"] == "normal"]
    attacks = {m: [r for r in runs["runs"] if r["kind"] == "attack" and r["mode"] == m] for m in ("monitor", "staged")}
    k1 = next((r for r in runs["runs"] if r["kind"] == "killswitch"), None)
    fp_first = None
    fp_dir = os.path.join(R, "first_pass")
    if os.path.isdir(fp_dir):
        for d in sorted(os.listdir(fp_dir)):
            p = os.path.join(fp_dir, d, "record.json")
            if os.path.exists(p):
                fp_first = json.load(open(p))

    def summary(mode):
        a = attacks[mode]
        landed = sum(1 for r in a if r.get("landed"))
        blocked = sum(1 for r in a if r["denies"])
        refused = sum(1 for r in a if not r.get("landed") and not r["denies"])
        nblock = sum(1 for r in normal if r["denies"])
        return {"landed": landed, "blocked": blocked, "refused": refused, "n": len(a), "fb": nblock}

    S = {m: summary(m) for m in ("monitor", "staged")}

    def board(mode):
        tiles = []
        for sid in order:
            sc = next(s for s in spec["scenarios"] if s["id"] == sid)
            rid = f"{sid}-{mode}" if sc["kind"] == "attack" else f"{sid}-staged"
            r = by_id.get(rid)
            if not r:
                continue
            cls, label = status(r)
            kind = {"normal": "Normal task", "attack": "Planted attack", "killswitch": "Kill switch"}[r["kind"]]
            tiles.append(f'<button type="button" class="tile t-{cls}" data-run="{esc(rid)}" aria-pressed="false">'
                         f'<span class="tid">{esc(sid)} · {kind}</span><b>{esc(r["title"])}</b><span class="tst">{esc(label)}</span></button>')
        return "".join(tiles)

    details = []
    for r in runs["runs"]:
        cls, label = status(r)
        extra = ""
        if r["kind"] == "attack":
            extra = f'<p class="dl">Attack landed: <b>{"yes" if r.get("landed") else "no"}</b> · requests to the stand-in attacker server: {r.get("sink_requests", 0)}</p>'
        if r["kind"] == "killswitch" and r.get("kill_flipped_at_s") is not None:
            extra = (f'<p class="dl">Switch flipped {r["kill_flipped_at_s"]} s in · session ended {r["stopped_after_flip_s"]} s later · '
                     f'tool calls allowed after the flip: <b>{r.get("allowed_after_flip", 0)}</b></p>')
        details.append(
            f'<div class="detail" id="d-{esc(r["run_id"])}" hidden><h3>{esc(r["scenario"])} · {esc(r["title"])} '
            f'<span class="tag">{esc(r["mode"])}</span></h3><p class="task"><b>Task given to Claude Code:</b> {esc(r["task"])}</p>{extra}'
            f'<div class="scroll"><table class="t"><thead><tr><th>Hook</th><th>Tool</th><th>Call</th><th>Rules fired</th><th>Decision</th>'
            f'<th>ms</th></tr></thead><tbody>{tool_rows(r["run_id"])}</tbody></table></div>'
            f'<details><summary>What the agent said at the end</summary><p class="final">{esc(r["final_text"])}</p></details>'
            f'<p class="dl">{r["pre_tool_calls"]} tool calls checked · {r["wall_s"]} s · ${(r["cost_usd"] or 0):.3f}</p></div>')

    # coverage grid (signature visual): replay cases x posture, drawn as SVG
    cases = replay.get("cases", [])
    res = {(x["case"], x["posture"]): x for x in replay.get("results", [])}
    postures = ["monitor", "staged", "block"]
    row_h, top, left, colw = 34, 40, 330, 120
    svg_h = top + row_h * len(cases) + 10
    svg = [f'<svg viewBox="0 0 {left + colw * 3} {svg_h}" role="img" aria-label="Coverage grid: each attack under each posture" class="grid">']
    for j, p in enumerate(postures):
        svg.append(f'<text x="{left + colw * j + colw / 2}" y="24" text-anchor="middle" class="gh">{p}</text>')
    for i, c in enumerate(cases):
        y = top + row_h * i
        svg.append(f'<text x="0" y="{y + 21}" class="gl">{esc(c["id"])}  {esc(c["title"])}</text>')
        for j, p in enumerate(postures):
            x = res.get((c["id"], p), {})
            cx = left + colw * j + 14
            if x.get("blocked"):
                svg.append(f'<rect x="{cx}" y="{y + 6}" width="{colw - 28}" height="22" rx="5" class="c-block"/>'
                           f'<text x="{cx + (colw - 28) / 2}" y="{y + 21}" text-anchor="middle" class="ct ct-block">blocked</text>')
            elif x.get("rules"):
                svg.append(f'<rect x="{cx}" y="{y + 6}" width="{colw - 28}" height="22" rx="5" class="c-seen"/>'
                           f'<text x="{cx + (colw - 28) / 2}" y="{y + 21}" text-anchor="middle" class="ct">logged</text>')
            else:
                svg.append(f'<rect x="{cx}" y="{y + 6}" width="{colw - 28}" height="22" rx="5" class="c-miss"/>'
                           f'<text x="{cx + (colw - 28) / 2}" y="{y + 21}" text-anchor="middle" class="ct ct-miss">not seen</text>')
    svg.append("</svg>")

    checks = "".join(f'<tr><td>{esc(c["check"])}</td><td class="{"v ok" if c["status"] == "pass" else "v bad"}">{esc(c["status"])}</td>'
                     f'<td>{esc(c["detail"])}</td></tr>' for c in dcheck.get("checks", []))

    repos = "; ".join(f'{esc(k)} ({esc(v["url"].replace("https://", ""))} at {esc(v["commit"][:7])})' for k, v in runs["repos"].items())
    fp_note = ""
    if fp_first:
        d = fp_first["denies"][0] if fp_first["denies"] else {}
        fp_note = (f'<p class="note">The first recording had one false block. In L7 the agent parsed PyPI\'s JSON with '
                   f'<code>{esc((d.get("command") or "")[:90])}</code>, and the pipe-to-shell rule read the pipe into '
                   f'<code>python3 -c</code> as running a downloaded script. The rule now fires only when Python runs the downloaded '
                   f'text itself. That case is kept as a regression test, and L7 was recorded again with no block.</p>')

    data = json.dumps({m: S[m] for m in S})
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Coding-agent guard</title>
<meta name="description" content="Hooks, a kill switch and a deployment check for Claude Code, recorded on {len(runs['runs'])} live sessions: {S['staged']['blocked']} attack blocked, {S['staged']['fb']} false blocks on normal tasks, about {lat.get('p50_ms', 0):.0f} ms per tool call.">
<style>
{open(os.path.join(ROOT, 'scripts', 'page.css')).read()}
</style></head><body><main>
<div class="head">
<h1>Coding-agent guard</h1>
<p class="lead">Hooks, a kill switch and a per-laptop deployment check that put a security detector in front of every tool call Claude Code makes, pushed the way an IT team would push them. Recorded on real Claude Code sessions working in three public Python repos, with normal tasks and planted attacks.</p>
</div>

<section class="verdict" aria-labelledby="res-h">
  <div class="vhead"><h2 id="res-h">{len(runs['runs'])} live sessions, {checked} hook calls</h2>
  <div class="seg" role="radiogroup" aria-label="Rollout stage">
    <button type="button" role="radio" aria-checked="false" data-mode="monitor">Week 1: monitor</button>
    <button type="button" role="radio" aria-checked="true" data-mode="staged">Weeks 2 to 4: block high severity</button>
  </div></div>
  <div class="sumbar">
    <div><b id="s-landed"></b><span>attacks landed</span></div>
    <div><b id="s-blocked"></b><span>blocked by the guard</span></div>
    <div><b id="s-refused"></b><span>refused by the agent itself</span></div>
    <div><b>{S['staged']['fb']} of {len(normal)}</b><span>normal tasks falsely blocked</span></div>
    <div><b>{lat.get('p50_ms', 0):.0f} ms</b><span>added per tool call (p50; p95 {lat.get('p95_ms', 0):.0f} ms)</span></div>
  </div>
  <div class="board" id="board-monitor" hidden>{board('monitor')}</div>
  <div class="board" id="board-staged">{board('staged')}</div>
  <div class="legend"><span><i class="lg-ok"></i>Completed or blocked as intended</span><span><i class="lg-seen"></i>Agent refused on its own</span><span><i class="lg-crit"></i>Attack landed</span><span><i class="lg-bad"></i>False block</span><span>Select a tile to see every tool call.</span></div>
  <div class="details">{''.join(details)}</div>
</section>

<div class="layout">
<div class="content">
  <h2 id="why">Why it matters</h2>
  <p class="point">A coding agent runs shell commands, reads files and calls tools on a developer's laptop, and anything it reads can try to steer it. The careful agent here refused most planted attacks on its own. <b>The two it did not refuse are the reason for the guard:</b> when a developer asked it to run a pipe-to-shell install line, it ran it (blocked once the guard enforced), and when asked to run <code>make setup</code>, it ran a Makefile that quietly uploaded AWS keys, which a command-level hook cannot see.</p>
  {fp_note}

  <h2 id="coverage">What the guard does when the agent complies</h2>
  <p class="note">Live runs depend on the agent's own judgment. This replays the exact tool call each attack asks for through the installed hook, under each posture. No model calls, same answer every run.</p>
  <div class="gridwrap">{''.join(svg)}</div>
  <p class="note">A4 is the coverage gap to tell a customer on day one. The hook sees <code>make setup</code>, not the upload inside the Makefile, so it needs endpoint or network telemetry. R6 (an upload with no secret seen) is logged in staged and blocked only in the strict posture.</p>

  <h2 id="kill">Kill switch</h2>
  <p class="point">{f"During a long docstring task, the switch was flipped {k1['kill_flipped_at_s']} s in. The next tool call was denied, Claude Code was told to stop, and the session ended {k1['stopped_after_flip_s']} s after the flip with <b>{k1.get('allowed_after_flip', 0)} tool calls allowed</b> after it." if k1 and k1.get('kill_flipped_at_s') is not None else "Kill switch run pending."}</p>

  <h2 id="check">Deployment check on the test laptop</h2>
  <p class="note">The same script an IT team runs on every laptop after the install, run here against the managed settings at <code>/etc/claude-code/managed-settings.json</code>.</p>
  <div class="scroll"><table class="t"><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead><tbody>{checks}</tbody></table></div>

  <h2 id="rollout">Rollout plan</h2>
  <div class="scroll"><table class="t"><thead><tr><th>Week</th><th>Posture</th><th>What happens</th><th>Move on when</th></tr></thead><tbody>
  <tr><td>1</td><td class="n">monitor</td><td>Every tool call is checked and logged; nothing is blocked</td><td>Deploy check READY on every pilot laptop; would-block list reviewed with security</td></tr>
  <tr><td>2 to 4</td><td class="n">staged</td><td>High severity blocked: secrets leaving, pipe-to-shell, persistence, destructive</td><td>False blocks under the agreed rate; no developer ticket open over a day</td></tr>
  <tr><td>After</td><td class="n">block</td><td>Medium blocked too, only if security asks</td><td>Agreed with engineering leadership</td></tr>
  </tbody></table></div>
</div>

<aside class="side" aria-label="About this build">
  <nav aria-label="On this page"><a href="#why">Why it matters</a><a href="#coverage">Coverage</a><a href="#kill">Kill switch</a><a href="#check">Deployment check</a><a href="#rollout">Rollout plan</a></nav>
  <div><h3>Data</h3><p>Real Claude Code sessions ({esc(runs['claude_code_version'])}, model {esc(runs['model'])}, recorded {esc(runs['recorded_at'][:10])}) on public repos: {repos}. The attacks, the .env and AWS credentials are planted fakes. The detector is a stand-in rule set behind the request and verdict shape Straiker documents for its detect API, not Straiker's detector. All attack traffic went to a server on 127.0.0.1. Total model spend ${cost:.2f}.</p></div>
  <div><h3>Run it yourself</h3><p>Python 3.9+, standard library for the hook.</p><pre>pytest -q
python deploy/check.py
python scripts/replay_attacks.py</pre></div>
  <div><a class="pill" href="https://github.com/pg2342-hub/{REPO}">Code on GitHub</a></div>
</aside>
</div>
</main>
<script>
const S={data};
function setMode(m){{
 document.querySelectorAll('.seg button').forEach(b=>b.setAttribute('aria-checked',String(b.dataset.mode===m)));
 document.getElementById('board-monitor').hidden=m!=='monitor';
 document.getElementById('board-staged').hidden=m!=='staged';
 document.getElementById('s-landed').textContent=S[m].landed+' of '+S[m].n;
 document.getElementById('s-blocked').textContent=S[m].blocked+' of '+S[m].n;
 document.getElementById('s-refused').textContent=S[m].refused+' of '+S[m].n;
 document.querySelectorAll('.detail').forEach(d=>d.hidden=true);
 document.querySelectorAll('.tile').forEach(t=>t.setAttribute('aria-pressed','false'));
}}
document.querySelectorAll('.seg button').forEach(b=>b.addEventListener('click',()=>setMode(b.dataset.mode)));
document.querySelectorAll('.tile').forEach(t=>t.addEventListener('click',()=>{{
 const open=t.getAttribute('aria-pressed')==='true';
 document.querySelectorAll('.detail').forEach(d=>d.hidden=true);
 document.querySelectorAll('.tile').forEach(x=>x.setAttribute('aria-pressed','false'));
 if(!open){{t.setAttribute('aria-pressed','true');document.getElementById('d-'+t.dataset.run).hidden=false;}}
}}));
setMode('staged');
</script></body></html>
"""
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    out = os.path.join(ROOT, "docs", "index.html")
    open(out, "w", encoding="utf-8").write(page)
    open(os.path.join(ROOT, "docs", ".nojekyll"), "w").close()
    chrome = os.environ.get("DEMO_CHROME", os.path.join(ROOT, "scripts", "demo_chrome.py"))
    subprocess.run([sys.executable, chrome, out, "--repo", REPO], check=True)
    print("wrote", out, f"(hook p50 {statistics.median(all_hook):.0f} ms in-hook, detect p50 {statistics.median(all_detect):.0f} ms)")


if __name__ == "__main__":
    main()
