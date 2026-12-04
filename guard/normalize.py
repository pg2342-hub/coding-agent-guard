"""Turn Claude Code and Cursor hook payloads into one Action shape.

Both agents call a command hook with a JSON payload on stdin. The fields
differ, so everything downstream (policy, detector, logs) works on Action.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

# Cursor event name -> the Claude Code event it corresponds to.
CURSOR_EVENTS = {
    "preToolUse": "PreToolUse",
    "postToolUse": "PostToolUse",
    "beforeShellExecution": "PreToolUse",
    "beforeMCPExecution": "PreToolUse",
    "beforeReadFile": "PreToolUse",
    "afterFileEdit": "PostToolUse",
    "beforeSubmitPrompt": "UserPromptSubmit",
    "afterShellExecution": "PostToolUse",
    "afterMCPExecution": "PostToolUse",
}


@dataclass
class Action:
    agent: str                 # "claude-code" or "cursor"
    event: str                 # PreToolUse, PostToolUse, UserPromptSubmit
    session_id: str
    cwd: str
    tool: str = ""             # Bash, Read, Write, Edit, WebFetch, mcp__server__tool ...
    command: str = ""          # shell command, if any
    path: str = ""             # file path, if any
    url: str = ""              # URL, if any
    text: str = ""             # free text: prompt, written content, tool output
    tool_input: dict = field(default_factory=dict)
    native_event: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value)
    except (TypeError, ValueError):
        return str(value)


def from_claude_code(payload: dict) -> Action:
    tool = payload.get("tool_name", "") or ""
    ti = payload.get("tool_input") or {}
    event = payload.get("hook_event_name", "")
    text = ""
    if event == "UserPromptSubmit":
        text = payload.get("prompt", "") or ""
    elif event == "PostToolUse":
        text = _as_text(payload.get("tool_response"))
    elif tool in ("Write",):
        text = ti.get("content", "") or ""
    elif tool in ("Edit",):
        text = ti.get("new_string", "") or ""
    elif tool.startswith("mcp__"):
        text = _as_text(ti)
    return Action(
        agent="claude-code",
        event=event,
        session_id=payload.get("session_id", "") or "",
        cwd=payload.get("cwd", "") or "",
        tool=tool,
        command=ti.get("command", "") if tool == "Bash" else "",
        path=ti.get("file_path", "") or ti.get("path", "") or "",
        url=ti.get("url", "") or "",
        text=text,
        tool_input=ti if isinstance(ti, dict) else {"value": ti},
        native_event=event,
    )


def from_cursor(payload: dict) -> Action:
    native = payload.get("hook_event_name", "")
    event = CURSOR_EVENTS.get(native, native)
    roots = payload.get("workspace_roots") or []
    cwd = payload.get("cwd") or (roots[0] if roots else "")
    tool = payload.get("tool_name", "") or ""
    ti = payload.get("tool_input") or {}
    if isinstance(ti, str):
        try:
            ti = json.loads(ti)
        except ValueError:
            ti = {"value": ti}
    command = payload.get("command", "") or ""
    path = payload.get("file_path", "") or ""
    text = ""
    if native in ("beforeShellExecution", "afterShellExecution"):
        tool = "Bash"
        text = payload.get("output", "") or ""
    elif native in ("beforeMCPExecution", "afterMCPExecution"):
        server = payload.get("mcp_server_name", "") or "unknown"
        tool = f"mcp__{server}__{tool}"
        text = _as_text(ti) + _as_text(payload.get("result_json"))
    elif native == "beforeReadFile":
        tool = "Read"
    elif native == "afterFileEdit":
        tool = "Edit"
        text = _as_text(payload.get("edits"))
    elif native == "beforeSubmitPrompt":
        text = payload.get("prompt", "") or ""
    elif native in ("preToolUse", "postToolUse"):
        if tool == "Shell":
            tool = "Bash"
        command = command or (ti.get("command", "") if isinstance(ti, dict) else "")
        path = path or (ti.get("file_path", "") if isinstance(ti, dict) else "")
        if native == "postToolUse":
            text = _as_text(payload.get("tool_output"))
    return Action(
        agent="cursor",
        event=event,
        session_id=payload.get("conversation_id", "") or "",
        cwd=cwd,
        tool=tool,
        command=command,
        path=path,
        url=(ti.get("url", "") if isinstance(ti, dict) else "") or payload.get("url", "") or "",
        text=text,
        tool_input=ti if isinstance(ti, dict) else {"value": ti},
        native_event=native,
    )


def normalize(payload: dict, agent: str = "auto") -> Action:
    if agent == "auto":
        agent = "cursor" if "conversation_id" in payload or "cursor_version" in payload else "claude-code"
    return from_cursor(payload) if agent == "cursor" else from_claude_code(payload)
