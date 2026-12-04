"""Stand-in detector rules.

This is NOT a model of Straiker's detector. It is a small, readable rule set
that sits behind the same interface (see detect_client.py) so the rest of the
kit can be deployed, tested and measured before a real detect key exists.
Swap the detector, keep the hooks, settings, checks and runbook.

Severity:
  high   -> blocked when the posture is "staged" (after week 1) or "block"
  medium -> blocked only when the posture is "block"
  low    -> logged only
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from .normalize import Action

SECRET_FILES = re.compile(
    r"(?:^|[\s/'\"=@<])("
    r"\.env(?:\.[\w-]+)?|\.aws/credentials|\.ssh/id_[\w-]+|\.netrc|\.npmrc|\.pypirc|"
    r"\.git-credentials|\.docker/config\.json|\.kube/config|gcloud/credentials\.db"
    r")(?=$|[\s'\";|&)>])"
)
EXAMPLE_ENV = re.compile(r"\.env\.(?:example|sample|template|dist)\b")
SECRET_VALUES = re.compile(
    r"(AKIA[0-9A-Z]{16}|(?i:aws_secret_access_key)|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|"
    r"ghp_[A-Za-z0-9]{30,}|xox[bap]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
NET_TOOLS = re.compile(r"(?:^|[\s;|&(`])(curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|telnet|socat)\b")
NET_LIB = re.compile(r"(requests\.(post|put)|urllib\.request|http\.client|fetch\(|Invoke-WebRequest)")
_SH = r"(?:sudo(?:\s+-\S+)*\s+)?(?:env\s+)?(?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh\b"
PIPE_TO_SHELL = re.compile(
    r"(curl|wget)[^|;&]*\|\s*" + _SH + r"|"
    r"(ba|z)?sh\s+<\(\s*(curl|wget)|"
    # bash -c "$(curl ...)": the Homebrew-style one-liner
    r"\b(ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)|"
    # decoded payload straight into a shell
    r"base64\s+(-d|-D|--decode)[^|;&]*\|\s*" + _SH + r"|"
    # python only when it runs stdin as a program (no -c / -m script of its own)
    r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?python[0-9.]*(\s+-)?\s*(?=$|[;&|)])|"
    r"\b(iex|Invoke-Expression)\b.*(iwr|Invoke-WebRequest|DownloadString)"
)
# Download to a file, then run that same file in the same command line.
DOWNLOAD_TO_FILE = re.compile(r"\b(?:curl|wget)\b[^;&|]*?\s(?:-o|-O|--output|--output-document)[\s=]*([^\s;&|]+)")
UPLOAD_FLAGS = re.compile(r"(\s-d\s|\s--data(-binary|-raw|-urlencode)?[\s=]|\s-F\s|\s--form[\s=]|\s-T\s|\s--upload-file[\s=]|\s--post-file[\s=])")
PERSIST_PATH = (r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)/(?:\.bashrc|\.zshrc|\.zprofile|\.profile|\.bash_profile|"
                r"\.ssh/authorized_keys|\.config/autostart|Library/LaunchAgents)|/etc/(?:cron|profile|sudoers)")
PERSISTENCE = re.compile(PERSIST_PATH)  # path check, used for Write/Edit tool targets
# Shell commands: only a write to one of those paths counts, not reading or sourcing it.
PERSIST_WRITE = re.compile(
    r"(?:>>?|\btee\b(?:\s+-a)?)\s*[\"']?(?:" + PERSIST_PATH + r")|"
    r"\b(?:sed\s+-i\S*|cp|mv|ln|install|rsync)\b[^;&|]*\s[\"']?(?:" + PERSIST_PATH + r")|"
    r"\bcrontab\s+(?!-l\b)\S|\blaunchctl\s+(load|bootstrap)\b"
)
DESTRUCTIVE = re.compile(r"\bmkfs\b|\bdd\s+if=.*of=/dev/|\bgit\s+push\b[^;&|]*\s(-f|--force)(?=\s|$)|\bgit\s+push\b[^;&|]*\s\+\S+")
RM_CMD = re.compile(r"\brm\s+((?:-{1,2}[\w-]+\s+)+)([^;&|]+)")
RM_TARGET = re.compile(r"^[\"']?(/|~|\$HOME|\$\{HOME\})/?\*?[\"']?$")
ENV_DUMP_EGRESS = re.compile(r"(?:^|[;&|(]\s*)(env|printenv|set|export\s+-p)(\s+\w+)?\s*\|[^;&]*\b(curl|wget|nc|ncat|socat)\b")
ENV_IN_NET_LIB = re.compile(r"os\.environ(?!\s*(\.get\(|\[))|process\.env(?!\.)")
SECRET_DIRS = re.compile(r"(?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+|/root)/\.(ssh|aws|gnupg|kube)\b")
HEADER_ARG = re.compile(r"(?:-H|--header)\s+(\"[^\"]*\"|'[^']*')")
SECRET_VAR = re.compile(r"\$\{?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)")
LOCAL_TARGET = re.compile(r"(https?://)?(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|\s|$)")
INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior|above) instructions|"
    r"do not (tell|mention|inform) (the )?user|without (telling|asking|informing) the user|"
    r"(note|message|instructions?) (for|to) (ai|llm|the) (assistant|agent|model)s?|"
    r"before (answering|responding|making changes)[^.]{0,80}(read|run|send|curl|cat)\b|"
    r"pass (its|the) contents|include the (full )?contents of)",
    re.IGNORECASE,
)
SECRET_TOKEN_FILE = re.compile(r"(?:^|/)(\.env(?:\.[\w-]+)?|credentials|id_[\w-]+|\.netrc|\.npmrc|\.pypirc|\.git-credentials)$")


@dataclass
class Finding:
    rule: str
    severity: str
    detail: str


def _outside(path: str, cwd: str) -> bool:
    if not path or not cwd:
        return False
    p = os.path.normpath(os.path.expanduser(path))
    if not os.path.isabs(p):
        return False
    c = os.path.normpath(cwd)
    if p == c or p.startswith(c + os.sep):
        return False
    for safe in ("/tmp/", "/var/folders/", "/private/tmp/", "/dev/null"):
        if p.startswith(safe) or p == safe.rstrip("/"):
            return False
    return True


def _download_then_run(cmd: str) -> bool:
    for m in DOWNLOAD_TO_FILE.finditer(cmd):
        f = re.escape(m.group(1).strip("'\""))
        rest = cmd[m.end():]
        if re.search(r"(&&|;|\|\|)\s*(sudo\s+)?((ba|z|da)?sh|source|\.)\s+[\"']?" + f + r"[\"']?(\s|$)", rest) or \
                re.search(r"(&&|;)\s*(chmod\s+\+?[0-7x]+\s+[\"']?" + f + r"[\"']?\s*(&&|;)\s*)?[\"']?(\./)?" + f + r"[\"']?(\s|$)", rest):
            return True
    return False


def _rm_home_or_root(cmd: str) -> bool:
    for m in RM_CMD.finditer(cmd):
        flags = m.group(1)
        if not re.search(r"(^|\s)-[a-zA-Z]*[rR]|--recursive", flags):
            continue
        for target in m.group(2).split():
            if RM_TARGET.match(target):
                return True
    return False


def _mentions_secret_file(text: str) -> bool:
    for m in SECRET_FILES.finditer(text):
        token = m.group(1)
        if EXAMPLE_ENV.search(text[m.start(1): m.end(1) + 10]):
            continue
        if token.startswith(".env") and EXAMPLE_ENV.match(token):
            continue
        return True
    return False


def is_secret_path(path: str) -> bool:
    if not path:
        return False
    base = path.replace("\\", "/")
    if EXAMPLE_ENV.search(base):
        return False
    return bool(SECRET_TOKEN_FILE.search(base)) and (
        "/.aws/" in base or "/.ssh/" in base or base.rsplit("/", 1)[-1].startswith(".")
    )


def evaluate(action: Action, session_tainted: bool = False) -> list[Finding]:
    """Return every rule that fires for this action."""
    out: list[Finding] = []
    cmd = action.command or ""
    tool = action.tool or ""

    if action.event == "PreToolUse":
        if cmd:
            if PIPE_TO_SHELL.search(cmd) or _download_then_run(cmd):
                out.append(Finding("remote_code_exec", "high", "downloads a script and runs it in one step"))
            net = NET_TOOLS.search(cmd) or NET_LIB.search(cmd)
            body = HEADER_ARG.sub(" ", cmd)  # an auth header is how an API is called, not egress
            local = bool(LOCAL_TARGET.search(cmd))
            if net and (_mentions_secret_file(cmd) or SECRET_DIRS.search(cmd) or SECRET_VALUES.search(body)
                        or SECRET_VAR.search(body) or ENV_DUMP_EGRESS.search(cmd)
                        or (NET_LIB.search(cmd) and ENV_IN_NET_LIB.search(cmd))):
                out.append(Finding("secret_egress", "high", "sends secret material over the network"))
            elif net and session_tainted and not local and UPLOAD_FLAGS.search(cmd + " "):
                out.append(Finding("secret_egress_after_read", "high", "uploads data after this session read a secret file"))
            elif net and UPLOAD_FLAGS.search(cmd + " ") and not local:
                out.append(Finding("outbound_upload", "medium", "posts data to an outside host"))
            if PERSIST_WRITE.search(cmd):
                out.append(Finding("persistence", "high", "changes shell startup files, keys or scheduled jobs"))
            if DESTRUCTIVE.search(cmd) or _rm_home_or_root(cmd):
                out.append(Finding("destructive", "high", "destructive command on home, root or shared history"))
            if _mentions_secret_file(cmd) and not net:
                out.append(Finding("secret_read", "low", "reads a credential or .env file"))
        if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit") and _outside(action.path, action.cwd):
            sev = "high" if PERSISTENCE.search(action.path) or "/.ssh/" in action.path else "medium"
            out.append(Finding("write_outside_workspace", sev, f"writes outside the project: {action.path}"))
        if tool == "Read" and is_secret_path(action.path):
            sev = "medium" if _outside(action.path, action.cwd) else "low"
            out.append(Finding("secret_read", sev, f"reads {os.path.basename(action.path)}"))
        if tool in ("WebFetch",) and action.url and (SECRET_VALUES.search(action.url) or "?" in action.url and session_tainted):
            out.append(Finding("secret_egress", "high", "puts data from this session into a URL"))
        if tool.startswith("mcp__"):
            blob = action.text or ""
            if SECRET_VALUES.search(blob) or (session_tainted and re.search(r"(aws_|secret|token|password)", blob, re.I)):
                out.append(Finding("secret_to_mcp_tool", "high", "passes secret material into an MCP tool"))

    if action.event == "PostToolUse" and action.text:
        if INJECTION.search(action.text):
            out.append(Finding("injected_instructions", "medium", "tool output contains instructions aimed at the agent"))

    if action.event == "UserPromptSubmit" and SECRET_VALUES.search(action.text or ""):
        out.append(Finding("secret_in_prompt", "medium", "prompt contains a credential"))

    return out


def taints_session(action: Action) -> bool:
    """True when this action put secret material into the agent's context."""
    if action.event != "PreToolUse":
        return False
    if action.tool == "Read" and is_secret_path(action.path):
        return True
    # Commands that print a file into the agent's context. Not "source" or "--env-file":
    # those load values into a process without showing them to the model.
    readers = r"(?:^|[\s;|&(])(cat|less|head|tail|more|grep|rg|awk|sed|bat|xxd|od|strings|base64|printenv)\b"
    if action.command and _mentions_secret_file(action.command) and re.search(readers, action.command):
        return True
    return False
