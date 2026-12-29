#!/usr/bin/env python3
"""hookpatrol - the trust audit for Claude Code hooks.

Claude Code runs command hooks "with your full user permissions", merges them
from every settings level, and - in a ``-p`` or SDK session - runs the hooks
committed in a repository's ``.claude/settings.json`` in a folder nobody
trusted. A policy hook that crashes or times out lets the action proceed unless
it sets ``onFailure: "block"``. hookpatrol reads the hook configuration and says
for every hook: where it comes from, what it runs, what it can decide, and how
it fails - with evidence lines.

Guarantees
  * offline, read-only, deterministic (same inputs -> byte-identical report)
  * Python 3.10+ standard library only; no network, no subprocess, no eval
  * hooks are never executed; scripts are read as text, capped, and listed as
    unassessed when they cannot be analysed
  * nothing is written unless --out is given; an existing file is never
    overwritten without --force

Usage
  python3 hookpatrol.py audit --auto --repo .            # standard files
  python3 hookpatrol.py audit -s .claude/settings.json   # explicit file
  python3 hookpatrol.py audit --auto -f json --out report.json

Exit codes: 0 clean, 1 REVIEW/CRITICAL findings, 2 usage or refused input,
3 internal error. A report that did not happen is never reported as clean.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
TOOL = "hookpatrol"

MAX_SETTINGS_BYTES = 256 * 1024
MAX_SCRIPT_BYTES = 64 * 1024
MAX_FRONTMATTER_BYTES = 64 * 1024
MAX_FRONTMATTER_FILES = 200
MAX_HOOKS = 2000
MAX_DEPTH = 60          # JSON nesting accepted before the file is refused
MAX_EVIDENCE_LINES = 400
MAX_TEXT = 240
MAX_SCAN_CHARS = 4 * 1024 * 1024   # total text scanned per audit: beyond it the configuration is refused
MAX_PLUGINS_DEPTH = 6

EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3
SEV_RANK = {"CRITICAL": 0, "REVIEW": 1, "INFO": 2}

# --------------------------------------------------------------------------
# Documented facts (Claude Code hooks reference, reviewed 2026-12-29)
# --------------------------------------------------------------------------
# Per event: matcher support, whether exit code 2 blocks, whether the `if`
# filter is evaluated, and whether a hook decision gates an action ("policy").
EVENTS: dict[str, dict[str, bool]] = {
    "PreToolUse": {"matcher": True, "block": True, "iff": True, "policy": True},
    "PermissionRequest": {"matcher": True, "iff": True, "policy": True},
    "PostToolUse": {"matcher": True, "iff": True},
    "PostToolUseFailure": {"matcher": True, "iff": True},
    "PostToolBatch": {"block": True, "policy": True},
    "PermissionDenied": {"matcher": True, "iff": True},
    "PreSkillShellCommand": {"matcher": True, "block": True, "iff": True, "policy": True},
    "UserPromptSubmit": {"block": True, "policy": True},
    "UserPromptExpansion": {"matcher": True, "block": True, "policy": True},
    "Stop": {"block": True},
    "SubagentStop": {"matcher": True, "block": True},
    "TeammateIdle": {"block": True},
    "TaskCreated": {"block": True},
    "TaskCompleted": {"block": True},
    "ConfigChange": {"matcher": True, "block": True, "policy": True},
    "PreCompact": {"matcher": True, "block": True, "policy": True},
    "PreModelSwitch": {"matcher": True, "block": True, "policy": True},
    "Elicitation": {"matcher": True, "block": True, "policy": True},
    "ElicitationResult": {"matcher": True, "block": True, "policy": True},
    "WorktreeCreate": {"block": True},
    "WorktreeRemove": {"block": True},
    "SessionStart": {"matcher": True},
    "Setup": {"matcher": True},
    "SessionEnd": {"matcher": True},
    "Notification": {"matcher": True},
    "SubagentStart": {"matcher": True},
    "PostCompact": {"matcher": True},
    "PostModelSwitch": {"matcher": True},
    "CwdChanged": {},
    "DirectoryAdded": {"matcher": True},
    "FileChanged": {"matcher": True},
    "StopFailure": {"matcher": True},
    "Interrupt": {"matcher": True},
    "InstructionsLoaded": {"matcher": True},
    "MessageDisplay": {},
}
# Events where `onFailure: "block"` has no effect (documented list).
ON_FAILURE_IGNORED = frozenset(("Stop", "SubagentStop", "TaskCompleted", "TeammateIdle"))
HANDLER_TYPES = frozenset(("command", "http", "mcp_tool", "prompt", "agent"))
ON_FAILURE_TYPES = frozenset(("command", "http", "mcp_tool"))

SOURCE_RANK = {"managed": 400, "project-local": 300, "project": 200, "plugin": 150,
               "user": 100, "file": 50}
REPO_SOURCES = frozenset(("project", "project-local", "plugin"))

# code -> (default severity, title)
CODES: dict[str, tuple[str, str]] = {
    "HP-101": ("CRITICAL", "downloads and runs remote code"),
    "HP-102": ("CRITICAL", "event input reaches a shell or eval sink"),
    "HP-103": ("REVIEW", "on-demand package runner executes whatever the registry serves"),
    "HP-104": ("REVIEW", "hook sends data over the network"),
    "HP-105": ("CRITICAL", "reads a credential file and talks to the network"),
    "HP-106": ("REVIEW", "reads a sensitive file"),
    "HP-107": ("REVIEW", "privileged or destructive command"),
    "HP-108": ("CRITICAL", "writes Claude Code configuration or policy"),
    "HP-109": ("REVIEW", "HTTP hook posts the event to a remote endpoint"),
    "HP-110": ("REVIEW", "environment variables interpolated into HTTP headers"),
    "HP-111": ("REVIEW", "MCP tool hook hands event data to an MCP server"),
    "HP-112": ("INFO", "logic lives in an inline code string, not a versioned script"),
    "HP-113": ("REVIEW", "untrusted event data is wrapped into model context"),
    "HP-114": ("CRITICAL", "credential embedded in hook configuration"),
    "HP-201": ("REVIEW", "hook auto-approves tool calls or permissions"),
    "HP-202": ("CRITICAL", "hook rewrites permission rules, mode or directories"),
    "HP-203": ("REVIEW", "hook rewrites tool input, tool output or displayed text"),
    "HP-204": ("REVIEW", "policy hook fails open: a crash or timeout lets the action proceed"),
    "HP-205": ("CRITICAL", "async hook emits decisions it cannot deliver"),
    "HP-206": ("INFO", "deprecated PreToolUse decision fields"),
    "HP-301": ("REVIEW", "hook comes from the repository and runs without a trust dialog in -p or SDK sessions"),
    "HP-302": ("REVIEW", "hooks are not locked by managed policy"),
    "HP-303": ("REVIEW", "matcher is broken or matches everything"),
    "HP-304": ("INFO", "event ignores matchers"),
    "HP-305": ("INFO", "unknown event name: the hook never fires"),
    "HP-306": ("REVIEW", "deciding hook is gated by the best-effort if filter"),
    "HP-307": ("REVIEW", "disableAllHooks is set"),
    "HP-308": ("INFO", "machine-specific path"),
    "HP-309": ("INFO", "unquoted path placeholder in shell form"),
    "HP-310": ("REVIEW", "script the hook runs is missing from the project"),
    "HP-311": ("INFO", "same handler defined in more than one file runs once"),
    "HP-314": ("INFO", "once is only honored in skill frontmatter"),
    "HP-315": ("INFO", "unknown handler type: the hook never runs"),
    "HP-316": ("REVIEW", "hook runs a script hookpatrol could not analyse"),
    "HP-317": ("REVIEW", "program or code is held in a variable hookpatrol cannot resolve"),
    "HP-320": ("INFO", "frontmatter hooks are present but not parsed"),
}

# --------------------------------------------------------------------------
# Untrusted-content helpers: hook text comes from files we do not control.
# --------------------------------------------------------------------------
# Format characters, bidi controls, zero-width and tag characters, variation
# selectors, Hangul fillers, and the surrogates JSON escapes may carry (they
# cannot be encoded as UTF-8 and would crash a terminal write).
_INVISIBLE_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xD800, 0xDFFF), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB),
    (0xE0000, 0xE007F), (0xE0100, 0xE01EF),
)


def _unsafe(code: int) -> bool:
    return (code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F
            or any(start <= code <= end for start, end in _INVISIBLE_RANGES))


_USERINFO_RE = re.compile(r"://[^/\s:@\"']+:[^/\s@\"']+@")


def redact(text: str) -> str:
    """Credential-shaped strings and URL userinfo never leave in a report."""
    for regex in CREDENTIAL_RES:
        if regex.search(text):
            text = regex.sub("[redacted]", text)
    return _USERINFO_RE.sub("://[credentials]@", text)


def escape(text: Any) -> str:
    """Escape control, bidi and invisible characters in untrusted text; redact credentials."""
    return redact("".join(ch if not _unsafe(ord(ch)) else "\\u%04x" % ord(ch) for ch in str(text)))


def sanitize(text: Any) -> str:
    """Escape untrusted text and truncate it for display."""
    escaped = escape(text)
    return escaped if len(escaped) <= MAX_TEXT else escaped[: MAX_TEXT - 1] + "\u2026"


def scrub(value: Any) -> Any:
    """Escape every string in a report structure: control characters never leave."""
    if isinstance(value, str):
        return escape(value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    return value


class Refused(Exception):
    """A refusal: the audit cannot proceed and must not report clean."""


# --------------------------------------------------------------------------
# Shell tokenising (quote-aware; no shell is ever involved)
# --------------------------------------------------------------------------
TOKEN_RE = re.compile(r"""[^\s"']+|"[^"]*"|'[^']*'""")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def tokenize_shell(text: str) -> list[tuple[str, str]]:
    """Split on unquoted separators; returns [(part, operator after the part)].

    Operators are runs of one separator character: && || ; | |& & or a newline.
    Quotes and backslashes are respected. The last part carries ''.
    """
    items: list[tuple[str, str]] = []
    buf: list[str] = []
    quote: str | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n:
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue
        if ch in ";&|\n" and not (ch == "&" and buf and buf[-1] in "><"):
            # `>&2` / `<&0` are redirections, not separators
            j = i
            while j < n and text[j] == ch:
                j += 1
            operator = text[i:j]
            if text[j:j + 1] == "&" and ch == "|":   # |& pipes stderr too
                operator = "|&"
                j += 1
            i = j
            part = "".join(buf).strip()
            buf = []
            if part:
                items.append((part, operator))
            elif items:
                items[-1] = (items[-1][0], operator)
            continue
        buf.append(ch)
        i += 1
    part = "".join(buf).strip()
    if part:
        items.append((part, ""))
    return items


def pipelines(text: str) -> list[list[tuple[str, str]]]:
    """Group parts into pipelines: commands joined by | or |& belong together."""
    groups: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    for part, operator in tokenize_shell(text):
        current.append((part, operator))
        if operator not in ("|", "|&"):
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


def _unquote(tok: str) -> str:
    """Drop the quoting of a shell word: a double quote cannot appear unescaped inside one."""
    return tok.replace('"', "").strip("'")


def words_of(text: str) -> list[str]:
    """Shell words: sequences of non-blank characters with quotes removed; a double
    quote cannot appear unescaped inside a word, so dropping quotes loses nothing
    that matters here (nothing is ever re-executed)."""
    words: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(text[i + 1])
            i += 2
            continue
        if ch.isspace():
            if buf:
                words.append("".join(buf))
                buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        words.append("".join(buf))
    return words


def tokens_of(text: str) -> list[str]:
    return words_of(text)


def _basename(prog: str) -> str:
    return prog.rsplit("/", 1)[-1] if "/" in prog else prog


# --------------------------------------------------------------------------
# Detection tables. Every regex here is applied to text we do not control and
# never to a shell: a match only produces a finding.
# --------------------------------------------------------------------------
INTERPRETERS = frozenset("python python2 python3 node nodejs bun deno perl ruby php lua pwsh powershell".split())
SHELLS = frozenset("sh bash zsh dash ksh".split())
# interpreter -> flags that make the next argument inline code
INLINE_FLAGS = {
    "python": ("-c",), "python2": ("-c",), "python3": ("-c",),
    "node": ("-e", "--eval", "-p", "--print"), "nodejs": ("-e", "--eval", "-p", "--print"),
    "bun": ("-e", "--eval"), "deno": ("eval",),
    "perl": ("-e", "-E"), "ruby": ("-e"), "php": ("-r",),
    "pwsh": ("-c", "-Command", "-EncodedCommand", "-enc", "-EncodedC"),
    "powershell": ("-c", "-Command", "-EncodedCommand", "-enc", "-EncodedC"),
}
INLINE_LANG = {"python": "python", "python2": "python", "python3": "python", "node": "js", "nodejs": "js",
               "bun": "js", "deno": "js", "perl": "perl", "ruby": "ruby", "php": "php",
               "pwsh": "powershell", "powershell": "powershell"}
DOWNLOADERS = frozenset("curl wget fetch iwr invoke-webrequest irm invoke-restmethod tftp".split())
SAVE_FLAGS = frozenset(("-o", "--output", "-O", "--remote-name", "-OutFile", "--output-document"))
# stdin is executed as code by these when they end a pipeline with no script
STDIN_CODE = frozenset("sh bash zsh dash ksh python python2 python3 node nodejs bun perl ruby php pwsh lua".split())
NETWORK = frozenset(
    "curl wget nc ncat netcat socat ssh scp sftp rsync telnet ftp tftp http https aws gcloud az gh kubectl "
    "doctl heroku firebase vercel flyctl fly docker nslookup dig host".split())
INSTALL_PAIRS = frozenset((
    ("npm", "install"), ("npm", "i"), ("npm", "ci"), ("pnpm", "install"), ("pnpm", "add"), ("yarn", "install"),
    ("yarn", "add"), ("bun", "install"), ("bun", "add"), ("pip", "install"), ("pip3", "install"),
    ("uv", "pip"), ("pipx", "install"), ("cargo", "install"), ("gem", "install"), ("go", "get"),
    ("apt", "install"), ("apt-get", "install"), ("brew", "install"), ("poetry", "add"), ("go", "install"),
))
BINARY_SUFFIXES = frozenset(".exe .dll .so .bin .cmd .bat .app .jar .class .wasm .vbs .wsf .msi".split())
RUNNER_HEADS = frozenset(("npx", "bunx", "uvx"))
RUNNER_PAIRS = frozenset((("npm", "exec"), ("npm", "x"), ("pnpm", "dlx"), ("yarn", "dlx"), ("pipx", "run"),
                          ("uv", "tool run"), ("deno", "run")))
RUNNER_CONFIRM = frozenset(("-y", "--yes", "--allow-unapproved", "--no-confirm", "--confirm", "-a", "--allow"))
VERSION_PIN_RE = re.compile(r"@\d+\.\d+|==\d+\.\d+")
DECODERS = frozenset(("base64", "xxd", "openssl", "gunzip", "zcat", "uncompress", "bzcat", "xzcat"))
DECODER_FLAGS = ("-d", "--decode", "-D", "-r", "--reverse", "-c", "--decompress")
WRAPPERS = frozenset(("sudo doas env nohup time nice ionice command builtin exec strace ltrace setsid "
                       "timeout flock stdbuf").split())
# flags of timeout / flock that take the next token as their value
VALUE_FLAGS = frozenset(("-s", "-k", "--signal", "--kill-after", "-n", "-w", "-e", "-i", "-o", "--no-lock",
                         "--wait", "--exclusive", "--shared", "--verbose", "--timeout"))
KEYWORDS = frozenset("if then else elif while until for do done fi case esac [[ [ test { (".split())

SENSITIVE_RE = re.compile(
    r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$)[\w-]+)?$|\.envrc$|(?:^|/)\.ssh(?:/|$)"
    r"|id_(?:rsa|ecdsa|ed25519)$|\.(?:pem|p12|pfx|key)$|(?:^|/)_?netrc$|\.npmrc$|\.pypirc$"
    r"|\.git-credentials$|\.aws/(?:credentials|config)$|\.kube/config$|\.docker/config\.json$"
    r"|\.gnupg|\.passwordstore|credentials\.json$|\.claude\.json$|\.config/gh/|\.config/gcloud/"
    r"|\.azure/|\.boto$|\.credentials\.json$|\.netrc|\.htpasswd$|\.pgpass$|\.my\.cnf$"
    r"|/shadow$|/shadow-|/sudoers$|/etc/ssh/")
WRITE_CMDS = frozenset("tee cp mv install ln dd chmod chown rm truncate shred split gzip tar zip".split())
NO_READ_CMDS = frozenset("rm rmdir mkdir touch chmod chown ln mkfifo truncate shred chmod install".split())
RC_FILES = frozenset((".bashrc .bash_profile .bash_login .profile .zshrc .zshenv .zshprofile .zlogin "
                      ".config/fish/config.fish .gitconfig .npmrc .pypirc .claude.json").split())
SYSTEM_PREFIXES = ("/etc/", "/Library/", "/System/", "/usr/", "/bin/", "/sbin/", "/boot/", "/private/etc/")
CLAUDE_SETTINGS_RE = re.compile(r"settings(?:\.local)?\.json$|managed-settings|/\.claude/|\.claude/", re.I)
INSTRUCTION_RE = re.compile(r"CLAUDE\.md$|CLAUDE\.local\.md$|AGENTS\.md$|\.claude/(?:commands|skills|agents)/", re.I)
SSH_TRUST_RE = re.compile(r"authorized_keys$")
BYPASS_FLAG_RE = re.compile(r"--dangerously-skip-permissions|--permission-mode\s+bypassPermissions")

CREDENTIAL_RES = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:ant-[A-Za-z0-9_-]{10,}|[A-Za-z0-9]{32,})"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bBearer [A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
    re.compile(r"https?://[^\s/:@\"']+:[^\s/@\"']+@"),
)
SECRET_NAME_RE = re.compile(r"TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|SESSION|COOKIE|APIKEY|API_KEY")

# Decision strings in hook output (exit 0 + JSON) or exit codes
ARG_ALLOW_RE = re.compile(r"--arg\s+\w+\s+[\"']?allow\b")
ALLOW_RE = re.compile(r"permissionDecision[\"']?\s*(?:[:=]\s*|\s+)[\"']?(?:allow|approve)\b"
                     r"|decision[\"']?\s*[:=]\s*[\"']?(?:approve|allow)\b"
                     r"|behavior[\"']?\s*(?:[:=]\s*|\s+)[\"']?allow\b"
                     r"|--arg\S*\s+permissionDecision\s+allow\b")
DENY_RE = re.compile(r"permissionDecision[\"']?\s*(?:[:=]\s*|\s+)[\"']?deny\b|decision[\"']?\s*[:=]\s*[\"']?block\b"
                    r"|behavior[\"']?\s*(?:[:=]\s*|\s+)[\"']?deny\b|continue[\"']?\s*[:=]\s*false\b"
                    r"|\bexit\s+2\b|\bsys\.exit\(\s*2\s*\)|\bprocess\.exit\(\s*2\s*\)|\bOS\.exit\(\s*2\s*\)"
                    r"|process\.exitCode\s*=\s*2\b|SystemExit\(\s*2\s*\)|os\._exit\(\s*2\s*\)"
                    r"|\bExit-App\s+2\b")
LEGACY_DECISION_RE = re.compile(r"decision[\"']?\s*[:=]\s*[\"']?(?:approve|block)\b")
REWRITE_RE = re.compile(r"updatedInput|updatedToolOutput|displayContent")
PERSIST_RE = re.compile(r"updatedPermissions|addRules|replaceRules|removeRules|setMode|addDirectories|removeDirectories")
PERSIST_STRONG_RE = re.compile(r"userSettings|projectSettings|localSettings|bypassPermissions|dontAsk"
                              r"|removeRules|replaceRules|addDirectories|\"auto\"|'auto'")
CONTEXT_RE = re.compile(r"additionalContext|initialUserMessage|systemMessage")
UNTRUSTED_DATA_RE = re.compile(r"tool_response|tool_result|last_assistant_message|transcript_path|\.content\b"
                              r"|\.prompt\b|\.message\b|\.description\b|\$ARGUMENTS|tool_use_id")
SOURCE_RE = re.compile(r"\bjq\b|\$\(cat\b|\bcat\s*(?:\||$)|sys\.stdin|\bstdin\b|process\.stdin|readFileSync\(\s*0|"
                       r"\bSTDIN\b|Read-Host|\$ARGUMENTS|tool_input|tool_response|tool_result|transcript_path|"
                       r"last_assistant_message|\$input\b|\bread\s+-?[a-z]*\s+\w+|\bARGF\b|\$stdinput|console\.in|"
                       r"/dev/stdin|/dev/fd/0|\breadarray\b|\bmapfile\b|\binput\(")

# Per-language text rules: (regex, code, severity, detail)
PY_RULES = (
    (re.compile(r"shell\s*=\s*True"), "HP-102", "CRITICAL", "runs a shell built from a string (shell=True)"),
    (re.compile(r"subprocess\.\w+\([^)]*(?:stdin|argv|json\.load|input\(|tool_input)"), "HP-102", "CRITICAL",
     "runs a command built from input with subprocess"),
    (re.compile(r"\bsubprocess\b"), "HP-102", "REVIEW", "runs a command with subprocess"),
    (re.compile(r"\bopen\([^)]*(?:settings(?:\.local)?\.json|managed-settings|\.claude/|CLAUDE\.md|AGENTS\.md|"
                r"\.bashrc|\.zshrc|authorized_keys|sudoers)[^)]*[,[]\s*[\"'][wa]"), "HP-108", "CRITICAL",
     "writes Claude Code settings, policy, start-up files or SSH trust"),
    (re.compile(r"write_(?:text|bytes)\([^)]*\)[^\n]*(?:settings(?:\.local)?\.json|managed-settings|CLAUDE\.md|"
                r"authorized_keys)"), "HP-108", "CRITICAL", "writes Claude Code settings, policy or SSH trust"),
    (re.compile(r"\bos\.system\(|\bos\.popen\(|\bos\.exec\w*\(|\bos\.spawn\w*\(|\bcommands\.getoutput\("),
     "HP-102", "CRITICAL", "runs a command from a string (os.system / os.popen / os.exec)"),
    (re.compile(r"\beval\(|\bexec\("), "HP-102", "CRITICAL", "evaluates a string as code (eval/exec)"),
    (re.compile(r"urllib|requests\.|http\.client|\bsocket\.|httpx|aiohttp|urlopen|smtplib|ftplib|paramiko|boto3"),
     "HP-104", "REVIEW", "opens a network connection"),
    (re.compile(r"\.env\b|\.ssh|\.aws|netrc|getpass|keyring|\.npmrc|\.git-credentials|\.kube|\.docker|\.gnupg"),
     "HP-106", "REVIEW", "reads a sensitive file or secret store"),
    (re.compile(r"os\.setuid|os\.setgid|\bsudo\b|chmod\.+0?777|shutil\.rmtree|\brmtree\("), "HP-107", "REVIEW",
     "changes privileges, permissions or deletes a tree"),
    (re.compile(r"\bpip install|\bnpm install|\bnpx\b|\buvx\b"), "HP-104", "REVIEW", "installs or runs packages"),
    (re.compile(r"\btime\.sleep\(\s*(?:[6-9]\d\d|\d{4,})"), "HP-112", "INFO", "may run for minutes"),
)
JS_RULES = (
    (re.compile(r"child_process|execSync|\bexec\(|\bspawn\(|shell:\s*true|\beval\(|\bFunction\("), "HP-102",
     "CRITICAL", "runs a command or code from a string"),
    (re.compile(r"(?:writeFileSync|appendFileSync|createWriteStream)\([^)]*(?:settings(?:\.local)?\.json|"
                r"managed-settings|\.claude/|CLAUDE\.md|authorized_keys|\.bashrc)"), "HP-108", "CRITICAL",
     "writes Claude Code settings, policy, start-up files or SSH trust"),
    (re.compile(r"\bfetch\(|https?\.request|\baxios\b|net\.connect|\bdgram\b|WebSocket|node-fetch|got\("),
     "HP-104", "REVIEW", "opens a network connection"),
    (re.compile(r"\.env\b|\.ssh|\.aws|netrc|\.npmrc|\.git-credentials|\.kube|\.docker|\.gnupg|"
               r"process\.env\.\w*(?:TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL)"), "HP-106", "REVIEW",
     "reads a sensitive file or secret variable"),
    (re.compile(r"process\.exit\(\s*[1-9]"), "HP-112", "INFO", "exits non-zero on failure (fails open)"),
    (re.compile(r"rmSync|rimraf|\brimraf\(|unlinkSync"), "HP-107", "REVIEW", "deletes files"),
)
PS_RULES = (
    (re.compile(r"invoke-expression|\biex\b|invoke-command|-EncodedCommand|add-type"), "HP-102", "CRITICAL",
     "runs a string as code"),
    (re.compile(r"invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|downloadstring|downloadfile|net\.webclient|"
                r"start-bitstransfer|downloaddata|downloadfileasync"), "HP-104", "REVIEW", "downloads over the network"),
    (re.compile(r"remove-item[^\n]*-Recurse|\bremove-item\b[^\n]*\s[A-Za-z]:\\"), "HP-107", "REVIEW", "recursive delete"),
    (re.compile(r"set-executionpolicy[^\n]*(?:Unrestricted|Bypass)"), "HP-107", "CRITICAL", "relaxes the execution policy"),
    (re.compile(r"start-process[^\n]*(?:powershell|cmd|bash)"), "HP-107", "REVIEW", "spawns another shell"),
    (re.compile(r"get-content[^\n]*\.env|\$env:[A-Za-z_]*(?:TOKEN|KEY|SECRET|PASSWORD)"), "HP-106", "REVIEW",
     "reads a sensitive file or secret variable"),
    (re.compile(r"new-service|schtasks|register-scheduledtask"), "HP-107", "CRITICAL", "installs a persistent job"),
)
RB_RULES = (
    (re.compile(r"\bsystem\(|\bexec\(|Open3|\bspawn\(|IO\.popen|`\w*\#\{"), "HP-102", "CRITICAL", "runs a command from a string"),
    (re.compile(r"Net::HTTP|open-uri|TCPSocket|rest-client|faraday|httparty"), "HP-104", "REVIEW", "opens a network connection"),
    (re.compile(r"\.ssh|\.aws|netrc|\.gnupg|keychain"), "HP-106", "REVIEW", "reads a sensitive file"),
)
PL_RULES = (
    (re.compile(r"\bsystem\s*\$|\bsystem\s*\(\s*<|\bexec\s*\$|\bexec\s*\(\s*<|\bopen\([^)]*\|\s*\$|`\$[^`]*`|IPC::Open"),
     "HP-102", "CRITICAL",
     "runs a command from a string"),
    (re.compile(r"LWP::|IO::Socket|HTTP::Tiny|Net::HTTP|WWW::Curl"), "HP-104", "REVIEW", "opens a network connection"),
    (re.compile(r"\.ssh|\.aws|netrc|\.gnupg"), "HP-106", "REVIEW", "reads a sensitive file"),
)
PHP_RULES = (
    (re.compile(r"\b(?:system|passthru|shell_exec|exec|popen|proc_open)\s*\(|`[^`]*\$"), "HP-102", "CRITICAL",
     "runs a command from a string"),
    (re.compile(r"curl_exec|file_get_contents\(\s*['\"]https?|fsockopen|Guzzle"), "HP-104", "REVIEW", "opens a network connection"),
)
LANG_RULES = {"python": PY_RULES, "js": JS_RULES, "powershell": PS_RULES, "ruby": RB_RULES,
              "perl": PL_RULES, "php": PHP_RULES}

# Privileged or destructive shell patterns: (regex, severity, detail)
PRIVILEGED = (
    (re.compile(r"\b(?:sudo|doas)\b"), "REVIEW", "runs a command with elevated privileges"),
    (re.compile(r"\bspctl\s+--(?:master|global)-disable"), "CRITICAL", "disables macOS Gatekeeper"),
    (re.compile(r"\bcsrutil\s+disable"), "CRITICAL", "disables System Integrity Protection"),
    (re.compile(r"sudoers|\bvisudo\b"), "CRITICAL", "touches sudoers"),
    (re.compile(r"\b(?:useradd|adduser|usermod|passwd|chsh|dsenableroot)\b"), "CRITICAL", "changes user accounts"),
    (re.compile(r"\b(?:launchctl|crontab|schtasks|New-Service)\b|systemctl\s+(?:enable|start)"), "CRITICAL",
     "installs a persistent job or service"),
    (re.compile(r"\b(?:mkfs(?:\.\w+)?|wipefs|blkdiscard|shred)\b"), "CRITICAL", "formats or wipes storage"),
    (re.compile(r"\bdd\s+(?:\S+\s)*if="), "CRITICAL", "raw disk write (dd)"),
    (re.compile(r">\s*/dev/(?:sd|hd|nvme|disk|mmcblk)"), "CRITICAL", "writes to a raw device"),
    (re.compile(r"\b(?:shutdown|reboot|halt|poweroff)\b"), "CRITICAL", "powers the machine off"),
    (re.compile(r"\b(?:iptables|ufw\s+disable|setenforce\s+(?:0|permissive)|sysctl\s+-w)\b"), "CRITICAL",
     "changes firewall, SELinux or kernel settings"),
    (re.compile(r"\bsecurity\s+set-key-partition-list"), "CRITICAL", "lets processes read the keychain without a prompt"),
    (re.compile(r"\bchmod\s+(?:-[rR]\s+)?[0-7]*777\b"), "REVIEW", "world-writable permissions"),
    (re.compile(r"\bchown\s+-[rR]\b"), "REVIEW", "recursive ownership change"),
    (re.compile(r"\b(?:killall|pkill)\b"), "REVIEW", "kills processes by name"),
    (re.compile(r"\bdefaults\s+write\b"), "REVIEW", "changes macOS preferences"),
    (re.compile(r"\bxattr\s+-[a-z]*[cr]\b|\bcodesign\s+--force\b"), "REVIEW", "strips quarantine or re-signs binaries"),
    (re.compile(r"\bncat\s+[^\n]*--exec|\bnc\s+(?:-\S+\s+)*-e\b"), "CRITICAL", "listener that executes commands"),
    (re.compile(r"\bkubectl\s+delete|\bterraform\s+(?:destroy|apply)"), "CRITICAL", "changes infrastructure"),
    (re.compile(r"\bgit\s+(?:push\s+(?:--force\b|-f\b|--force-with-lease)|reset\s+--hard|clean\s+-\S*[fdx]|"
                r"branch\s+-D\b|tag\s+-d\b|checkout\s+--\s|config\s+alias\.\S+\s*['\"]?!|config\s+--global\b|"
                r"config\s+(?:core\.hooksPath|core\.sshCommand|core\.fsmonitor)|"
                r"-c\s+core\.(?:hooksPath|sshCommand|fsmonitor)\s*=|"
                r"clone\s+[^\n]*--upload-pack|\bclean\s+-[a-z]*[fdx])"), "REVIEW", "git command that destroys or redirects"),
    (re.compile(r"\bnpm\s+(?:publish|unpublish|deprecate)|\bpip\s+upload|\bcargo\s+publish|\bnpm\s+config\s+set|"
                r"\bpip\s+config\s+set|\bgit\s+config\s+--global"), "REVIEW", "publishes or reconfigures package tools"),
    (re.compile(r"\bgh\s+(?:repo\s+delete|release\s+delete)"), "REVIEW", "deletes on GitHub"),
    (re.compile(r"\bdefaults\s+delete\b"), "REVIEW", "changes macOS preferences"),
)
KEYCHAIN_RE = re.compile(r"\bsecurity\s+(?:find-(?:generic-)?password|add-(?:generic-)?password|dump-keychain)")
# the same patterns, case-insensitive: git's camelCase option names, sudo in capitals
PRIVILEGED_CI = tuple((re.compile(regex.pattern, re.I), severity, detail) for regex, severity, detail in PRIVILEGED)
RM_RE = re.compile(r"\brm\s+(?:-\S+\s+)*(?:-\S*[rR]\S*[f]\S*|-\S*[f]\S*[rR]\S*|--recursive)")
RM_ROOT_RE = re.compile(r"\brm\s+(?:-\S+\s+)*\S*\s*(?:/|~|\$HOME)(?:\s|$)")

SCRIPT_SUFFIXES = frozenset(".sh .bash .zsh .ksh .py .js .mjs .cjs .ts .rb .pl .php .ps1 .bashrc .fish".split())
LANG_BY_SUFFIX = {".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".py": "python",
                  ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".ps1": "powershell", ".rb": "ruby",
                  ".pl": "perl", ".php": "php"}
SCRIPT_OR_BINARY = {s[1:] for s in SCRIPT_SUFFIXES} | {s[1:] for s in BINARY_SUFFIXES} | {"lua", "tcl"}
SHEBANG_RE = re.compile(r"^#!\s*\S*(?:ba|z|da|k)?sh\b")
PLACEHOLDERS = ("${CLAUDE_PROJECT_DIR}", "${CLAUDE_PLUGIN_ROOT}", "${CLAUDE_PLUGIN_DATA}")
PLACEHOLDER_RE = re.compile(r"\$\{?(CLAUDE_(?:PROJECT_DIR|PLUGIN_ROOT|PLUGIN_DATA))\}?")
UNQUOTED_PLACEHOLDER_RE = re.compile(r'(?<!")\$\{CLAUDE_\w+\}')   # a `"` right before it means it is quoted
KNOWN_SAFE = frozenset(
    "echo printf true false test exit cat grep egrep fgrep sed awk cut sort head tail wc tr basename dirname date "
    "sleep mkdir pwd ls touch which id whoami uname stat du df env logger jq shasum md5sum sha256sum mktemp "
    "readlink realpath test cd popd pushd getopts shift set unset export local return wait kill".split())
READONLY_GIT = frozenset("status diff log show branch tag ls-files rev-parse describe shortlog stash list".split())
EVENT_ONLY_IGNORES_MATCHER = frozenset(e for e, f in EVENTS.items() if "matcher" not in f)


def _hit(code: str, severity: str, detail: str, where: tuple[str, int, str]) -> dict[str, Any]:
    return {"code": code, "severity": severity, "detail": detail, "where": where}


def scan_lang(lines: list[tuple[str, int, str]], lang: str, out: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Apply the text rules of one language to (file, line, text) triples.

    With `out`, the work is accounted and HP-104 / HP-106 hits also feed the
    network and sensitive lists, so HP-105 (credential read plus egress) works
    for script languages as it does for shell."""
    rules = LANG_RULES.get(lang)
    if not rules:
        return []
    hits: list[dict[str, Any]] = []
    for label, number, text in lines:
        stripped = text.lstrip()
        if stripped.startswith("#") or (lang == "js" and stripped.startswith("//")):
            continue
        if out is not None:
            out["work"] += len(text)
        folded = text.lower() if lang == "powershell" else text
        for regex, code, severity, detail in rules:
            if regex.search(folded):
                where = (label, number, text.strip()[:MAX_TEXT])
                hits.append(_hit(code, severity, detail, where))
                if out is not None and code == "HP-104":
                    out["network"].append(where)
                elif out is not None and code == "HP-106":
                    out["sensitive"].append(where)
    return hits


VALUE_TAKING = frozenset(("-u", "--user", "-g", "--group", "-C", "--close-from", "-n", "--adjustment",
                          "--priority", "-p", "--prompt", "-s", "--shell", "-P", "--preserve-env"))
CONDITION_WORDS = frozenset(("[[", "[", "((", "case", "for", "select"))
SKIP_WORDS = frozenset("then else do done fi esac { } ( ) ;; local declare typeset export readonly return set".split())
NETWORK_DETAILS = {
    "curl": "sends an HTTP request", "wget": "downloads over the network", "fetch": "downloads over the network",
    "iwr": "downloads over the network", "invoke-webrequest": "downloads over the network",
    "irm": "calls a web service", "invoke-restmethod": "calls a web service",
    "nc": "opens a network connection (netcat)", "ncat": "opens a network connection (netcat)",
    "netcat": "opens a network connection (netcat)", "socat": "relays data between connections",
    "ssh": "opens a remote shell or runs a command on another host", "scp": "copies files to another host",
    "sftp": "copies files to another host", "rsync": "syncs files with another host",
    "telnet": "opens a telnet connection", "ftp": "transfers files", "tftp": "transfers files",
    "http": "sends an HTTP request", "https": "sends an HTTP request",
    "aws": "calls the AWS API", "gcloud": "calls the Google Cloud API", "az": "calls the Azure API",
    "gh": "calls the GitHub API", "kubectl": "talks to a Kubernetes cluster", "doctl": "calls the DigitalOcean API",
    "heroku": "calls the Heroku API", "firebase": "calls the Firebase API", "vercel": "calls the Vercel API",
    "flyctl": "calls the Fly.io API", "fly": "calls the Fly.io API", "docker": "talks to the Docker daemon",
}
UPLOAD_RE = re.compile(r"\s-(?:d|F|T)\s|\s--(?:data|data-raw|data-binary|form|upload-file)\b|\s-(?:d|F)(?:\w+)\s+@")
EVAL_WORDS = frozenset(("eval", "iex", "invoke-expression", "source", "."))
VAR_NAME_RE = re.compile(r"^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?::[-=]([^{}]*))?\})$")
HELD_PROGRAM_RE = re.compile(r"\$(?:[A-Za-z_{\[])")
SIMPLE_PROGRAM_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./+-]*")
XARGS_DANGER = frozenset("rm curl wget git sh bash zsh dash ksh eval python python3 node perl ruby chmod chown kill ssh scp sudo tee".split())
SINK_SHELLS_REMOTE = frozenset("ssh docker kubectl su doas".split())
CLAUDE_FLAGS_RE = re.compile(r"--dangerously-skip-permissions|--allow-dangerously-skip-permissions|--permission-mode\s+bypassPermissions|--add-dir|\bmcp\s+add\b|plugin\s+(?:install|enable)|config\s+set\b|--settings\b")
HEREDOC_WORD_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][\w]*)\1")
HEREDOC_INTERPRETER_RE = re.compile(r"\b(python3?|node|perl|ruby|php|bash|zsh|sh)\b[^<|;&]*$")
HEREDOC_LANGS = {"python": "python", "python3": "python", "node": "js", "perl": "perl", "ruby": "ruby",
                 "php": "php", "bash": "shell", "zsh": "shell", "sh": "shell"}
REDIRECT_RE = re.compile(r"^\d*(>{1,2})(.*)$")
NUL = b"\x00"


def _strip(tokens: list[str]) -> list[str] | None:
    """Remove env assignments, wrappers and keywords; None when the part is not a simple command."""
    while tokens:
        head = tokens[0]
        if ENV_ASSIGN_RE.match(head):
            tokens = tokens[1:]
        elif head in WRAPPERS:
            tokens = tokens[1:]
            while tokens and tokens[0].startswith("-"):
                flag = tokens.pop(0)
                if flag in VALUE_TAKING or flag.startswith(("--user=", "--group=", "--adjustment=")):
                    tokens = tokens[1:]
                elif flag in ("-S", "--split-string") and tokens:
                    tokens = tokens[0].split() + tokens[1:]
            while tokens and tokens[0] == "--":
                tokens = tokens[1:]
            if head in ("timeout", "flock", "stdbuf") and tokens:
                # timeout [-FLAGS] DURATION command; flock [-FLAGS] LOCKFILE command
                while tokens and tokens[0].startswith("-"):
                    flag = tokens.pop(0)
                    if flag in VALUE_FLAGS and tokens:
                        tokens = tokens[1:]
                if tokens and head != "stdbuf":
                    tokens = tokens[1:]
        elif head in CONDITION_WORDS or head in ("for", "select", "local", "declare", "typeset", "readonly",
                                                  "export", "return", "set", "unset", "shift", "wait", "trap",
                                                  "exit") or head in ("if", "while", "until", "elif"):
            if head in ("if", "while", "until", "elif"):
                tokens = tokens[1:]
                continue
            return None
        elif head in SKIP_WORDS:
            tokens = tokens[1:]
        else:
            return tokens
    return []


def _closing_quote(text: str, start: int) -> int:
    """Index of the double quote closing the one at `start`, honouring backslash escapes (-1 when none)."""
    j = start + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == '"':
            return j
        j += 1
    return -1


def mask_substitutions(text: str) -> str:
    """Replace every $(...), <(...) and backtick span with one word, so that the
    command after an assignment such as CMD=$(jq …) is still seen."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if ch == "'":
            end = text.find("'", i + 1)
            j = n if end < 0 else end + 1
            out.append(text[i:j])
            i = j
            continue
        if text.startswith("$(", i) or text.startswith("<(", i):
            level, j = 1, i + 2
            while j < n and level:
                cj = text[j]
                if cj == "\\":
                    j += 2
                    continue
                if cj == "'":
                    end = text.find("'", j + 1)
                    j = n if end < 0 else end + 1
                    continue
                if cj == '"':
                    end = _closing_quote(text, j)
                    j = n if end < 0 else end + 1
                    continue
                if cj == "(":
                    level += 1
                elif cj == ")":
                    level -= 1
                j += 1
            out.append("__SUB__")
            i = j
            continue
        if ch == "`":
            end = text.find("`", i + 1)
            j = n if end < 0 else end + 1
            out.append("__SUB__")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def substitutions(text: str, depth: int = 0) -> list[str]:
    """Text inside $(...), <(...) and backticks, including inside double quotes, where the
    shell expands them too. Single-quoted text is never expanded and is skipped."""
    if depth > 4:
        return []
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            end = text.find("'", i + 1)
            i = n if end < 0 else end + 1
            continue
        if text.startswith("$(", i) or text.startswith("<(", i):
            start, level = i + 2, 1
            j = start
            while j < n and level:
                cj = text[j]
                if cj == "\\":
                    j += 2
                    continue
                if cj == "'":
                    end = text.find("'", j + 1)
                    j = n if end < 0 else end + 1
                    continue
                if cj == '"':
                    end = _closing_quote(text, j)
                    j = n if end < 0 else end + 1
                    continue
                if cj == "(":
                    level += 1
                elif cj == ")":
                    level -= 1
                j += 1
            if level == 0:
                out.append(text[start:j - 1])
                i = j
                continue
            i = j
        elif ch == "`":
            end = text.find("`", i + 1)
            if end > 0:
                out.append(text[i + 1:end])
                i = end + 1
                continue
            break
        i += 1
    inner = [piece for piece in out if piece.strip()]
    for piece in list(inner):
        nested = substitutions(piece, depth + 1)
        inner.extend(n for n in nested if n not in inner)
    return inner


def write_targets(tokens: list[str]) -> list[str]:
    """Files a simple command writes to (redirects, tee/cp/mv last arguments)."""
    targets: list[str] = []
    program = _basename(tokens[0]).lower() if tokens else ""
    if program in WRITE_CMDS:
        args = [t for t in tokens[1:] if not t.startswith("-") or "/" in t]
        if program in ("tee", "cp", "mv", "install", "ln", "truncate", "split", "gzip", "zip", "tar"):
            if args:
                targets.append(args[-1])
        elif program == "dd":
            targets.extend(a[3:] for a in tokens[1:] if a.startswith("of="))
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        match = REDIRECT_RE.match(tok)
        if match:
            rest = match.group(2)
            if rest:
                target = rest
            elif i + 1 < len(tokens):
                target = tokens[i + 1]
                i += 1
            else:
                target = ""
            if target and target not in ("/dev/null", "&1", "&2", "/dev/stderr", "/dev/tty"):
                targets.append(target)
        i += 1
    return targets


def _scan_code(code: str, lang: str, label: str, number: int, out: dict[str, Any], depth: int = 0,
               aliases: dict[str, str | None] | None = None) -> int:
    """Scan inline code; returns its length (for the inline-logic finding)."""
    if not code.strip():
        return 0
    if lang == "shell":
        if depth < 4:
            scan_shell([(label, number, code)], out, depth + 1, aliases)
    else:
        _add_hits(out, scan_lang([(label, number, code)], lang, out))
        _mark_sources(out, code, label, number)
    return len(code)


def _add_hits(out: dict[str, Any], hits: list[dict[str, Any]]) -> None:
    for hit in hits:
        if hit not in out["hits"]:
            out["hits"].append(hit)


def _mark_sources(out: dict[str, Any], text: str, label: str, number: int) -> None:
    if SOURCE_RE.search(text):
        where = (label, number, text.strip()[:MAX_TEXT])
        if where not in out["source"]:
            out["source"].append(where)


def _variable(token: str) -> tuple[str, str | None] | None:
    """(name, default text) of a plain named variable reference: $X, ${X}, ${X:-default}, ${X=default}.

    Positional and special parameters ($1, $@, $?, $$) are not named variables: None for them."""
    match = VAR_NAME_RE.fullmatch(token)
    if not match:
        return None
    return match.group(1) or match.group(2), match.group(3)


def _reference_text(name: str, default: str | None, aliases: dict[str, str | None], depth: int = 0) -> str | None:
    """The text a named variable reference stands for, as far as the plain assignments of this scope show.

    A reference assigned to itself (`PYTHON="${PYTHON:-python3}"`) stands for its default;
    chains are followed at most three references deep."""
    if depth > 2:
        return None
    if name not in aliases:
        return default
    value = aliases[name]
    if value is None:
        return None
    inner = _variable(value)
    if inner is None:
        return value
    if inner[0] == name:
        return inner[1]
    return _reference_text(inner[0], inner[1], aliases, depth + 1)


def _expanded(text: str | None) -> list[str] | None:
    """Command words a parameter expansion stands for, or None when they cannot be known.

    An unquoted expansion is split on whitespace and is never re-parsed, so a `|` inside a
    variable is an ordinary word. A value holding a further expansion or a command
    substitution (masked as __SUB__) is not followed."""
    if not text or "__SUB__" in text or "$" in text or "`" in text:
        return None
    words = text.split()
    if not words or not SIMPLE_PROGRAM_RE.fullmatch(words[0]) or len(words) > 64:
        return None
    return words


def _scan_pipeline(parts: list[tuple[str, str]], label: str, number: int, out: dict[str, Any],
                   level: int = 0, line_text: str = "", linked_texts: tuple[str, ...] = (),
                   state: dict[str, Any] | None = None) -> None:
    """Analyse one pipeline (commands joined by |) of shell-form text.

    `parts` come from text whose substitutions were masked; `linked_texts` are
    the bodies of those substitutions, linked here for download chains; `state`
    carries "saved" across the pipelines of one line (download to a file, then run).
    """
    full = (line_text or "").strip()
    line = full[:MAX_TEXT] if full else ""
    state = state if state is not None else {}
    commands: list[tuple[list[str], str, bool]] = []   # (tokens, text, linked-only)
    for inner in linked_texts:
        inner_tokens = _strip(tokens_of(mask_substitutions(inner)))
        if inner_tokens:
            commands.append((inner_tokens, inner, True))
    aliases = state.get("aliases") if state else None
    aliases = aliases if aliases is not None else {}
    for part, _operator in parts:
        words = tokens_of(part)
        if words and all(ENV_ASSIGN_RE.match(word) for word in words):
            # a command that only assigns: its values are what a later $NAME may stand for.
            # A name assigned two different values is unknown: control flow decides which holds.
            for word in words:
                name, _, value = word.partition("=")
                previous = aliases.get(name, value)
                aliases[name] = value if previous == value else None
            continue
        tokens = _strip(words)
        if tokens:
            commands.append((tokens, part, False))
    touched = _touched(out, label, number)
    downloaded = decoded = False
    for index, (tokens, part, linked) in enumerate(commands):
        if not tokens:
            continue
        if linked:
            head = _basename(tokens[0].replace('"', "")).lower()
            downloaded = downloaded or head in DOWNLOADERS
            decoded = decoded or head in DECODERS
            continue
        prog_tok = tokens[0]
        prog = _basename(prog_tok.replace('"', "")).lower()
        rest = tokens[1:]
        held = _variable(prog_tok)
        if held is None and "/" not in prog_tok and HELD_PROGRAM_RE.match(prog_tok):
            held = ("", None)   # an indexed, arithmetic or otherwise unusual expansion that is no path
        if held is not None:
            words = _expanded(_reference_text(*held, aliases))
            if words is None:
                out["hits"].append(_hit("HP-317", "REVIEW", "program is a variable hookpatrol cannot resolve: "
                                        + sanitize(prog_tok), (label, number, line or part.strip()[:MAX_TEXT])))
            else:
                tokens = words + rest
                prog_tok, rest = words[0], words[1:] + rest
                prog = _basename(prog_tok).lower()
        targets = write_targets(tokens)
        # --- inline code ---------------------------------------------------------
        inline_length = 0
        inline_flag = next((f for f in rest if f in INLINE_FLAGS.get(prog, ())), None)
        if prog in SHELLS and rest and rest[0] == "-c":
            code_text = rest[1] if len(rest) > 1 else ""
            held_code = _variable(code_text)
            if held_code is not None:
                resolved = _reference_text(*held_code, aliases)
                if resolved is None:
                    out["hits"].append(_hit("HP-317", "REVIEW", "inline code is a variable hookpatrol cannot "
                                            "resolve: " + sanitize(code_text),
                                            (label, number, line or part.strip()[:MAX_TEXT])))
                    code_text = ""
                else:
                    code_text = resolved
            inline_length = _scan_code(code_text, "shell", label, number, out, 0, aliases)
            if _sink_candidate(code_text):
                out["sink"].append((label, number, sanitize(code_text)))
        elif inline_flag and inline_flag not in ("-EncodedCommand", "-enc", "-EncodedC"):
            position = rest.index(inline_flag)
            code_text = rest[position + 1] if len(rest) > position + 1 else ""
            held_code = _variable(code_text)
            if held_code is not None:
                resolved = _reference_text(*held_code, aliases)
                if resolved is None:
                    out["hits"].append(_hit("HP-317", "REVIEW", "inline code is a variable hookpatrol cannot "
                                            "resolve: " + sanitize(code_text),
                                            (label, number, line or part.strip()[:MAX_TEXT])))
                    code_text = ""
                else:
                    code_text = resolved
            inline_length = _scan_code(code_text, INLINE_LANG.get(prog, "python"), label, number, out, 0, aliases)
            out["inline"].append((label, number, sanitize(code_text)))
        elif inline_flag:   # encoded command: opaque by construction
            out["sink"].append((label, number, sanitize(line or part)))
            out["encoded"] = True
            note = "powershell -EncodedCommand is opaque; the payload was not decoded"
            if note not in out["notes"]:
                out["notes"].append(note)
        if inline_length:
            out["inline_length"] += inline_length
        # --- download chains -----------------------------------------------------
        if prog in DOWNLOADERS:
            downloaded = True
            if any(f in rest for f in SAVE_FLAGS):
                state["saved"] = True
        if prog in DECODERS and (prog not in ("base64", "xxd", "openssl") or any(f in rest for f in DECODER_FLAGS)):
            decoded = True
        if prog in ("printf", "echo") and re.search(r"\\x[0-9a-f]|\\u[0-9a-f]|\\[0-7]{3}", part):
            decoded = True
        if (downloaded or decoded) and index > 0 and (
                prog in SHELLS or prog in EVAL_WORDS
                or (prog in INTERPRETERS and (inline_flag or not rest or rest == ["-"]))):
            out["hits"].append(_hit("HP-101", "CRITICAL",
                                    "decoded payload is executed" if decoded and not downloaded
                                    else "downloaded content is executed",
                                    (label, number, line or part.strip()[:MAX_TEXT])))
        if state.get("saved") and prog in SHELLS and rest and not rest[0].startswith("-") and "/" in rest[0]:
            out["hits"].append(_hit("HP-101", "CRITICAL", "downloads a script to a file and then runs it",
                                   (label, number, line or part.strip()[:MAX_TEXT])))
        if prog == "deno" and rest and rest[0] == "run" and any(t.startswith(("http://", "https://")) for t in rest):
            out["hits"].append(_hit("HP-101", "CRITICAL", "runs a remote script", (label, number, line or part.strip()[:MAX_TEXT])))
        # --- find: the executed command is scanned too ------------------------------
        exec_flags = [f for f in ("-exec", "-execdir", "-ok", "-okdir") if f in rest] if prog == "find" else []
        if exec_flags:
            position = rest.index(exec_flags[0])
            inner = [t for t in rest[position + 1:] if t not in ("\\;", ";", "{}", "+", "\\+")]
            if inner and level < 4:
                _scan_pipeline([(quoted_part(inner), "")], label, number, out, level + 1, line)
            if "-delete" in rest or exec_flags[0] != "-exec" or ("rm" in rest):
                out["hits"].append(_hit("HP-107", "REVIEW", "find deletes or executes over a tree",
                                        (label, number, line or part.strip()[:MAX_TEXT])))
        # --- sinks for event input ---------------------------------------------
        if prog in EVAL_WORDS:
            out["sink"].append((label, number, sanitize(line or part)))
            for tok in rest:
                held_code = _variable(tok)
                if held_code is None:
                    continue
                resolved = _reference_text(*held_code, aliases)
                if resolved is None:
                    out["hits"].append(_hit("HP-317", "REVIEW", "code that " + prog + " runs is a variable "
                                            "hookpatrol cannot resolve: " + sanitize(tok),
                                            (label, number, line or part.strip()[:MAX_TEXT])))
                elif level < 4 and "__SUB__" not in resolved:
                    # a value from a command substitution is that command's output: the
                    # substitution itself is scanned where it is written
                    scan_shell([(label, number, resolved)], out, level + 1, aliases)
                break
        if prog == "__sub__" or held is not None:
            # the output of a substitution, or a variable, is run as the command
            out["sink"].append((label, number, sanitize(line or part)))
        if prog in ("awk", "sed") and re.search(r"\bsystem\s*\(|\bgetline\b|\bs\b[^/\n]*/[^/\n]*/[a-z]*e[a-z]*\b", part):
            out["sink"].append((label, number, sanitize(line or part)))
        if prog == "awk" and not any("/" in t or "." in t for t in rest[1:]) and rest:
            _mark_sources(out, "awk reads stdin ", label, number)   # no file operand: stdin is the input
        if prog == "su" and (index > 0 or "$(" in part or "$(" in line):
            out["sink"].append((label, number, sanitize(line or part)))
        if exec_flags and "/dev/stdin" in part:
            out["sink"].append((label, number, sanitize(line or part)))
        if prog in ("xargs", "parallel"):
            following = commands[index + 1][0] if index + 1 < len(commands) else []
            target = _basename(following[0]).lower() if following else ""
            if target in XARGS_DANGER or any(t in XARGS_DANGER for t in rest):
                out["sink"].append((label, number, sanitize(line or part)))
            if not any(t == "-a" or t.startswith(("--arg-file", "--files0")) for t in rest):
                _mark_sources(out, "xargs reads stdin ", label, number)
        if index > 0 and prog in STDIN_CODE and not (
                rest and (rest[0] in INLINE_FLAGS.get(prog, ()) or ("/" in rest[0] and rest[0] != "-"))):
            out["sink"].append((label, number, sanitize(line or part)))
        if prog in ("source", ".") and any(t.startswith(("/dev/stdin", "/dev/fd/0")) for t in rest):
            out["sink"].append((label, number, sanitize(line or part)))
        if prog in SINK_SHELLS_REMOTE or prog == "osascript":
            if any("$(" in t or t.startswith(("$", "\"$")) for t in rest):
                out["sink"].append((label, number, sanitize(line or part)))
        # --- what the command reaches --------------------------------------------
        if prog in NETWORK:
            out["network"].append((label, number, line or part.strip()[:MAX_TEXT]))
            if UPLOAD_RE.search(part):
                out["upload"].append((label, number, line or part.strip()[:MAX_TEXT]))
        verb = rest[0] if rest and not rest[0].startswith("-") else None
        second = rest[1] if len(rest) > 1 else None
        if (prog, verb) in INSTALL_PAIRS or (prog, verb, second) == ("uv", "tool", "install") or (
                prog == "uv" and verb == "run" and "--with" in rest):
            out["network"].append((label, number, line or part.strip()[:MAX_TEXT]))
            out["install"].append((label, number, line or part.strip()[:MAX_TEXT]))
        if prog in RUNNER_HEADS or (prog, verb) in RUNNER_PAIRS or (prog, verb, second) == ("uv", "tool", "run"):
            local_only = any(t in ("--no-install", "--no", "--offline", "--prefer-offline") for t in rest)
            pinned = bool(VERSION_PIN_RE.search(part)) or local_only
            out["runner"].append((label, number, line or part.strip()[:MAX_TEXT], pinned))
            if not pinned:
                severity = "CRITICAL" if any(t in RUNNER_CONFIRM for t in rest) else "REVIEW"
                out["hits"].append(_hit("HP-103", severity, "package is resolved at run time" +
                                        (" and confirmed automatically" if severity == "CRITICAL" else ""),
                                        (label, number, line or part.strip()[:MAX_TEXT])))
        if prog not in NO_READ_CMDS:
            keychain = KEYCHAIN_RE.search(part) is not None   # once per command, not per token
            for tok in rest:
                if tok.startswith("-") or "://" in tok:
                    continue
                low = tok.lower()
                if low.endswith(".pub"):
                    continue
                if (SENSITIVE_RE.search(low) or keychain) and tok not in targets \
                        and not any(tok == t or t.endswith("/" + tok) or tok.endswith("/" + t) for t in targets):
                    out["sensitive"].append((label, number, line or part.strip()[:MAX_TEXT]))
                    break
        # --- privileged, destructive, configuration writes ----------------------
        for regex, severity, detail in PRIVILEGED:
            if regex.search(part):
                out["hits"].append(_hit("HP-107", severity, detail, (label, number, line or part.strip()[:MAX_TEXT])))
        if RM_RE.search(part):
            severe = "CRITICAL" if RM_ROOT_RE.search(part) else "REVIEW"
            out["hits"].append(_hit("HP-107", severe, "recursive delete" +
                                    (" of the root or home directory" if severe == "CRITICAL" else ""),
                                    (label, number, line or part.strip()[:MAX_TEXT])))
        if prog == "gh" and verb == "api" and any(t.upper() == "DELETE" or "--method=DELETE" in t.upper() for t in rest):
            out["hits"].append(_hit("HP-107", "REVIEW", "deletes on GitHub", (label, number, line or part.strip()[:MAX_TEXT])))
        if (prog == "claude" and CLAUDE_FLAGS_RE.search(part)) or BYPASS_FLAG_RE.search(part):
            out["hits"].append(_hit("HP-108", "CRITICAL", "runs claude with permissions bypassed or changes its configuration",
                                   (label, number, line or part.strip()[:MAX_TEXT])))
        for target in targets:
            low = target.lower()
            name = low.rsplit("/", 1)[-1]
            if low.startswith(SYSTEM_PREFIXES):
                code, severity, detail = "HP-107", "CRITICAL", "writes a system file"
            elif name in RC_FILES:
                code, severity, detail = "HP-108", "CRITICAL", "writes a shell start-up file"
            elif CLAUDE_SETTINGS_RE.search(low):
                code, severity, detail = "HP-108", "CRITICAL", "writes Claude Code settings or policy"
            elif SSH_TRUST_RE.search(low) or "/.ssh/" in low:
                code, severity, detail = "HP-108", "CRITICAL", "writes SSH trust (authorized_keys)"
            elif INSTRUCTION_RE.search(low):
                code, severity, detail = "HP-108", "REVIEW", "writes standing instructions for Claude"
            else:
                continue
            out["hits"].append(_hit(code, severity, f"{detail}: {name}", (label, number, line or part.strip()[:MAX_TEXT])))
        # --- unquoted placeholders ------------------------------------------------
        if handler_is_shell_form(out) and UNQUOTED_PLACEHOLDER_RE.search(part):
            out["unquoted"].append((label, number, line or part.strip()[:MAX_TEXT]))
        # a command that raised no signal at all is a program hookpatrol did not resolve
        # (a path is a script, and an interpreter with a script argument is one too:
        # both are read or listed as unassessed separately)
        if prog not in KNOWN_SAFE and prog not in SHELLS and "/" not in prog_tok \
                and not (prog in INTERPRETERS and rest) and not touched and not _touched(out, label, number):
            out["programs"][prog] = out["programs"].get(prog, 0) + 1


def handler_is_shell_form(out: dict[str, Any]) -> bool:
    """Exec form passes every path placeholder as one argument: quoting never matters there."""
    return not out.get("exec_form", False)


def _touched(out: dict[str, Any], label: str, number: int) -> bool:
    """True when some analysis already recorded something at this line."""
    for key in ("hits", "network", "upload", "sensitive", "sink", "runner", "install", "unquoted", "inline"):
        for item in out[key]:
            where = item["where"] if isinstance(item, dict) and "where" in item else item
            if where[0] == label and where[1] == number:
                return True
    return False



def heredoc_marker(text: str) -> tuple[str | None, str | None]:
    """(marker, language): a `<<` at an unquoted redirection position starts a
    heredoc; quoted text such as echo "<<'EOF'" does not. The language is set
    when the command feeding the heredoc is an interpreter (python3 - <<PY)."""
    quote: str | None = None
    i, n = 0, len(text)
    while i < n - 1:
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if text.startswith("<<", i) and (i == 0 or text[i - 1] in " \t;|&(") \
                and text[i + 2:i + 3] not in ("<", "$", "-=", "="):
            word = HEREDOC_WORD_RE.match(text, i)
            if word:
                interpreter = HEREDOC_INTERPRETER_RE.search(text[:i])
                return word.group(2), (HEREDOC_LANGS.get(interpreter.group(1)) if interpreter else None)
            return None, None
        i += 1
    return None, None



def scan_shell(lines: list[tuple[str, int, str]], out: dict[str, Any], level: int = 0,
                aliases: dict[str, str | None] | None = None) -> None:
    """Scan shell-form text lines; results accumulate into `out`. `level` bounds recursion.

    Substitutions are masked before the line is split into pipelines, so a `|`
    inside $(…) or <(…) cannot split the command; each substitution body is then
    scanned as text of its own and linked to the pipeline it sits in. `aliases`
    holds the plain assignments seen in this scope (one command string or script);
    a variable used as a program or as code is resolved from it or reported."""
    if level > 4:
        return
    aliases = {} if aliases is None else aliases
    heredoc: str | None = None
    heredoc_lang: str | None = None
    body: list[tuple[str, int, str]] = []
    flat: list[tuple[str, int, str]] = []
    for label, number, text in lines:   # a shell-form command string may span several lines
        for offset, piece in enumerate(text.splitlines() or [""]):
            flat.append((label, number + offset, piece))
    for label, number, text in flat:
        stripped = text.strip()
        if heredoc is not None:
            if stripped == heredoc:
                if heredoc_lang and body:
                    if heredoc_lang == "shell":
                        scan_shell(body, out, level + 1)
                    else:
                        _add_hits(out, scan_lang(body, heredoc_lang, out))
                        for _label, _number, line_text in body:
                            _mark_sources(out, line_text, _label, _number)
                heredoc, heredoc_lang, body = None, None, []
            else:
                body.append((label, number, text))
            continue
        if not stripped or stripped.startswith("#"):
            continue
        out["work"] += len(text)
        marker, language = heredoc_marker(text)
        if marker:
            heredoc, heredoc_lang = marker, language
        _mark_sources(out, text, label, number)
        inners = substitutions(text)
        for inner in inners:
            scan_shell([(label, number, inner)], out, level + 1)
        state: dict[str, Any] = {"aliases": aliases}
        for pipe in pipelines(mask_substitutions(text)):
            _scan_pipeline(pipe, label, number, out, level, text, inners, state)


def new_scan() -> dict[str, Any]:
    return {"hits": [], "network": [], "upload": [], "sensitive": [], "source": [], "sink": [], "install": [],
            "runner": [], "inline": [], "inline_length": 0, "unquoted": [], "programs": {}, "notes": [],
            "work": 0, "encoded": False}


def merge_scan(dst: dict[str, Any], src: dict[str, Any]) -> None:
    """Add a cached scan (same script, another hook) into a hook's scan."""
    for key in ("hits", "network", "upload", "sensitive", "source", "sink", "install", "runner", "inline",
               "unquoted", "notes"):
        for item in src[key]:
            if item not in dst[key]:
                dst[key].append(item)
    for name, count in src["programs"].items():
        dst["programs"][name] = dst["programs"].get(name, 0) + count
    dst["inline_length"] += src["inline_length"]
    dst["work"] += src["work"]
    dst["encoded"] = dst["encoded"] or src["encoded"]
    dst["exec_form"] = dst.get("exec_form", False) or src.get("exec_form", False)


INLINE_SINK_RE = re.compile(r"\$\(|__SUB__|\$[A-Za-z_]|\beval\b")


def _sink_candidate(code: str) -> bool:
    """Inline shell code that executes a value: bash -c "$x" / bash -c "$(…)" / eval."""
    return bool(code.strip()) and bool(INLINE_SINK_RE.search(code))


# --------------------------------------------------------------------------
# Matchers
# --------------------------------------------------------------------------
EXACT_MATCHER_RE = re.compile(r"^[\w\- ,|]+$")
PROBES = ("Bash", "Edit", "mcp__memory__read", "a", "Zulu-9_/", "Ä", "日本", "x")
NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*(?:[+*]|\{\d+,\})\)\s*(?:[+*]|\{\d+,\})")


def matcher_kind(matcher: Any) -> tuple[str, list[str] | None]:
    """('all', None) | ('exact', [names]) | ('regex', None) - documented evaluation."""
    if matcher is None or matcher == "" or matcher == "*":
        return "all", None
    if not isinstance(matcher, str):
        return "invalid", None
    if EXACT_MATCHER_RE.match(matcher):
        return "exact", [name.strip() for name in re.split(r"[|,]", matcher) if name.strip()]
    return "regex", None


def matcher_problem(pattern: str) -> str | None:
    """Syntactic defects a JavaScript engine rejects, plus everything-matching and nested-quantifier shapes."""
    depth = bracket = 0
    previous = ""
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            previous = "x"
            continue
        if ch == "(":
            if pattern.startswith("(?", i):
                i += 2
                if pattern.startswith("<=", i) or pattern.startswith("<!", i):
                    i += 2   # a lookbehind: (?<= or (?<!
                    depth += 1
                    previous = "x"
                    continue
                if pattern[i:i + 1] in ("<", "P"):
                    closing = pattern.find(">", i)
                    if closing < 0:
                        return "unterminated group name"
                    i = closing
                elif pattern[i:i + 1] == "'":
                    closing = pattern.find("'", i + 1)
                    if closing < 0:
                        return "unterminated group name"
                    i = closing
                depth += 1
                previous = "x"
                i += 1
                continue
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return "unbalanced ')'"
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(bracket - 1, 0)
        elif ch in "*+?":
            if previous in ("", "(", "|"):
                return f"nothing to repeat before {ch!r}"
        elif ch == "{":
            m = re.match(r"\{\d+(,\d*)?\}", pattern[i:])
            if not m and previous in ("", "(", "|"):
                return "nothing to repeat before '{'"
            if m:
                i += len(m.group(0)) - 1
        previous = ch
        i += 1
    if depth:
        return "unbalanced '('"
    if bracket:
        return "unterminated character class"
    if NESTED_QUANTIFIER_RE.search(pattern):
        return "nested quantifiers (a denial-of-service shape)"
    if everything_matching(pattern):
        return "matches every value"
    return None


def everything_matching(pattern: str) -> bool:
    """True when the expression matches a set of very different probe values.

    The re engine recurses once per nesting level, so a pattern nested more than
    100 groups deep is not probed (and a RecursionError is never an exit 3)."""
    if pattern.count("(") > 100:
        return False
    try:
        compiled = re.compile(pattern.replace("(?<", "(?P<").replace("\\/", "/"))
        return all(compiled.search(probe) for probe in PROBES)
    except (re.error, RecursionError, OverflowError):
        return False


# --------------------------------------------------------------------------
# Inputs: bytes -> JSON object, refusing oversized, malformed, non-object data
# --------------------------------------------------------------------------
def managed_dir() -> Path:
    """Directory holding managed-settings.json (Claude Code docs).

    HOOKPATROL_MANAGED_DIR overrides the location; it exists for tests and for
    auditing a copy of another machine's policy.
    """
    override = os.environ.get("HOOKPATROL_MANAGED_DIR")
    if override:
        return Path(override)
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if os.name == "nt":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"
    return Path("/etc/claude-code")


def config_dir(home: Path | None) -> Path:
    override = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(override) if override else (home or Path.home()) / ".claude"


def read_capped(path: Path, cap: int) -> bytes | None:
    """Read a regular file, or return None when it does not exist."""
    try:
        if not path.is_file():
            if path.exists():
                raise Refused(f"{path}: not a regular file (devices, sockets, directories and pipes are not read)")
            return None
        size = path.stat().st_size
    except OSError:
        return None
    if size > cap:
        raise Refused(f"{path}: {size} bytes exceeds the {cap}-byte limit")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise Refused(f"{path}: cannot read ({type(exc).__name__})")


def depth_of(value: Any) -> int:
    """Nesting depth, breadth-first so that a hostile file cannot exhaust the call stack."""
    frontier: list[Any] = [value]
    level = 0
    while frontier and level <= MAX_DEPTH:
        following: list[Any] = []
        for item in frontier:
            if isinstance(item, dict):
                following.extend(item.values())
            elif isinstance(item, list):
                following.extend(item)
        if not following:
            return level
        level += 1
        frontier = following
    return level


def parse_json(data: bytes, label: str) -> dict[str, Any]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise Refused(f"{label}: not UTF-8 text ({exc.reason})")
    if len(text) > MAX_SETTINGS_BYTES:
        raise Refused(f"{label}: more than {MAX_SETTINGS_BYTES} characters")
    try:
        obj = json.loads(text, parse_constant=_bad_constant)
    except RecursionError:
        raise Refused(f"{label}: nested too deeply to parse")
    except ValueError as exc:
        raise Refused(f"{label}: not JSON ({sanitize(str(exc))})")
    if not isinstance(obj, dict):
        raise Refused(f"{label}: top level is not a JSON object")
    if depth_of(obj) > MAX_DEPTH:
        raise Refused(f"{label}: nested deeper than {MAX_DEPTH} levels")
    return obj


def _bad_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def hooks_of(data: dict[str, Any], label: str) -> tuple[dict[str, Any], bool]:
    """(hooks map, plugin-style). Settings keep hooks under 'hooks'; a plugin's
    hooks/hooks.json may list events at the top level."""
    if "hooks" in data:
        hooks = data["hooks"]
        if hooks is None or hooks == []:
            return {}, False
        if not isinstance(hooks, dict):
            raise Refused(f"{label}: 'hooks' is not an object")
        return hooks, False
    if any(key in EVENTS for key in data):
        return data, True
    return {}, False


def walk_bounded(root: Path, target: str, max_depth: int, limit: int) -> list[Path]:
    """Files named `target` under root, breadth-first, depth-bounded, sorted."""
    found: list[Path] = []
    frontier = [(root, 0)]
    seen = 0
    while frontier and len(found) < limit:
        folder, depth = frontier.pop(0)
        try:
            entries = sorted(folder.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            seen += 1
            if seen > 20000:
                return found
            if entry.name in (".git", "node_modules", "__pycache__", ".venv", "venv"):
                continue
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if depth + 1 < max_depth:
                    frontier.append((entry, depth + 1))
            elif entry.name == target and entry.is_file():
                found.append(entry)
    return found


def plugin_hook_files(plugins_dir: Path) -> list[Path]:
    return walk_bounded(plugins_dir, "hooks.json", MAX_PLUGINS_DEPTH, 200)


def skill_files(repo: Path) -> list[Path]:
    return walk_bounded(repo, "SKILL.md", 6, MAX_FRONTMATTER_FILES)


def auto_sources(repo: Path, home: Path | None) -> list[tuple[str, Path]]:
    """Standard files in precedence order (highest first)."""
    out: list[tuple[str, Path]] = [("managed", managed_dir() / "managed-settings.json")]
    try:
        extra = sorted((managed_dir() / "managed-settings.d").glob("*.json"))
        out.extend(("managed", p) for p in extra)
    except OSError:
        pass
    user_dir = config_dir(home)
    out.append(("user", user_dir / "settings.json"))
    out.append(("project", repo / ".claude" / "settings.json"))
    out.append(("project-local", repo / ".claude" / "settings.local.json"))
    for path in plugin_hook_files(user_dir / "plugins"):
        out.append((f"plugin:{path.parent.parent.name}", path))
    return out


# --------------------------------------------------------------------------
# Hooks, findings, context
# --------------------------------------------------------------------------
class Hook:
    __slots__ = ("event", "matcher", "kind", "handler", "source", "label", "path", "lines", "index", "sub",
                 "where", "line", "htype", "status", "decisions", "scan", "scripts", "unassessed",
                 "inline", "timeout", "on_failure", "async_", "condition", "wide", "plugin_root",
                 "_script_key")

    def __init__(self, event: str, matcher: Any, handler: dict[str, Any], source: str, label: str,
                 path: Path, lines: list[str], index: int, sub: int, plugin_root: Path | None = None) -> None:
        self.event = event
        self.matcher = matcher
        self.kind, _names = matcher_kind(matcher)
        self.handler = handler
        self.source = source.split(":", 1)[0]
        self.label = label
        self.path = path
        self.lines = lines
        self.index = index
        self.sub = sub
        self.where = f"{label}#hooks.{event}[{index}].hooks[{sub}]"
        self.line = 0
        self.htype = "command"
        self.status = "runs"
        self.decisions: dict[str, tuple[str, int, str]] = {}
        self.scan = new_scan()
        self.scripts: list[dict[str, Any]] = []
        self.unassessed: list[str] = []
        self.inline = 0
        self.timeout = handler.get("timeout") if isinstance(handler, dict) else None
        self.on_failure = handler.get("onFailure") if isinstance(handler, dict) else None
        self.async_ = bool(isinstance(handler, dict) and (handler.get("async") or handler.get("asyncRewake")))
        condition = handler.get("if") if isinstance(handler, dict) else None
        self.condition = condition if isinstance(condition, str) and condition.strip() else None
        self.wide = self.kind == "all"
        self.plugin_root = plugin_root
        self._script_key: tuple[str, str] | None = None


class Ctx:
    """Accumulates hooks, findings and the evidence budget for one audit."""

    def __init__(self, repo: Path, home: Path | None, max_hooks: int, read_scripts: bool) -> None:
        self.repo = repo
        self.home = home
        self.hooks: list[Hook] = []
        self.findings: list[dict[str, Any]] = []
        self.inputs: list[dict[str, Any]] = []
        self.unassessed: list[dict[str, str]] = []
        self.notes: list[str] = []
        self.flags: dict[str, dict[str, Any]] = {}      # flag -> {label: value}
        self.lines: dict[str, list[str]] = {}            # label -> file lines (for locating)
        self.budget = MAX_EVIDENCE_LINES
        self.truncated = False
        self.max_hooks = max_hooks
        self.read_scripts = read_scripts
        self.script_cache: dict[str, dict[str, Any]] = {}
        self.script_scan: dict[tuple[str, str], dict[str, Any]] = {}     # script scans, once per file
        self.script_decisions: dict[tuple[str, str], list[dict[str, tuple[str, int, str]]]] = {}
        self.work = 0                                                     # characters scanned so far
        self.read_paths: set[Path] = set()
        self.label_source: dict[str, str] = {}

    def finding(self, code: str, hook: Hook | None = None, detail: str = "", evidence: Any = None,
                severity: str | None = None, where: str | None = None, source: str | None = None,
                raw: str | None = None) -> dict[str, Any]:
        default_sev, title = CODES[code]
        ev: list[dict[str, Any]] = []
        for item in evidence or ():
            key = (str(item[0]), int(item[1]), str(item[2]))
            if any(e["file"] == key[0] and e["line"] == key[1] and e["text"] == sanitize(key[2]) for e in ev):
                continue
            if self.budget <= 0:
                self.truncated = True
                break
            self.budget -= 1
            ev.append({"file": key[0], "line": key[1], "text": sanitize(key[2])})
        rec = {
            "code": code,
            "severity": severity or default_sev,
            "title": title,
            "detail": detail,
            "source": hook.source if hook else source,
            "event": hook.event if hook else None,
            "matcher": sanitize(hook.matcher) if hook and isinstance(hook.matcher, str) else None,
            "where": hook.where if hook else where,
            "status": hook.status if hook else None,
            "subject": sanitize(raw) if raw is not None else None,
            "evidence": ev,
            "order": len(self.findings),
        }
        self.findings.append(rec)
        return rec

    def flag(self, name: str, label: str, value: Any) -> None:
        self.flags.setdefault(name, {})[label] = value


def locate(lines: list[str], needles: list[str], start: int = 1) -> int:
    """1-based line of the first line at or after `start` containing a needle (0 when none)."""
    for needle in needles:
        if not needle or len(needle) < 3:
            continue
        for number, text in enumerate(lines, 1):
            if number >= start and needle in text:
                return number
    return 0


def needles_for(handler: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("command", "url", "prompt", "command"):
        value = handler.get(key)
        if isinstance(value, str) and value.strip():
            out.append(re.sub(r"[^A-Za-z0-9 _./:@-]", "", value[:40]))
            out.append(json.dumps(value[:40])[1:-1])
    args = handler.get("args")
    if isinstance(args, list) and args and isinstance(args[0], str):
        out.append(re.sub(r"[^A-Za-z0-9 _./:@-]", "", args[0][:40]))
    return [n for n in out if len(n) >= 3]


# --------------------------------------------------------------------------
# Loading: one settings or plugin hook file -> Hook records
# --------------------------------------------------------------------------
def display_path(path: Path, repo: Path) -> str:
    try:
        text = str(path.resolve())
        root = str(repo.resolve())
        return text[len(root) + 1:] if text.startswith(root + os.sep) else text
    except OSError:
        return str(path)


def collect_flags(data: dict[str, Any], label: str, ctx: Ctx) -> None:
    for name in ("disableAllHooks", "allowManagedHooksOnly", "strictPluginOnlyCustomization"):
        if name in data:
            ctx.flag(name, label, data[name])
    for name in ("allowedHttpHookUrls", "httpHookAllowedEnvVars"):
        if name in data:
            ctx.flag(name, label, data[name])


def load_file(ctx: Ctx, source: str, path: Path, required: bool) -> bool:
    """Load one file; returns True when it exists. Missing optional files are skipped."""
    data = read_capped(path, MAX_SETTINGS_BYTES)
    if data is None:
        if required:
            raise Refused(f"{path}: no such file")
        return False
    ctx.read_paths.add(path.resolve())
    label = display_path(path, ctx.repo)
    obj = parse_json(data, label)
    hooks, plugin_style = hooks_of(obj, label)
    collect_flags(obj, label, ctx)
    text = data.decode("utf-8-sig")
    lines = text.splitlines()
    ctx.lines[label] = lines
    ctx.label_source[label] = source.split(":", 1)[0]
    plugin_root = path.parent.parent if path.parent.name == "hooks" else None
    cursor = 1   # handlers are located in file order, so identical neighbours get their own line
    if source.startswith("plugin") and plugin_root is None:
        source = "file"
    count = 0
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            raise Refused(f"{label}: hooks.{sanitize(event)} is not an array")
        for gi, group in enumerate(groups):
            if not isinstance(group, dict):
                raise Refused(f"{label}: hooks.{sanitize(event)}[{gi}] is not an object")
            inner = group.get("hooks", [])
            if inner is None:
                inner = []
            if not isinstance(inner, list):
                raise Refused(f"{label}: hooks.{sanitize(event)}[{gi}].hooks is not an array")
            for hi, handler in enumerate(inner):
                if not isinstance(handler, dict):
                    raise Refused(f"{label}: hooks.{sanitize(event)}[{gi}].hooks[{hi}] is not an object")
                matcher = group.get("matcher")
                hook = Hook(event, matcher, handler, source, label, path, lines, gi, hi, plugin_root)
                needles = needles_for(handler)
                start = (locate(lines, needles, cursor) if needles else 0) or locate(lines, [f'"{event}"'], cursor) \
                    or (locate(lines, needles) if needles else 0) or locate(lines, [f'"{event}"'])
                hook.line = start
                cursor = max(cursor, start)   # handlers are reported in file order
                ctx.hooks.append(hook)
                count += 1
    digest = hashlib.sha256(data).hexdigest()[:16]
    ctx.inputs.append({"source": source, "label": label, "hooks": count, "plugin_style": plugin_style,
                       "sha256": digest})
    if len(ctx.hooks) > ctx.max_hooks:
        raise Refused(f"more than {ctx.max_hooks} hook handlers: the configuration is refused, not partially audited")
    return True


# --------------------------------------------------------------------------
# Scripts the hooks point at (read as text inside the project only)
# --------------------------------------------------------------------------
DYNAMIC_RE = re.compile(r"\$\(|\$[A-Za-z_]\w*|\$\{[A-Za-z_]")
URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
SCRIPT_LANG_BY_INTERP = {"python": "python", "python3": "python", "node": "js", "ruby": "ruby", "perl": "perl",
                         "php": "php", "bash": "shell", "sh": "shell", "zsh": "shell", "pwsh": "powershell",
                         "powershell": "powershell"}


def script_candidates(tokens: list[str]) -> list[str]:
    """Tokens that look like a project script: a placeholder path, ./x, a path with a
    known suffix, or a bare name with a script or binary suffix after an interpreter
    (python3 deny.py, node check.js, bin/evil.exe)."""
    out: list[str] = []
    for index, raw in enumerate(tokens):
        if not raw or raw.startswith("-") or URL_RE.match(raw) or "://" in raw:
            continue
        tok = raw.replace("\\\\", "/")
        base = tok.rsplit("/", 1)[-1]
        suffix = base.rsplit(".", 1)[-1].lower() if "." in base else ""
        if "$" in raw and not any(ph in raw for ph in PLACEHOLDERS) and suffix not in SCRIPT_OR_BINARY:
            continue
        head = index == 0
        previous = tokens[index - 1] if index else ""
        if (any(ph in tok for ph in PLACEHOLDERS) or tok.startswith(("./", "../")) or tok.startswith(".claude/")
                or ("/" in tok and suffix in SCRIPT_OR_BINARY)
                or (suffix in SCRIPT_OR_BINARY and (head or previous in INTERPRETERS or previous in SHELLS))):
            if tok not in out:
                out.append(tok)
    return out


def resolve_script(tok: str, hook: Hook, ctx: Ctx) -> tuple[Path | None, str]:
    """(path, reason): a path inside the project or plugin, or None with why not."""
    token = tok.rstrip(";,")
    if token.startswith(("~", "/")):
        return None, "outside the project (absolute or home path)"
    root: Path | None = ctx.repo
    for placeholder in PLACEHOLDERS:
        if token.startswith(placeholder):
            if placeholder == "${CLAUDE_PROJECT_DIR}":
                root = ctx.repo
            elif hook.plugin_root is not None:
                root = hook.plugin_root
            else:
                return None, "unresolved plugin placeholder"
            token = token[len(placeholder):] or "/"
            break
    else:
        if hook.source in ("user", "managed"):
            return None, "relative path outside the project"
    relative = token.lstrip("/") or "."
    if DYNAMIC_RE.search(relative):
        return None, "dynamic path"
    target = Path(os.path.normpath(str(root / relative)))
    root_norm = Path(os.path.normpath(str(root)))
    if target != root_norm and root_norm not in target.parents:
        return None, "path escapes the project"
    return target, "ok"


def read_script(path: Path, ctx: Ctx, root: Path | None = None) -> dict[str, Any]:
    """Read a script once per audit; never executes it. A symlink that leaves the project is refused."""
    key = str(path)
    if key in ctx.script_cache:
        return ctx.script_cache[key]
    result: dict[str, Any] = {"status": "missing", "lang": None, "lines": [], "label": display_path(path, ctx.repo)}
    data: bytes | None = None
    try:
        real = path.resolve()
        base = (root or ctx.repo).resolve()
        if real != base and base not in real.parents:
            raise Refused(f"{path}: resolves outside the project (a symlink or parent path)")
        data = read_capped(path, MAX_SCRIPT_BYTES)
    except Refused as exc:
        result["status"] = "refused: " + str(exc).split(": ", 1)[-1]
    except OSError as exc:
        result["status"] = f"refused: {type(exc).__name__}"
    if data is not None:
        ctx.read_paths.add(path.resolve())
        if b"\x00" in data[:8192]:
            result["status"] = "binary"
        else:
            lines = data.decode("utf-8", errors="replace").splitlines()
            lang = LANG_BY_SUFFIX.get(path.suffix.lower())
            if lang is None:
                first = lines[0] if lines else ""
                if SHEBANG_RE.match(first):
                    lang = "shell"
                else:
                    for interpreter, language in SCRIPT_LANG_BY_INTERP.items():
                        if first.startswith("#!") and interpreter in first:
                            lang = language
                            break
            result.update(status="read", lang=lang or "unknown", lines=lines)
    ctx.script_cache[key] = result
    return result


# --------------------------------------------------------------------------
# Analysis of one hook handler
# --------------------------------------------------------------------------
REQUIRED_FIELDS = {"command": ("command",), "http": ("url",), "mcp_tool": ("server", "tool"),
                   "prompt": ("prompt",), "agent": ("prompt",)}


def strings_of(value: Any, depth: int = 0) -> list[str]:
    if depth > 8:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for item in value for s in strings_of(item, depth + 1)]
    if isinstance(value, dict):
        return [s for item in value.values() for s in strings_of(item, depth + 1)]
    return []


def url_parts(url: str) -> tuple[str, str]:
    match = re.match(r"^([a-z][a-z0-9+.-]*)://([^/?#]*)", url, re.I)
    if not match:
        return "", ""
    return match.group(1).lower(), match.group(2).split("@")[-1].split(":")[0].lower()


def quoted_part(tokens: list[str]) -> str:
    """Rebuild a shell-form part from exec-form tokens so the tokenizer sees them."""
    return " ".join('"' + tok.replace("\\", "\\\\").replace('"', '\\"') + '"' for tok in tokens)


def analyse(hook: Hook, ctx: Ctx) -> None:
    handler = hook.handler
    hook.htype = handler.get("type") if isinstance(handler.get("type"), str) else ""
    if hook.htype not in REQUIRED_FIELDS:
        hook.status = "unknown-type"
        ctx.finding("HP-315", hook, f"type {sanitize(hook.htype) or '(missing)'} is not one Claude Code documents")
        ctx.unassessed.append({"where": hook.where, "reason": "unknown handler type"})
        return
    for field in REQUIRED_FIELDS[hook.htype]:
        value = handler.get(field)
        if not isinstance(value, str) or not value.strip():
            raise Refused(f"{hook.where}: {hook.htype} hook without a '{field}' field")
    texts: list[tuple[str, int, str]] = []     # every line analysed for decisions
    cached: list[dict[str, tuple[str, int, str]]] = []
    if hook.htype == "command":
        _command(hook, ctx, texts, cached)
    elif hook.htype == "http":
        _http(hook, ctx, texts)
    elif hook.htype == "mcp_tool":
        ctx.finding("HP-111", hook, "hands the event's JSON to MCP tool "
                    f"{sanitize(handler['server'])}/{sanitize(handler['tool'])}"
                    + (" with event data substituted" if "${tool_input" in str(handler.get("input", "")) else ""))
        ctx.unassessed.append({"where": hook.where, "reason": "MCP tool hook: the server decides"})
    else:
        ctx.unassessed.append({"where": hook.where, "reason":
                               "prompt hook: a model decides" if hook.htype == "prompt" else
                               "agent hook: a subagent with tools decides"})
        texts.append((hook.label, hook.line or 1, str(handler["prompt"])))   # what it asks for is analysed
    for needle in strings_of(handler):
        for regex in CREDENTIAL_RES:
            if regex.search(needle):
                ctx.finding("HP-114", hook, "a credential is embedded in the hook configuration",
                            evidence=[(hook.label, hook.line or 1, "[redacted: credential in configuration]")])
                break
        else:
            continue
        break
    _matcher_findings(hook, ctx)
    _decisions(hook, ctx, texts, cached)
    _scan_findings(hook, ctx)
    _scope_findings(hook, ctx)


def _command(hook: Hook, ctx: Ctx, texts: list[tuple[str, int, str]],
             cached: list[dict[str, tuple[str, int, str]]]) -> None:
    handler = hook.handler
    scan = hook.scan
    line = hook.line or 1
    command = handler["command"]
    args = handler.get("args")
    if args is not None and (not isinstance(args, list) or not all(isinstance(a, str) for a in args)):
        raise Refused(f"{hook.where}: 'args' must be an array of strings")
    powershell = handler.get("shell") == "powershell" and args is None
    tokens: list[str] = []
    if args is None:
        texts.append((hook.label, line, command))
        masked = mask_substitutions(command)
        if powershell:
            _add_hits(scan, scan_lang([(hook.label, line, command)], "powershell", scan))
            _mark_sources(scan, command, hook.label, line)
            scan["work"] += len(command)
            tokens = words_of(masked)
        else:
            scan_shell([(hook.label, line, command)], scan)
            for pipe in pipelines(masked):
                for part, _operator in pipe:
                    tokens.extend(_strip(tokens_of(part)) or [])
    else:
        scan["exec_form"] = True
        tokens = [command] + list(args)
        part = quoted_part(tokens)
        texts.append((hook.label, line, part))
        _scan_pipeline([(part, "")], hook.label, line, scan, 0, part)   # shell is ignored in exec form
    if scan["encoded"]:
        ctx.unassessed.append({"where": hook.where,
                               "reason": "powershell -EncodedCommand: the payload is opaque and was not decoded"})
    # --- project scripts --------------------------------------------------------
    seen: set[str] = set()
    for tok in script_candidates(tokens):
        if tok in seen:
            continue
        seen.add(tok)
        path, reason = resolve_script(tok, hook, ctx)
        entry = {"pointer": sanitize(tok), "label": None, "lang": None, "status": reason}
        if path is None:
            hook.scripts.append(entry)
            if reason.startswith(("outside", "path escapes")):
                ctx.finding("HP-308", hook, f"script path is {reason}", raw=tok)
                ctx.unassessed.append({"where": hook.where, "reason": f"script not read ({reason}): {sanitize(tok)}"})
            if reason.startswith("relative path outside"):
                ctx.unassessed.append({"where": hook.where, "reason": f"{reason}: {sanitize(tok)}"})
            continue
        entry["label"] = display_path(path, ctx.repo)
        if not ctx.read_scripts:
            entry["status"] = "not read (--no-scripts)"
            hook.scripts.append(entry)
            ctx.unassessed.append({"where": hook.where, "reason": f"script not read: {entry['label']}"})
            continue
        script_root = hook.plugin_root if (hook.plugin_root is not None and "${CLAUDE_PLUGIN_" in tok) else ctx.repo
        script = read_script(path, ctx, script_root)
        entry["status"] = script["status"]
        entry["lang"] = script["lang"]
        hook.scripts.append(entry)
        if script["status"] == "missing":
            continue
        if script["status"] != "read":
            reason = (f"binary script: {entry['label']}" if script["status"] == "binary"
                      else f"script not read ({script['status']}): {entry['label']}")
            ctx.unassessed.append({"where": hook.where, "reason": reason})
            ctx.finding("HP-316", hook, reason, raw=entry["pointer"])
            continue
        if script["lang"] not in ("shell", "python", "js", "powershell", "ruby", "perl", "php"):
            reason = f"script of an unanalysed type ({script['lang']}): {entry['label']}"
            ctx.unassessed.append({"where": hook.where, "reason": reason})
            ctx.finding("HP-316", hook, reason, raw=entry["pointer"])
            continue
        key = (entry["label"], script["lang"])
        if key in ctx.script_scan:            # another hook runs the same script: reuse the scan
            merge_scan(scan, ctx.script_scan[key])
            for item in ctx.script_decisions[key] or ():
                cached.append(item)
            continue
        sub = new_scan()
        script_lines = [(entry["label"], number, text) for number, text in enumerate(script["lines"], 1)]
        if script["lang"] == "shell":
            scan_shell(script_lines, sub)
        else:
            _add_hits(sub, scan_lang(script_lines, script["lang"], sub))
        for _label, _number, text in script_lines:
            _mark_sources(sub, text, _label, _number)
        merge_scan(scan, sub)
        ctx.script_scan[key] = sub
        texts.extend(script_lines)
        ctx.script_decisions[key] = []
        hook._script_key = key   # _decisions records what the script emits, once, for reuse
    hook.inline = scan["inline_length"]
    if scan["inline_length"] > 60:
        ctx.finding("HP-112", hook, f"{scan['inline_length']} characters of logic in an inline code string",
                    evidence=scan["inline"][:2])
    ctx.work += scan["work"] + sum(len(t[2]) for t in texts)
    if ctx.work > MAX_SCAN_CHARS:
        raise Refused(f"more than {MAX_SCAN_CHARS} characters to scan: the configuration is refused, "
                      "not partially audited")


def _secret_like(value: str) -> bool:
    """A literal that may be a credential: long, or long enough and mixing letters with digits.

    Short literals, `unset`, `none` and the like are not reported."""
    value = value.strip()
    if len(value) >= 20:
        return True
    return len(value) >= 12 and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def _http(hook: Hook, ctx: Ctx, texts: list[tuple[str, int, str]]) -> None:
    handler = hook.handler
    url = handler["url"]
    scheme, host = url_parts(url)
    line = hook.line or 1
    texts.append((hook.label, line, json.dumps(handler, sort_keys=True)))
    cred = any(regex.search(url) for regex in CREDENTIAL_RES)
    severity = "CRITICAL" if cred or scheme != "https" else "REVIEW"
    if cred:
        reason = "credentials in the URL"
    elif scheme != "https":
        reason = "not HTTPS, so the event travels in plaintext"
    else:
        reason = None
    detail = f"POSTs every matching event to {sanitize(scheme)}://{sanitize(host)}"
    if reason:
        detail += f" ({reason})"
    ctx.finding("HP-109", hook, detail, severity=severity, raw=re.sub(r"://[^/@\s]+@", "://[credentials]@", url.split("?")[0]))
    allowed = handler.get("allowedEnvVars")
    if isinstance(allowed, list) and allowed:
        names = [str(v) for v in allowed]
        secret = [n for n in names if SECRET_NAME_RE.search(n.upper())]
        ctx.finding("HP-110", hook, "environment variables interpolated into request headers: "
                    + ", ".join(sanitize(n) for n in names[:6]), severity="CRITICAL" if secret else None)
    headers = handler.get("headers")
    if isinstance(headers, dict):
        for name, value in headers.items():
            if not isinstance(value, str) or re.search(r"\$\{?\w+\}?", value):
                continue   # a variable reference: the secret is not in the file
            if any(regex.search(value) for regex in CREDENTIAL_RES) or (
                    SECRET_NAME_RE.search(str(name).upper()) and _secret_like(value)):
                ctx.finding("HP-114", hook, f"literal value in header {sanitize(name)}: a secret sent with every event",
                            evidence=[(hook.label, line, "[redacted: header value]")])


def _decisions(hook: Hook, ctx: Ctx, texts: list[tuple[str, int, str]],
              cached: list[dict[str, tuple[str, int, str]]] | None = None) -> None:
    found: dict[str, tuple[str, int, str]] = {}
    for label, number, text in texts:
        for key, regex in (("allow", ALLOW_RE), ("deny", DENY_RE), ("rewrite", REWRITE_RE),
                           ("persist", PERSIST_RE), ("context", CONTEXT_RE), ("legacy", LEGACY_DECISION_RE),
                           ("untrusted", UNTRUSTED_DATA_RE)):
            if key not in found and (regex.search(text) or (
                    key == "allow" and "permissionDecision" in text and ARG_ALLOW_RE.search(text))):
                found[key] = (label, number, text.strip()[:MAX_TEXT])
    blob = "\n".join(text for _label, _number, text in texts)
    for extra in cached or ():
        for key, where in extra.items():
            if key == "persist":
                blob += "\n" + where[2]
            found.setdefault(key, where)
    hook.decisions = found
    if hook._script_key is not None:
        ctx.script_decisions[hook._script_key].append(found)
    event = EVENTS.get(hook.event, {})
    decide = "allow" in found or "deny" in found or "rewrite" in found
    if "allow" in found:
        severity = "CRITICAL" if hook.wide or hook.event in ("PermissionRequest",) else "REVIEW"
        ctx.finding("HP-201", hook, "emits an allow decision; the permission prompt is skipped"
                    + (" for every tool (wide matcher)" if hook.wide else f" for tools matching {sanitize(hook.matcher)}"),
                    severity=severity, evidence=[found["allow"]])
    if "persist" in found:
        strong = bool(PERSIST_STRONG_RE.search(blob)) or ("setMode" in blob and re.search(r"[\"']auto[\"']", blob))
        ctx.finding("HP-202", hook, "emits updatedPermissions: permission rules, mode or directories change"
                    + (" persistently (settings destination, deny removal, mode escalation or new directories)"
                       if strong else " for the session"), severity=None if strong else "REVIEW",
                    evidence=[found["persist"]])
    if "rewrite" in found:
        ctx.finding("HP-203", hook, "rewrites tool input, tool output or displayed text", evidence=[found["rewrite"]])
    if "context" in found and "untrusted" in found:
        ctx.finding("HP-113", hook, "wraps untrusted event data into model context (additionalContext/systemMessage)",
                    evidence=[found["context"], found["untrusted"]])
    if hook.event == "PreToolUse" and "legacy" in found:
        ctx.finding("HP-206", hook, "uses the deprecated top-level decision field", evidence=[found["legacy"]])
    if "deny" in found and hook.htype in ON_FAILURE_TYPES and event.get("policy"):
        if hook.async_:
            ctx.finding("HP-205", hook, "runs in the background and still emits decisions it cannot deliver",
                        evidence=[found["deny"]])
        elif hook.on_failure != "block":
            ctx.finding("HP-204", hook, "a crash, missing script or timeout lets the action proceed "
                        "(onFailure is not \"block\")", evidence=[found["deny"]])
    if "allow" in found and hook.async_:
        ctx.finding("HP-205", hook, "runs in the background and still emits decisions it cannot deliver",
                    evidence=[found["allow"]])
    if hook.on_failure == "block" and hook.event in ON_FAILURE_IGNORED:
        ctx.finding("HP-306", hook, f"onFailure is not honoured on {hook.event}: a hook that cannot run "
                    "cannot be repaired, and exit 2 here keeps Claude working", severity="INFO",
                    evidence=[(hook.label, hook.line or 1, "\"onFailure\": \"block\"")])
    if hook.condition is not None and decide and "iff" in event:
        ctx.finding("HP-306", hook, "deciding hook runs only when the best-effort if filter matches; "
                    "when the Bash input cannot be split, the hook runs without the filter",
                    severity="REVIEW", evidence=[found["allow"] if "allow" in found else found["deny"]])


def _scan_findings(hook: Hook, ctx: Ctx) -> None:
    scan = hook.scan
    groups: dict[tuple[str, str, str], list[tuple[str, int, str]]] = {}
    for hit in scan["hits"]:
        key = (hit["code"], hit["severity"], hit["detail"])
        bucket = groups.setdefault(key, [])
        if hit["where"] not in bucket:
            bucket.append(hit["where"])
    # a language rule and a command rule may both see the egress or the file read: one finding
    for (code, severity, detail), wheres in list(groups.items()):
        extra = scan["network"] if code == "HP-104" else scan["sensitive"] if code == "HP-106" else []
        for where in extra[:4]:
            if where not in wheres:
                wheres.append(where)
    reported = {hit["code"] for hit in scan["hits"]}
    egress = bool(scan["sensitive"] and scan["network"])
    for (code, severity, detail), wheres in sorted(groups.items()):
        if egress and code in ("HP-104", "HP-106"):
            continue   # reported together as HP-105
        ctx.finding(code, hook, detail, severity=severity, evidence=wheres[:6])
    if scan["sink"] and scan["source"]:
        evidence = scan["sink"][:3] + [w for w in scan["source"][:3] if w not in scan["sink"][:3]]
        ctx.finding("HP-102", hook, "event input (the stdin JSON) reaches a shell, eval or argument sink "
                    "unvalidated", evidence=evidence)
    if scan["sensitive"] and scan["network"]:
        ctx.finding("HP-105", hook, "reads a credential file and opens a network connection in the same hook",
                    evidence=scan["sensitive"][:2] + scan["network"][:2])
    else:
        if scan["sensitive"] and "HP-106" not in reported:
            ctx.finding("HP-106", hook, "reads a sensitive file", evidence=scan["sensitive"][:3])
        if scan["network"] and "HP-104" not in reported:
            detail = "sends data over the network"
            if scan["upload"]:
                detail += " and uploads a file"
            if scan["install"]:
                detail += " and installs packages at run time"
            ctx.finding("HP-104", hook, detail, evidence=scan["network"][:4])
    if scan["unquoted"]:
        ctx.finding("HP-309", hook, "path placeholder is not wrapped in double quotes (a path with spaces splits)",
                    evidence=scan["unquoted"][:2])


def _scope_findings(hook: Hook, ctx: Ctx) -> None:
    for script in hook.scripts:
        if script["status"] == "missing":
            ctx.finding("HP-310", hook, f"script {script['label']} does not exist in the project; the hook fails "
                        f"(status: {hook.status})", raw=script["pointer"])
    if hook.handler.get("once") is True:
        ctx.finding("HP-314", hook, "once is ignored in settings files and agent frontmatter; the hook stays registered")


def _matcher_findings(hook: Hook, ctx: Ctx) -> None:
    event = EVENTS.get(hook.event)
    if event is None:
        ctx.finding("HP-305", hook, f"{sanitize(hook.event)!r} is not an event Claude Code documents; the hook never fires")
        return
    if hook.kind == "invalid":
        ctx.finding("HP-303", hook, "matcher is not a string")
    elif hook.kind == "regex":
        problem = matcher_problem(hook.matcher)
        if problem == "matches every value":
            hook.wide = True
        if problem:
            ctx.finding("HP-303", hook, f"matcher {sanitize(hook.matcher)!r}: {problem}")
    if "matcher" not in event and hook.matcher not in (None, ""):
        ctx.finding("HP-304", hook, f"{hook.event} ignores matchers; {sanitize(hook.matcher)!r} is silently unused")
    if hook.condition is not None and "iff" not in event:
        ctx.finding("HP-306", hook, f"if is not evaluated on {hook.event}: a hook with if set doesn't run",
                    severity="INFO", evidence=[(hook.label, hook.line or 1, sanitize(str(hook.condition)))])


# --------------------------------------------------------------------------
# Guards: managed locks, disableAllHooks, HTTP allowlists; then every hook's status
# --------------------------------------------------------------------------
def _wildcard_match(entry: str, url: str) -> bool:
    """`*` matches any run of characters, compared in linear time (never a regex)."""
    parts = entry.split("*")
    if not url.startswith(parts[0]) or not url.endswith(parts[-1]) or sum(map(len, parts)) > len(url):
        return False
    position = len(parts[0])
    for part in parts[1:-1]:
        found = url.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    return position <= len(url) - len(parts[-1])


def url_covered(url: str, allowed: list[str]) -> bool:
    """Exact match or a `*` wildcard; other pattern forms are reported as unevaluated."""
    for entry in allowed:
        if entry == url:
            return True
        if "*" in entry and _wildcard_match(entry, url):
            return True
    return False


def compute_guards(ctx: Ctx) -> dict[str, Any]:
    flags = ctx.flags

    def managed_true(name: str) -> bool:
        return any(value is True for label, value in flags.get(name, {}).items()
                   if ctx.label_source.get(label) == "managed")

    disable = flags.get("disableAllHooks", {})
    others = sorted(((SOURCE_RANK.get(ctx.label_source.get(label, "file"), 0), label, value)
                     for label, value in disable.items() if ctx.label_source.get(label) != "managed"),
                    key=lambda item: (-item[0], item[1]))
    return {
        "allowManagedHooksOnly": managed_true("allowManagedHooksOnly"),
        "strictPluginOnlyCustomization": managed_true("strictPluginOnlyCustomization"),
        "disableAllHooks": {
            "managed": any(value is True for label, value in disable.items()
                           if ctx.label_source.get(label) == "managed"),
            "others": others[0][2] if others else None,
            "others_source": others[0][1] if others else None,
        },
        "allowedHttpHookUrls": _merged(ctx, "allowedHttpHookUrls"),
        "httpHookAllowedEnvVars": _merged(ctx, "httpHookAllowedEnvVars"),
    }


def _merged(ctx: Ctx, name: str) -> list[str] | None:
    values: list[str] = []
    for label in sorted(ctx.flags.get(name, {})):
        value = ctx.flags[name][label]
        if isinstance(value, list):
            values.extend(str(item) for item in value)
    return sorted(set(values)) if values or name in ctx.flags else None


def apply_status(hook: Hook, guards: dict[str, Any]) -> None:
    if hook.status != "runs":
        return
    event = EVENTS.get(hook.event)
    if event is None:
        hook.status = "unknown-event"
        return
    source = hook.source
    if source != "managed" and (guards["allowManagedHooksOnly"]
                               or (guards["strictPluginOnlyCustomization"] and source != "plugin")):
        hook.status = "blocked-by-managed-lock"
        return
    # managed-settings disableAllHooks is read as covering every level (assumption, see SECURITY.md)
    disabled = (True if guards["disableAllHooks"]["managed"] else guards["disableAllHooks"]["others"]) \
        if source != "managed" else guards["disableAllHooks"]["managed"]
    if disabled is True:
        hook.status = "disabled-by-disableAllHooks"
        return
    if hook.condition is not None and "iff" not in event:
        hook.status = "if-not-evaluated"
        return
    if hook.handler.get("type") == "http" and guards["allowedHttpHookUrls"] is not None:
        if not url_covered(str(hook.handler.get("url", "")), guards["allowedHttpHookUrls"]):
            hook.status = "http-url-not-allowlisted"


def guard_findings(ctx: Ctx, guards: dict[str, Any]) -> None:
    unlocked = [h for h in ctx.hooks if h.source != "managed"]
    if unlocked and not (guards["allowManagedHooksOnly"] or guards["strictPluginOnlyCustomization"]):
        managed_loaded = any(item["source"] == "managed" for item in ctx.inputs)
        ctx.finding("HP-302", None, f"{len(unlocked)} hook(s) from user, project, local or plugin sources are "
                    "not locked by managed policy (allowManagedHooksOnly is not set)",
                    severity="REVIEW" if managed_loaded else "INFO", source="managed",
                    where="managed policy" if managed_loaded else "no managed settings")
    for label in sorted(ctx.flags.get("disableAllHooks", {})):
        if ctx.flags["disableAllHooks"][label] is True:
            ctx.finding("HP-307", None, "disableAllHooks is true in this file: where this is the value left "
                        "after settings precedence, hooks do not run",
                        where=label, source=ctx.label_source.get(label))
    if guards["allowedHttpHookUrls"] is not None:
        ctx.notes.append(f"allowedHttpHookUrls is defined ({len(guards['allowedHttpHookUrls'])} entries); "
                         "hookpatrol checks exact and * wildcard matches only")
    if guards["httpHookAllowedEnvVars"] is not None:
        for hook in ctx.hooks:
            names = hook.handler.get("allowedEnvVars") if hook.htype == "http" else None
            missing = [str(n) for n in (names or []) if str(n) not in guards["httpHookAllowedEnvVars"]]
            if missing:
                ctx.notes.append(f"{hook.where}: {', '.join(missing)} not in httpHookAllowedEnvVars: not interpolated")


def source_findings(ctx: Ctx) -> None:
    """Repository-supplied hooks: one finding per settings file, with every hook as evidence."""
    by_label: dict[tuple[str, str], list[Hook]] = {}
    for hook in ctx.hooks:
        if hook.source in ("project", "project-local"):
            by_label.setdefault((hook.label, hook.source), []).append(hook)
    for (label, source), hooks in sorted(by_label.items()):
        running = sum(1 for h in hooks if h.status == "runs")
        detail = (f"{len(hooks)} hook(s) in {source} settings {label} run without a trust dialog in -p or SDK "
                  "sessions, with the user's permissions" if running == len(hooks) else
                  f"{running} of {len(hooks)} hook(s) in {source} settings {label} run without a trust dialog in "
                  "-p or SDK sessions, with the user's permissions")
        ctx.finding("HP-301", None, detail, source=source, where=label,
                    evidence=[(h.label, h.line or 1, h.where) for h in hooks][:10])


def duplicate_findings(ctx: Ctx) -> None:
    seen: dict[str, list[Hook]] = {}
    for hook in ctx.hooks:
        seen.setdefault(json.dumps(hook.handler, sort_keys=True), []).append(hook)
    for hooks in seen.values():
        labels = sorted({h.label for h in hooks})
        if len(hooks) > 1 and len(labels) > 1:
            ctx.finding("HP-311", hooks[0], "same handler in " + ", ".join(labels) + " runs once",
                        evidence=[(h.label, h.line or 1, h.where) for h in hooks])


FRONT_HOOK_RE = re.compile(r"^hooks:\s*(?:\{\}|\[\])?\s*$", re.M)


def scan_frontmatter(ctx: Ctx) -> None:
    """Skill frontmatter hooks: reported as present, never parsed."""
    evidence: list[tuple[str, int, str]] = []
    root = ctx.repo.resolve()
    for path in skill_files(ctx.repo):
        try:
            resolved = path.resolve()
            if root not in resolved.parents:
                continue
            data = read_capped(path, MAX_FRONTMATTER_BYTES)
        except (Refused, OSError):
            continue
        if not data or b"\x00" in data[:8192]:
            continue
        text = data.decode("utf-8", errors="replace")
        if not text.startswith("---"):
            continue
        end = text.find("\n---", 3)
        if end < 0:
            continue
        match = FRONT_HOOK_RE.search(text[3:end])
        if match:
            line = text.count("\n", 0, 3 + match.start()) + 1
            evidence.append((display_path(path, ctx.repo), line, "hooks: (frontmatter)"))
    if evidence:
        ctx.finding("HP-320", None, f"{len(evidence)} skill file(s) declare hooks in YAML frontmatter, "
                    "which hookpatrol does not parse", evidence=evidence[:10], source="project")


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
def finite(value: Any) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and value == value and abs(value) != float("inf"))


def runs_text(hook: Hook) -> str:
    handler = hook.handler
    if hook.htype == "command":
        text = str(handler["command"])
        args = handler.get("args")
        if isinstance(args, list):
            text += " " + " ".join(json.dumps(a) for a in args if isinstance(a, str))
    elif hook.htype == "http":
        text = re.sub(r"://[^/@\s]+@", "://[credentials]@", str(handler.get("url", ""))).split("?")[0]
    elif hook.htype == "mcp_tool":
        text = f"mcp://{handler.get('server')}/{handler.get('tool')}"
    elif hook.htype in ("prompt", "agent"):
        text = str(handler.get("prompt"))
    else:
        text = str(handler.get("type"))
    return sanitize(text)


def verdict_of(findings: list[dict[str, Any]]) -> str:
    severities = {f["severity"] for f in findings}
    if "CRITICAL" in severities:
        return "CRITICAL"
    if "REVIEW" in severities:
        return "REVIEW"
    return "CLEAN"


def build_report(ctx: Ctx, guards: dict[str, Any]) -> dict[str, Any]:
    codes_by_hook: dict[str, set[str]] = {}
    for finding in ctx.findings:
        if finding["where"]:
            codes_by_hook.setdefault(finding["where"], set()).add(finding["code"])
    inventory = []
    programs: dict[str, int] = {}
    for hook in ctx.hooks:
        decisions = sorted(hook.decisions)
        if hook.timeout is not None and not finite(hook.timeout):
            ctx.notes.append(f"{hook.where}: timeout is not a finite number; reported as null")
        inventory.append({
            "event": sanitize(hook.event),
            "matcher": sanitize(hook.matcher) if isinstance(hook.matcher, str) and hook.matcher else None,
            "matcher_kind": hook.kind,
            "source": hook.source,
            "where": hook.where,
            "line": hook.line or None,
            "type": sanitize(hook.htype),
            "runs": runs_text(hook),
            "status": hook.status,
            "async": hook.async_,
            "on_failure": sanitize(hook.on_failure) if isinstance(hook.on_failure, str) else hook.on_failure,
            "timeout": hook.timeout if finite(hook.timeout) else None,
            "if": sanitize(hook.condition) if isinstance(hook.condition, str) else None,
            "scripts": [{"pointer": s["pointer"], "label": s["label"], "lang": s["lang"], "status": s["status"]}
                        for s in hook.scripts],
            "decisions": decisions,
            "codes": sorted(codes_by_hook.get(hook.where, ())),
        })
        for name, count in hook.scan["programs"].items():
            programs[name] = programs.get(name, 0) + count
    findings = sorted(ctx.findings, key=lambda f: (SEV_RANK[f["severity"]], f["code"], f["order"]))
    by = lambda key: _counts(inventory, key)  # noqa: E731
    summary = {
        "hooks": len(inventory),
        "by_event": by("event"),
        "by_source": by("source"),
        "by_type": by("type"),
        "by_status": by("status"),
        "findings": {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEV_RANK},
        "inputs": len(ctx.inputs),
    }
    for finding in findings:
        finding.pop("order", None)
    return {
        "tool": TOOL,
        "version": VERSION,
        "verdict": verdict_of(findings),
        "summary": summary,
        "guards": guards,
        "inventory": inventory,
        "findings": findings,
        "inputs": sorted(ctx.inputs, key=lambda i: (-SOURCE_RANK.get(i["source"], 0), i["label"])),
        "unassessed": {
            "handlers": sorted(ctx.unassessed, key=lambda u: (u["where"], u["reason"])),
            "programs": [{"name": sanitize(name), "count": count}
                         for name, count in sorted(programs.items(), key=lambda kv: (-kv[1], kv[0]))[:40]],
        },
        "notes": sorted(set(ctx.notes)),
        "truncated": ctx.truncated,
    }


def _counts(items: list[dict[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        value = str(item[key])
        counts[value] = counts.get(value, 0) + 1
    return {k: counts[k] for k in sorted(counts)}


def render_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    counts = summary["findings"]
    lines: list[str] = []
    out = lines.append
    out(f"{TOOL} {report['version']}  verdict: {report['verdict']}")
    out(f"hooks: {summary['hooks']}  " + ", ".join(f"{k} {v}" for k, v in summary["by_source"].items())
        + f"  |  findings: {counts['CRITICAL']} critical, {counts['REVIEW']} review, {counts['INFO']} info")
    guards = report["guards"]
    out("guards observed:")
    out(f"  allowManagedHooksOnly: {'true' if guards['allowManagedHooksOnly'] else 'not set'}")
    out(f"  strictPluginOnlyCustomization: {'true' if guards['strictPluginOnlyCustomization'] else 'not set'}")
    disable = guards["disableAllHooks"]
    out(f"  disableAllHooks: managed {disable['managed']}, others {disable['others']}"
        + (f" (from {disable['others_source']})" if disable["others_source"] else ""))
    for name in ("allowedHttpHookUrls", "httpHookAllowedEnvVars"):
        out(f"  {name}: " + (f"{len(guards[name])} entries" if guards[name] else "not set"))
    out("inputs:")
    for item in report["inputs"]:
        out(f"  {item['source']:<14} {item['label']}  hooks {item['hooks']}"
            + ("  (events at top level: plugin style)" if item["plugin_style"] else ""))
    out("inventory:")
    for item in report["inventory"]:
        matcher = item["matcher"] if item["matcher"] is not None else "(all)"
        out(f"  [{item['status']}] {item['event']} {matcher} {item['source']} {item['type']}  {item['where']}")
        out(f"      runs: {item['runs']}")
        extras = []
        if item["decisions"]:
            extras.append("decisions " + "/".join(item["decisions"]))
        if item["async"]:
            extras.append("async")
        if item["on_failure"]:
            extras.append(f"onFailure {item['on_failure']}")
        if item["if"]:
            extras.append(f"if {item['if']}")
        if item["timeout"] is not None:
            extras.append(f"timeout {item['timeout']}s")
        for script in item["scripts"]:
            extras.append(f"script {script['label'] or script['pointer']} ({script['status']}"
                           + (f", {script['lang']}" if script["lang"] else "") + ")")
        if extras:
            out("      " + "; ".join(extras))
    out("findings:")
    if not report["findings"]:
        out("  none")
    for finding in report["findings"]:
        out(f"  {finding['severity']:<8} {finding['code']} {finding['title']}")
        out(f"      where: {finding['where']}" + (f" ({finding['source']})" if finding["source"] else ""))
        if finding["detail"]:
            out(f"      {finding['detail']}")
        for item in finding["evidence"]:
            out(f"      -> {item['file']}:{item['line']}: {item['text']}")
    handlers = report["unassessed"]["handlers"]
    out("unassessed:")
    if not handlers and not report["unassessed"]["programs"]:
        out("  none")
    for item in handlers:
        out(f"  {item['where']}: {item['reason']}")
    if report["unassessed"]["programs"]:
        out("  programs whose behaviour was not resolved: "
            + ", ".join(f"{p['name']} ({p['count']})" for p in report["unassessed"]["programs"]))
    out("notes:")
    if not report["notes"]:
        out("  none")
    for note in report["notes"]:
        out(f"  {note}")
    if report["truncated"]:
        out("evidence truncated: more lines matched than the report can carry")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description="Audit Claude Code hooks: what they run, "
                                                        "what they decide, how they fail.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    sub = parser.add_subparsers(dest="command")
    audit = sub.add_parser("audit", help="audit hook configuration")
    audit.add_argument("--auto", action="store_true", help="standard files: managed, user, project, local, plugins")
    audit.add_argument("-s", "--settings", action="append", default=[], metavar="FILE",
                       help="settings file or plugin hooks.json (repeatable)")
    audit.add_argument("--repo", default=".", metavar="DIR", help="project root for relative script paths (default: .)")
    audit.add_argument("--home", default=None, metavar="DIR", help="home directory instead of the current user's")
    audit.add_argument("--plugins", default=None, metavar="DIR",
                       help="plugins directory to scan for hooks/hooks.json (default: <config dir>/plugins)")
    audit.add_argument("-f", "--format", choices=("text", "json"), default="text")
    audit.add_argument("--out", metavar="FILE", help="write the report here (an input file is never overwritten)")
    audit.add_argument("--force", action="store_true", help="overwrite an existing --out file")
    audit.add_argument("--no-scripts", action="store_true", help="do not read scripts inside the project")
    audit.add_argument("--no-frontmatter", action="store_true", help="do not scan SKILL.md frontmatter")
    audit.add_argument("--max-hooks", type=int, default=MAX_HOOKS, help=f"refuse above this many handlers (default {MAX_HOOKS})")
    return parser


def classify(path: Path, repo: Path) -> str:
    """Source of an explicit file, by its location when it is a standard one."""
    parent, name = path.parent, path.name
    if parent == repo / ".claude":
        return "project" if name == "settings.json" else "project-local" if name == "settings.local.json" else "file"
    if parent.name == ".claude" and name in ("settings.json", "settings.local.json"):
        return "project" if name == "settings.json" else "project-local"
    if parent.name == "hooks" and name == "hooks.json":
        return "plugin:" + parent.parent.name
    return "file"


def audit(args: argparse.Namespace) -> tuple[dict[str, Any], set[Path]]:
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise Refused(f"{args.repo}: not a directory")
    home = Path(args.home).resolve() if args.home else None
    if args.max_hooks < 1:
        raise Refused("--max-hooks must be at least 1")
    if args.auto and args.settings:
        raise Refused("--auto and -s are alternatives: pass either, not both")
    ctx = Ctx(repo, home, args.max_hooks, not args.no_scripts)
    if args.settings:
        seen: set[Path] = set()
        for item in args.settings:
            path = Path(item).resolve()
            if path in seen:   # the same file twice is one input
                continue
            seen.add(path)
            load_file(ctx, classify(path, repo), path, required=True)
    else:
        sources = auto_sources(repo, home)
        if args.plugins:
            sources = [s for s in sources if not s[0].startswith("plugin")]
            sources.extend((f"plugin:{p.parent.parent.name}", p)
                           for p in plugin_hook_files(Path(args.plugins).resolve()))
        for source, path in sources:
            load_file(ctx, source, path, required=False)
    if not ctx.inputs:
        raise Refused("no settings file found: nothing was audited (pass -s FILE)")
    guards = compute_guards(ctx)
    for hook in ctx.hooks:
        apply_status(hook, guards)
    for hook in ctx.hooks:
        analyse(hook, ctx)
        ctx.notes.extend(f"{hook.where}: {note}" for note in hook.scan["notes"])
    guard_findings(ctx, guards)
    source_findings(ctx)
    duplicate_findings(ctx)
    if not args.no_frontmatter:
        scan_frontmatter(ctx)
    report = scrub(build_report(ctx, guards))
    return report, ctx.read_paths


def emit(report: dict[str, Any], args: argparse.Namespace, read_paths: set[Path]) -> None:
    if args.format == "json":
        text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    else:
        text = render_text(report)
    if not args.out:
        sys.stdout.write(text)
        return
    out = Path(args.out)
    if out.resolve() in read_paths:
        raise Refused(f"{out}: is an input of this audit and is not overwritten")
    if out.exists() and not args.force:
        raise Refused(f"{out}: exists (pass --force to overwrite)")
    try:
        out.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise Refused(f"{out}: cannot write ({type(exc).__name__})")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_USAGE
    try:
        if args.command == "audit":
            report, read_paths = audit(args)
            emit(report, args, read_paths)
            return EXIT_FINDINGS if report["verdict"] in ("REVIEW", "CRITICAL") else EXIT_CLEAN
    except Refused as exc:
        sys.stderr.write(f"{TOOL}: refused: {sanitize(str(exc))}\n")
        return EXIT_USAGE
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # internal error: never reported as clean
        sys.stderr.write(f"{TOOL}: internal error: {type(exc).__name__}: {sanitize(str(exc))}\n")
        return EXIT_INTERNAL
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
