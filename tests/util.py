"""Shared helpers for the hookpatrol test-suite (standard library only)."""
import atexit
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
_HOLDERS = []          # keep TemporaryDirectory objects alive until the process exits
atexit.register(lambda: [h.cleanup() for h in _HOLDERS])


def load():
    sys.dont_write_bytecode = True   # running the tests writes nothing into the project tree
    spec = importlib.util.spec_from_file_location("hookpatrol", ROOT / "hookpatrol.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HP = load()


def quiet(fn, *args, **kwargs):
    """Call a function with stdout/stderr captured; returns (result, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


def sandbox():
    """An empty directory tree where --auto looks: cfg/ for the user, managed/ for policy."""
    empty = _holder()
    (empty / "cfg").mkdir()
    (empty / "managed").mkdir()
    return empty


def env_for(empty, config=True):
    """Environment patch pointing the standard locations at the sandbox."""
    changes = {"HOOKPATROL_MANAGED_DIR": str(empty / "managed")}
    if config:
        changes["CLAUDE_CONFIG_DIR"] = str(empty / "cfg")
    else:
        changes["CLAUDE_CONFIG_DIR"] = ""
    return mock.patch.dict("os.environ", changes)


def run_report(args, env=None, config=True):
    """Run the CLI and return (JSON report or None when refused, exit code).

    Without `env` the standard locations point at an empty directory, so a test
    never sees the real machine's settings. Pass `env=sandbox()` to place files
    under cfg/ or managed/ yourself."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "report.json"
        with env_for(env or sandbox(), config):
            code, _, _ = quiet(HP.main, ["audit", *args, "-f", "json", "--out", str(out)])
        report = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    return report, code


def write_settings(hooks, directory=None, extra=None, name="settings.json", sub=""):
    """Write a settings file with the given hooks mapping; returns its path."""
    folder = Path(directory) if directory else _holder()
    data = {"hooks": hooks}
    if extra:
        data.update(extra)
    path = folder / sub / name if sub else folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return str(path)


def _holder():
    holder = tempfile.TemporaryDirectory()
    _HOLDERS.append(holder)
    return Path(holder.name)


def repo_with(files, directory=None):
    """Create a repository tree from {relative path: content}; returns its path."""
    folder = Path(directory) if directory else _holder()
    for rel, content in files.items():
        target = folder / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return str(folder)


def handler(event, command, matcher=None, **fields):
    """Build one hook group: {'matcher': m, 'hooks': [{type: command, command, **fields}]}."""
    hook = {"type": "command", "command": command}
    if "async_" in fields:                 # `async` is a Python keyword
        fields["async"] = fields.pop("async_")
    hook.update(fields)
    group = {"hooks": [hook]}
    if matcher is not None:
        group["matcher"] = matcher
    return {event: [group]}


def audit(hooks, files=None, extra=None, more=()):
    """Audit one in-memory settings mapping against an optional repo tree; returns the report."""
    with tempfile.TemporaryDirectory() as tmp:
        settings = write_settings(hooks, directory=tmp, extra=extra)
        repo = repo_with(files or {}, directory=tmp)
        return run_report(["-s", settings, "--repo", repo, *more])[0]


def codes(report):
    return [f["code"] for f in report["findings"]]


def for_code(report, code):
    return [f for f in report["findings"] if f["code"] == code]


def first(report, code):
    findings = for_code(report, code)
    return findings[0] if findings else None


def scan(text):
    """Run the shell scanner on one line; returns the raw scan structure."""
    out = HP.new_scan()
    HP.scan_shell([("t", 1, text)], out)
    return out
