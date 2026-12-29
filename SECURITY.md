# Security policy

hookpatrol is a security tool, so its own security and the honesty of its
claims matter. This document states the threat model, the measures taken, and
what the tool does **not** do.

## Threat model

hookpatrol reads files it does not control: settings files and scripts written
by other people, possibly hostile. It must never turn that content into code
execution, must not crash into a false CLEAN verdict, and must not leak
secrets or control characters into the report or the terminal.

| Threat | Measure |
| :- | :- |
| Untrusted text reaches a shell | No `subprocess`, `os.system`, `eval`, `exec`, `compile`, `__import__`, `socket`, `urllib` or `pickle` anywhere in the module; a test parses the module's own AST to prove it |
| A hook is executed "to see what it does" | Never. Hooks are parsed as JSON and their commands as text; scripts are read as files, bounded to 64 KiB |
| A planted module shadows the standard library | Run with `python3 -I` as documented; a test runs the CLI from a directory containing a planted `json.py` |
| Control, bidi or invisible characters in output | Every string passes through `escape`/`scrub`; a test feeds ESC, RLO, ZWSP and BEL into events, matchers, URLs and headers |
| Secrets ending up in the report | Every string in the report - evidence, `runs`, subjects, notes - passes through `redact`: known credential patterns become `[redacted]` and URL userinfo `[credentials]`; header values are never printed; a symlink or `..` that leaves the project is refused rather than read |
| Resource exhaustion (JSON bombs, hostile commands) | Settings capped at 256 KiB, scripts at 64 KiB, nesting depth 60, handlers `--max-hooks` (default 2000), evidence lines 400, bounded directory walks, a deterministic work budget (4 MiB of scanned text, refused beyond), script scans cached per file, the only pattern compiled from configuration text is the hook's own matcher and one nested more than 100 groups deep is not probed, allowlist wildcards matched linearly |
| Partial audit reported as clean | Malformed structure, non-UTF-8, non-object JSON, NaN/Infinity, a missing required field, a FIFO or device: all refused with exit 2 and no report. `--auto` finding nothing is refused |
| Overwriting the user's files | Writes only with `--out`; existing files need `--force`; an input of the same audit is never an output |
| Non-regular files | Devices, sockets, directories and FIFOs are not read (a symlink to one is refused) |
| Internal error reported as clean | Any exception becomes exit 3 with no report |

## What hookpatrol does not do

- **It does not prove a hook is safe.** Findings are pattern matches on text. A
  script can hide what it does from the patterns (encoded payloads, indirect
  calls, a binary). An audit is not a guarantee, and "CLEAN" means "nothing in
  this configuration matched the rules", not "safe".
- **It does not execute hooks or resolve what an unreadable script does.**
  Such handlers are listed under *unassessed* and raise HP-316 (REVIEW), so the
  hook that runs them is not called CLEAN; read that list.
- **It does not follow variables beyond plain assignments.** A program or code
  held in a variable is resolved from plain assignments in the same command
  string or script; anything else (a value from the environment, a function's
  local, a positional parameter) is HP-317, not analysed.
- **It does not probe deeply nested matchers.** A matcher nested more than 100
  groups deep is checked for syntax but not for matching everything.
- **It does not run PowerShell.** `shell: "powershell"` hooks and `pwsh`
  commands are scanned with text rules that were exercised on Linux only.
- **It does not parse skill or subagent frontmatter hooks.** It reports them
  as present (HP-320) so you can review them by hand.
- **It does not model every documented rule.** `FileChanged` and `StopFailure`
  use a narrower exact-match character set; `allowedHttpHookUrls` matching is
  checked as exact or `*` wildcard only; the handler type `agent` is
  experimental and its capabilities are not assessed. A managed
  `disableAllHooks: true` is read as covering every settings level.
- **It does not see run-time conditions.** Whether a hook actually fires
  depends on the session's trust state, plugin enablement, Claude Code version
  (`onFailure` needs v2.1.295+) and settings precedence it approximates as
  documented on 2026-12-29.
- **It does not edit anything.** Fixing a hook is your decision.

## Reporting a vulnerability

Open a private security advisory on the repository, or an issue without the
sensitive details. Please include the version (`hookpatrol.py --version`) and a
minimal configuration file that reproduces the problem, with secrets removed.
