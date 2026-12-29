# Design - hookpatrol

## Purpose

Read the hook configuration that Claude Code will apply (managed settings, user
settings, project and local settings, plugin hook files), and report for every
hook handler: where it comes from, what it runs, what it can decide, and how it
behaves when it fails - with the evidence a reviewer needs to check each claim.

## Shape

One file, `hookpatrol.py`, Python 3.10+ standard library only, offline and
read-only. `hookpatrol.py audit` prints a text or JSON report. Exit codes:
0 CLEAN, 1 REVIEW/CRITICAL findings, 2 usage error or refused input, 3 internal
error. A refused audit never prints CLEAN.

```
settings bytes --> parse (UTF-8, JSON object, size cap)
            --> walk hooks.{Event}[].{matcher, hooks[]}
            --> per handler: classify type, resolve status (does it run?)
            --> content analysis: inline command / args / url / local script
            --> findings with evidence lines (file, line, text)
            --> verdict = max severity; report scrubbed of control characters
```

## Inputs and refusal

* `--auto`: managed settings (`managed-settings.json`, `managed-settings.d/*.json`),
  user settings (`$CLAUDE_CONFIG_DIR` or `~/.claude/settings.json`), project
  `.claude/settings.json`, `.claude/settings.local.json`, plugin hook files
  (`**/hooks/hooks.json` under the plugins directory, depth-bounded), and the
  repository's `SKILL.md` frontmatter (presence only).
* `-s FILE` explicit settings or plugin hook files; `--repo DIR` (default `.`)
  sets the project root used for relative script paths and for the project sources.
* Refused (exit 2): unreadable/oversized/non-UTF-8/non-object input, more than
  2000 handlers, `--auto` combined with `-s`, an explicit file that does not
  exist, `--auto` finding no settings file at all. Oversized inputs are never
  partially read.

## Sources, precedence and status

Source ranks: managed 400, project-local 300, project 200, user 100, plugin 150
(a plugin is third-party code, shown as its own source). `disableAllHooks`:
a managed `true` is read as covering every level (stated as an assumption in
`SECURITY.md`); otherwise documented precedence among non-managed sources
(highest-ranked source that sets it wins) gives the value reported per source.
Each handler's status is one of:

| status | meaning |
| :- | :- |
| `runs` | nothing in the configuration stops it |
| `blocked-by-managed-lock` | `allowManagedHooksOnly` (or `strictPluginOnlyCustomization`) is true in managed settings |
| `disabled-by-disableAllHooks` | effective `disableAllHooks` is true for its source |
| `unknown-event` | the event name is not one Claude Code documents; the hook never fires |
| `if-not-evaluated` | the event does not evaluate `if`; "a hook with `if` set doesn't run" |
| `http-url-not-allowlisted` | `allowedHttpHookUrls` is defined and does not cover the URL |

Handlers that cannot run still get content findings (the configuration is
there; a later policy change makes it live) but are marked in the inventory.

## Analysis of command content

Shell form is tokenised with a quote-aware splitter (same algorithm as
grantblast) into pipelines and simple commands; exec form is analysed as
`[command] + args`. For each simple command the program name (basename, lower)
and arguments are checked against tables. A command that points at a script
inside the project (relative or `${CLAUDE_PROJECT_DIR}`/`${CLAUDE_PLUGIN_ROOT}`
path with a known extension) is read (64 KiB cap) and its lines are scanned
too; scripts outside the project and binaries are *unassessed*, never guessed,
and raise HP-316 so the hook is not called CLEAN.

Substitutions (`$(...)`, `<(...)`, backticks) are masked before a line is split,
so a `|` inside one cannot split the command; each body is scanned as text of
its own and linked to its pipeline (download chains across the substitution).
Wrappers (`sudo`, `env`, `timeout`, `flock`, ...) and env assignments are
stripped before the program is read. A program, an `eval`/`source` argument or
inline code that is a named variable is resolved from the plain assignments of
the same scope (a name assigned two different values is unknown; a
self-referencing `${X:-default}` falls back to its default); an unquoted
expansion is split into words and never re-parsed, as the shell does. What
cannot be resolved is HP-317. Shell and interpreter `-c`/inline code is scanned
with the rules of its language (python, javascript, powershell, ruby, perl,
php); a documented `shell: "powershell"` selects the PowerShell rules. Heredocs
are recognised only at an unquoted redirection position.

Decision strings (`permissionDecision: allow`, `behavior: allow`, `exit 2`,
`updatedPermissions`, `setMode`, `additionalContext`, ...) are searched in
inline code and in script text; they drive the "power" findings.

## Findings (code, default severity)

1xx - what the hook does: 101 remote fetch-and-run (CRITICAL), 102 event data
reaches a shell/eval sink (CRITICAL), 103 on-demand package runner (REVIEW,
CRITICAL with auto-confirm), 104 network egress (REVIEW), 105 secret read +
egress (CRITICAL), 106 sensitive file read (REVIEW), 107 privileged or
destructive command (per item), 108 writes Claude configuration (CRITICAL),
109 HTTP hook destination (CRITICAL non-HTTPS or credentials, else REVIEW),
110 environment in headers (REVIEW, CRITICAL for secret-looking names),
111 MCP tool hook receives event data (REVIEW), 112 inline code instead of a
script (INFO), 113 untrusted event data wrapped into context (REVIEW),
114 literal credential in configuration (CRITICAL).

2xx - what the hook can decide: 201 auto-allow (CRITICAL wide matcher, else
REVIEW), 202 persistent permission updates (CRITICAL), 203 rewrites input or
output (REVIEW), 204 policy hook fails open (REVIEW), 205 async hook that
emits decisions (CRITICAL), 206 deprecated PreToolUse decision fields (INFO).

3xx - configuration hygiene: 301 repository-supplied hook (REVIEW), 302 hooks
not locked by managed policy (INFO/REVIEW), 303 broken or everything-matching
matcher (REVIEW), 304 matcher on an event that ignores matchers (INFO),
305 unknown event name (INFO), 306 `if` gate that is best-effort or not evaluated
(REVIEW / INFO), 307 `disableAllHooks` set (REVIEW), 308 machine-specific path (INFO),
309 unquoted path placeholder in shell form (INFO), 310 script missing from the
project (REVIEW), 311 duplicate handler (INFO), 314 `once` outside skill
frontmatter (INFO), 315 unknown handler type (INFO), 316 script that cannot be
analysed - refused, binary, unknown type (REVIEW), 317 program or code held in a
variable hookpatrol cannot resolve (REVIEW), 320 frontmatter hooks present but
unparsed (INFO).

Severity never lowers a finding below its documented default except where the
matcher narrows the reach (201). Full text lives in `references/finding-codes.md`,
generated from the code table.

## Report

JSON: tool, version, verdict, summary, inventory (per handler: event, matcher,
source, where, type, what it runs (scrubbed, 240 chars), status, decisions,
async, onFailure, timeout, if, findings), guards (allowManagedHooksOnly,
strictPluginOnlyCustomization, disableAllHooks per source, allowedHttpHookUrls,
httpHookAllowedEnvVars), inputs, findings, unassessed, notes, truncated.
Text: the same information in sections. Two runs on the same inputs produce
byte-identical reports (no timestamps, sorted iteration order).

## Security of the tool itself

Untrusted content never reaches a shell: no `subprocess`, `socket`, `urllib`,
`eval`, `exec`, `compile`, `pickle` or `__import__` in the module (asserted by
a test). Strings from files are escaped (control and bidi characters) before
printing; every string in the report goes through `scrub`. Files are read by
size first and refused above the cap; devices, sockets and directories are not
read. JSON nesting depth and handler counts are bounded, and so is the work: at most
4 MiB of text is scanned per audit (refused beyond), script scans are cached
per file, the only pattern compiled from configuration text is the hook's own
matcher (one nested more than 100 groups deep is not probed), and allowlist
wildcards are matched in linear time. Every string in the report is redacted
(credential patterns, URL userinfo) before it is escaped. The tool writes only
with `--out`, never over an existing file without `--force`, and never over a
file it read in the same audit.
