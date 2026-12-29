# Finding codes

Generated from the `CODES` table in `hookpatrol.py`. Default severity is shown; a
finding can be more severe when its reach is wider (HP-201 with an all-matching
matcher is CRITICAL) or less severe when no stronger marker is present (HP-202 for a
session-only update is REVIEW; HP-302 is INFO when no managed settings exist).

## HP-1xx - What the hook does

| Code | Severity | Title |
| :- | :- | :- |
| HP-101 | CRITICAL | downloads and runs remote code |
| HP-102 | CRITICAL | event input reaches a shell or eval sink |
| HP-103 | REVIEW | on-demand package runner executes whatever the registry serves |
| HP-104 | REVIEW | hook sends data over the network |
| HP-105 | CRITICAL | reads a credential file and talks to the network |
| HP-106 | REVIEW | reads a sensitive file |
| HP-107 | REVIEW | privileged or destructive command |
| HP-108 | CRITICAL | writes Claude Code configuration or policy |
| HP-109 | REVIEW | HTTP hook posts the event to a remote endpoint |
| HP-110 | REVIEW | environment variables interpolated into HTTP headers |
| HP-111 | REVIEW | MCP tool hook hands event data to an MCP server |
| HP-112 | INFO | logic lives in an inline code string, not a versioned script |
| HP-113 | REVIEW | untrusted event data is wrapped into model context |
| HP-114 | CRITICAL | credential embedded in hook configuration |

## HP-2xx - What the hook can decide

| Code | Severity | Title |
| :- | :- | :- |
| HP-201 | REVIEW | hook auto-approves tool calls or permissions |
| HP-202 | CRITICAL | hook rewrites permission rules, mode or directories |
| HP-203 | REVIEW | hook rewrites tool input, tool output or displayed text |
| HP-204 | REVIEW | policy hook fails open: a crash or timeout lets the action proceed |
| HP-205 | CRITICAL | async hook emits decisions it cannot deliver |
| HP-206 | INFO | deprecated PreToolUse decision fields |

## HP-3xx - Configuration hygiene

| Code | Severity | Title |
| :- | :- | :- |
| HP-301 | REVIEW | hook comes from the repository and runs without a trust dialog in -p or SDK sessions |
| HP-302 | REVIEW | hooks are not locked by managed policy |
| HP-303 | REVIEW | matcher is broken or matches everything |
| HP-304 | INFO | event ignores matchers |
| HP-305 | INFO | unknown event name: the hook never fires |
| HP-306 | REVIEW | deciding hook is gated by the best-effort if filter |
| HP-307 | REVIEW | disableAllHooks is set |
| HP-308 | INFO | machine-specific path |
| HP-309 | INFO | unquoted path placeholder in shell form |
| HP-310 | REVIEW | script the hook runs is missing from the project |
| HP-311 | INFO | same handler defined in more than one file runs once |
| HP-314 | INFO | once is only honored in skill frontmatter |
| HP-315 | INFO | unknown handler type: the hook never runs |
| HP-316 | REVIEW | hook runs a script hookpatrol could not analyse |
| HP-317 | REVIEW | program or code is held in a variable hookpatrol cannot resolve |
| HP-320 | INFO | frontmatter hooks are present but not parsed |
