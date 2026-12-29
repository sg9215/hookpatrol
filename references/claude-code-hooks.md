# Claude Code hooks - what hookpatrol encodes

Reviewed **2026-12-29** against the Claude Code hooks reference
(<https://code.claude.com/docs/en/hooks>) and hooks guide
(<https://code.claude.com/docs/en/hooks-guide>). When the product changes, this
file and the tables in `hookpatrol.py` (`EVENTS`, `ON_FAILURE_IGNORED`,
`ON_FAILURE_TYPES`) change together. hookpatrol reports what the documentation
said on that date; it does not inspect a running Claude Code.

## Where hooks live

`~/.claude/settings.json`, `.claude/settings.json` (committable),
`.claude/settings.local.json`, managed policy settings, plugin `hooks/hooks.json`,
skill frontmatter, subagent frontmatter. Entries **merge** across levels; the same
handler defined in more than one settings file runs once (a plugin's or skill's copy
stays separate).

## Handler types

| Type | Required | Notes |
| :- | :- | :- |
| `command` | `command` | exec form when `args` is set (no shell, placeholders substituted as plain strings); otherwise shell form (`sh -c` on Linux/macOS) |
| `http` | `url` | POSTs the event JSON; `headers` interpolate `$VAR`/`${VAR}` only for names in `allowedEnvVars` |
| `mcp_tool` | `server`, `tool` | `input` may substitute `${tool_input.x}` |
| `prompt` | `prompt` | a model answers; `$ARGUMENTS` substitution |
| `agent` | `prompt` | a subagent with tools answers; experimental |

Common fields: `if` (exactly one permission rule), `timeout` (command/HTTP/MCP 600 s,
prompt 30 s, agent 60 s; UserPromptSubmit, Interrupt, Pre/PostModelSwitch 30 s;
MessageDisplay 10 s; SessionEnd 1.5 s), `statusMessage`, `once` (skill frontmatter
only). Command hooks also take `async`, `asyncRewake`, `shell` ("bash"/"powershell"),
`onFailure` ("continue"/"block", v2.1.295+; for `mcp_tool` v2.1.328+). HTTP and
MCP hooks also take `onFailure`.

## Matchers

| Matcher | Evaluated as |
| :- | :- |
| `"*"`, `""`, omitted | every occurrence |
| letters, digits, `_`, `-`, spaces, commas, `|` | exact string or list |
| anything else | JavaScript regular expression, unanchored |

Events **without** matcher support (a matcher is silently ignored): UserPromptSubmit,
PostToolBatch, Stop, TeammateIdle, TaskCreated, TaskCompleted, WorktreeCreate,
WorktreeRemove, MessageDisplay, CwdChanged. `FileChanged` and `StopFailure` keep a
narrower exact set (letters, digits, `_`, `|`).

## Events as encoded

The table `EVENTS` in `hookpatrol.py` records, per event: whether a matcher is
honoured, whether exit code 2 blocks an action, whether the `if` filter is
evaluated, and whether a hook decision gates an action ("policy", which makes a
denying hook without `onFailure: "block"` fail open, HP-204).

| Event | Matcher | Exit 2 blocks | `if` evaluated | Policy gate |
| :- | :- | :- | :- | :- |
| PreToolUse | yes | yes | yes | yes |
| PermissionRequest | yes | no (use the `decision` object) | yes | yes |
| PostToolUse | yes | no | yes | no |
| PostToolUseFailure | yes | no | yes | no |
| PostToolBatch | no | yes | no | yes |
| PermissionDenied | yes | no | yes | no |
| PreSkillShellCommand | yes | yes | yes | yes |
| UserPromptSubmit | no | yes | no | yes |
| UserPromptExpansion | yes | yes | no | yes |
| Stop | no | yes | no | no |
| SubagentStop | yes | yes | no | no |
| TeammateIdle | no | yes | no | no |
| TaskCreated | no | yes | no | no |
| TaskCompleted | no | yes | no | no |
| ConfigChange | yes | yes | no | yes |
| PreCompact | yes | yes | no | yes |
| PreModelSwitch | yes | yes | no | yes |
| PostModelSwitch | yes | no | no | no |
| Elicitation | yes | yes | no | yes |
| ElicitationResult | yes | yes | no | yes |
| WorktreeCreate | no | yes (any non-zero fails) | no | no |
| WorktreeRemove | no | yes | no | no |
| SessionStart | yes | no | no | no |
| Setup | yes | no | no | no |
| SessionEnd | yes | no | no | no |
| Notification | yes | no | no | no |
| SubagentStart | yes | no | no | no |
| PostCompact | yes | no | no | no |
| CwdChanged | no | no | no | no |
| DirectoryAdded | yes | no | no | no |
| FileChanged | yes | no | no | no |
| StopFailure | yes | no | no | no |
| Interrupt | yes | no | no | no |
| InstructionsLoaded | yes | no | no | no |
| MessageDisplay | no | no | no | no |

`onFailure: "block"` has no effect on Stop, SubagentStop, TaskCompleted and
TeammateIdle hooks. An event name outside this table is reported as unknown
(HP-305): the hook never fires.

## The `if` filter

Evaluated only on PreToolUse, PostToolUse, PostToolUseFailure, PermissionRequest,
PermissionDenied and PreSkillShellCommand; on other events "a hook with `if` set
doesn't run". "When Claude Code can't split the Bash input into subcommands, it runs
your hook without applying the pattern. Because the `if` filter is best-effort, use
the permission system rather than a hook to enforce an allow or deny."

## Exit codes and failure

Exit 0 applies JSON output; exit 2 blocks on events that can block; any other exit,
a crash, a missing script or a timeout is a non-blocking error: "The action proceeds
unless the hook is one whose failure blocks the action, such as a hook with its
`onFailure` field set to `"block"`." "On `PreToolUse`, a timed-out ... hook doesn't
block the tool call ... so don't count on a stalled hook to act as a gate."
`onFailure: "block"` has no effect on background (`async`) command hooks either.

PermissionRequest: exit 2 is not read as a decision (use the `decision` object;
`onFailure: "block"` denies on failure).

## Decisions

- PreToolUse `hookSpecificOutput.permissionDecision`: `allow` skips the prompt,
  `deny`, `ask`, `defer`; `updatedInput` replaces the tool's arguments; several
  hooks combine as `deny` > `defer` > `ask` > `allow`. "Deny and ask rules are still
  evaluated regardless of what the hook returns."
- PermissionRequest `decision.behavior`: `allow`/`deny`, with `updatedInput` and
  `updatedPermissions` (entries `addRules`, `replaceRules`, `removeRules`, `setMode`,
  `addDirectories`, `removeDirectories`; destination `session`, `localSettings`,
  `projectSettings` or `userSettings`). `setMode: bypassPermissions` only takes effect
  when bypass was already available.
- `updatedToolOutput` (PostToolUse) and `displayContent` (MessageDisplay) rewrite
  what Claude or the user sees. `additionalContext`, `systemMessage`,
  `initialUserMessage` add text to the model's context.
- Deprecated for PreToolUse: top-level `decision: "approve"|"block"` and `reason`.

## Administrative controls

- `allowManagedHooksOnly` (managed settings): "Your user, project, local, and plugin
  hooks are blocked." `strictPluginOnlyCustomization` locks hooks to plugins and
  managed settings; settings-file hooks do not run.
- `disableAllHooks`: read after settings precedence (a project `false` overrides a
  user `true`); it cannot disable managed hooks, and only the managed level can.
- `allowedHttpHookUrls`: when defined, an HTTP hook runs only if its URL matches the
  merged allowlist. `httpHookAllowedEnvVars`: only listed variables interpolate.

## Trust and permissions

"Interactive session: Claude Code holds back hooks from every settings file ... until
you accept the workspace trust dialog"; "`-p` or SDK session: Claude Code never shows
the dialog and treats the folder as trusted, so hooks committed in a repository's
`.claude/settings.json` run in a folder you've never trusted." Frontmatter hooks in a
project skill follow the same rule. "Command hooks execute shell commands with your
full user permissions."

Best practices the reference gives: validate and sanitize inputs; always quote shell
variables; block path traversal; use absolute paths (`${CLAUDE_PROJECT_DIR}` in exec
form needs no quoting, in shell form wrap it in double quotes); skip sensitive files
(`.env`, `.git/`, keys).
