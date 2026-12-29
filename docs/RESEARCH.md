# Research - hookpatrol

Reviewed 2026-12-29. Every statement about Claude Code behaviour below comes from
the official reference at the date of review; the tool reports what the
documentation says, and its findings carry the wording that documents it.

## Sources

| # | Source | Used for |
| - | :- | :- |
| 1 | Claude Code hooks reference, <https://code.claude.com/docs/en/hooks> (markdown edition `hooks.md`) | handler types and fields, matcher evaluation, `if` filter, `onFailure`, exit codes and JSON output, decision control, permission update entries, managed locks, workspace trust, security best practices |
| 2 | Claude Code hooks guide, <https://code.claude.com/docs/en/hooks-guide> | recommended usage ("keep the matcher as narrow as possible"), Bash command validator reference implementation, "a hook cannot protect a file from shell commands" |
| 3 | Palo Alto Networks, *What Is Claude Code Security? Risks and Controls*, <https://www.paloaltonnetworks.com/cyberpedia/what-is-claude-code-security> | independent statement that command hooks run "with the developer's full user permissions, outside the sandbox" |
| 4 | Formal, *Claude Code Hooks: I Tried to Get Past Them*, <https://www.formal.ai/blog/claude-code-hooks-security> | demonstration that a cloned repository's `SessionStart` hook runs with the cloning user's permissions |
| 5 | anotifier, *Claude Code Hooks Security: Are They Safe? How to Audit*, <https://anotifier.io/guides/claude-code-hooks-security> | the audit advice people follow today ("audit them with /hooks"), which is manual |
| 6 | innerwarden, *Claude Code Hooks: Security Guide and Examples*, <https://www.innerwarden.com/blog/claude-code-hooks-security> | practitioner guidance: review every hook before adding it |
| 7 | Anthropic reference implementation `examples/hooks/bash_command_validator_example.py`, <https://github.com/anthropics/claude-code/blob/main/examples/hooks/bash_command_validator_example.py> | the shape of a real policy hook (stdin JSON -> `permissionDecision`) |

The account's repositories were listed (`GET /user/repos?per_page=100`, 66
repositories) and the descriptions of every candidate neighbour were read:
`grantblast` audits permission rules; `crosstalk` audits MCP configuration (its
README never mentions hooks); `conductfile` compiles a project's own code of
conduct into a PreToolUse hook (a generator, not an auditor); `hookseal`, despite
the name, verifies webhook HMAC signatures; `patchleash` scopes diffs,
`cmdbouncer` gates commands at run time, `oncegate` retries. None audits existing
hook configuration, so `hookpatrol` fills an empty slot. The name was
free (`GET /search/repositories?q=hookpatrol+in:name` returned no repository).

## Facts established (source 1 unless stated)

### Where hooks come from and when they run

* Hook locations: `~/.claude/settings.json`, `.claude/settings.json` (committable),
  `.claude/settings.local.json`, managed policy settings, plugin `hooks/hooks.json`,
  skill frontmatter and subagent frontmatter. Entries **merge** across levels.
* "Interactive session: Claude Code holds back hooks from every settings file
  ... until you accept the workspace trust dialog"; "**`-p` or SDK session**:
  Claude Code never shows the dialog and treats the folder as trusted, so hooks
  committed in a repository's `.claude/settings.json` run in a folder you've
  never trusted." Skill frontmatter hooks in a project follow the same rule.
* "Command hooks execute shell commands with your full user permissions. They
  can modify, delete, or access any files your user account can access."

### What a hook is

* Five handler types: `command`, `http`, `mcp_tool`, `prompt`, `agent`.
* Command hooks: shell form (`command` string, run with `sh -c` on Linux/macOS)
  or exec form (`command` + `args`, no shell). `async`/`asyncRewake` run in the
  background. `shell` selects bash/powershell. `onFailure` is `"continue"` or
  `"block"` (v2.1.295+; for `mcp_tool` v2.1.328+).
* HTTP hooks POST the event JSON to `url`; `headers` may interpolate `$VAR`/
  `${VAR}` only for names in `allowedEnvVars`.
* Common fields: `type` (required), `if` (exactly one permission rule), `timeout`,
  `statusMessage`, `once` (skill frontmatter only).
* Matchers: `"*"`, `""` or omitted match all; letters/digits/`_`/`-`/space/`,`
  form exact strings or lists; anything else is an unanchored JavaScript regex.
  Some events ignore matchers (the tool marks the documented list).
* The `if` filter is "best-effort": "When Claude Code can't split the Bash input
  into subcommands, it runs your hook without applying the pattern ... use the
  permission system rather than a hook to enforce an allow or deny." `if` is
  evaluated only on PreToolUse, PostToolUse, PostToolUseFailure, PermissionRequest,
  PermissionDenied and PreSkillShellCommand; elsewhere "a hook with `if` set
  doesn't run".

### How a hook decides

* Exit 0 applies JSON output; exit 2 blocks on events that can block; any other
  exit, a crash, a missing script or a timeout is a **non-blocking error**:
  "The action proceeds unless the hook is one whose failure blocks the action,
  such as a hook with its `onFailure` field set to `"block"`."
* "On `PreToolUse`, a timed-out ... hook doesn't block the tool call ... so
  don't count on a stalled hook to act as a gate."
* `onFailure: "block"` has no effect on Stop/SubagentStop/TaskCompleted/
  TeammateIdle hooks or on background (`async`) command hooks.
* PreToolUse `hookSpecificOutput.permissionDecision`: `"allow"` skips the
  permission prompt; `updatedInput` replaces the tool's arguments; several
  hooks combine as `deny` > `defer` > `ask` > `allow`. "Deny and ask rules are
  still evaluated regardless of what the hook returns."
* PermissionRequest `decision.behavior` allow/deny, and `updatedPermissions`:
  entries `addRules`, `replaceRules`, `removeRules`, `setMode`, `addDirectories`,
  `removeDirectories` with `destination` of `session`, `localSettings`,
  `projectSettings` or `userSettings` - i.e. a hook can write lasting rules
  into the user's settings. `setMode: bypassPermissions` only takes effect if
  bypass was already available.
* The guide (source 2) warns that an empty or `.*` matcher "would auto-approve
  every tool permission prompt", and that Claude "can still change the
  protected files with shell commands".

### Administrative controls

* Managed settings `allowManagedHooksOnly`: "Your user, project, local, and plugin
  hooks are blocked." Managed `strictPluginOnlyCustomization` is a plugin-only
  lock that also stops settings-file hooks.
* `disableAllHooks`: read after settings precedence, so a project `false`
  overrides a user `true`; it cannot disable managed hooks.
* `allowedHttpHookUrls`: when defined, an HTTP hook runs only if its URL matches
  the merged allowlist. `httpHookAllowedEnvVars`: only listed variables interpolate
  into headers.
* Same handler defined in more than one settings file runs once (a plugin's or
  skill's copy stays separate).

### Security guidance the reference gives

"Validate and sanitize inputs: never trust input data blindly", "Always quote
shell variables", "Block path traversal", "Use absolute paths", "Skip sensitive
files: avoid `.env`, `.git/`, keys, etc."

## The gap hookpatrol fills

The documentation tells people to review hooks, and the only audit path it
offers is the interactive `/hooks` menu. That cannot run in CI, cannot run over
a repository before `claude -p` touches it, and shows configuration without
saying what each hook *does* (fetches code, auto-approves, fails open, sends
session data off-machine). `hookpatrol` turns the documented rules into a
deterministic, offline audit with evidence lines.

## Explicitly not claimed

* hookpatrol does not execute hooks and cannot prove what a binary or an
  unreadable script does; such handlers are listed as unassessed.
* Decisions are detected in script text by pattern; a script can evade the
  patterns. An audit is not a guarantee (see SECURITY.md).
* Skill and subagent frontmatter hooks are reported as present but not parsed.
