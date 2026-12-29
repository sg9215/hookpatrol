---
name: hookpatrol
version: 1.0.0
description: Trust audit of Claude Code hooks. Use when a user asks to review, audit or explain the hooks in their Claude Code settings (.claude/settings.json, settings.local.json, plugin hooks.json, managed policy), before running claude -p or an Agent SDK session on a cloned repository, before committing hooks to a repo, when a hook is added or copied from the internet, or when someone asks what a PreToolUse/SessionStart/Stop hook actually does. Reports what every hook runs, what it can decide (allow/deny/rewrite/persisted permissions), how it fails (fail-open without onFailure block), where it sends data and whether it comes from the repository, with evidence lines and 36 finding codes. Zero dependencies, offline, read-only; never executes a hook and never edits settings on its own.
---

# hookpatrol - what a hook really does

Claude Code runs command hooks with the user's full permissions, merges them from
every settings level and, in a `claude -p` or SDK session, runs the hooks
committed in a repository's `.claude/settings.json` without any trust dialog.
hookpatrol reads that configuration and answers, per hook: where it comes
from, what it runs, what it can decide, and how it fails.

## When to use

- Before `claude -p`, an Agent SDK run or CI over a repository you did not write.
- Before committing hooks to a repository, or after copying a hook from a post.
- When someone asks "what does this hook do?" or "is this hook safe?".
- Before rolling hooks out to a team (managed policy, `allowManagedHooksOnly`).

## How to use

1. `python3 -I hookpatrol.py audit --auto --repo <project>` for the standard
   files (managed, user, project, local, plugin hook files).
2. `python3 -I hookpatrol.py audit -s <file> --repo <project>` for one file.
3. Read the verdict, the inventory (status of every hook) and the findings.
   Every finding carries `file:line` evidence. Exit code 0 CLEAN, 1 findings,
   2 refused or usage error, 3 internal error.
4. Fix in this order: CRITICAL findings, hooks that auto-approve, policy hooks
   without `onFailure: "block"`, then the REVIEW findings. Re-run.

## What it checks

- **Runs**: download-then-run chains (a downloader piped into a shell), stdin JSON reaching `eval`/`sh -c`/`xargs`,
  on-demand runners (`npx -y`, `uvx`), privileged or destructive commands,
  writes to Claude settings, shell start-up files or `CLAUDE.md`, sensitive
  file reads, network egress and secret egress, HTTP/MCP hooks and where
  they send the event, literal credentials in configuration.
- **Decides**: auto-allow, persisted permission updates (`updatedPermissions`,
  `setMode`), input/output rewriting, fail-open policy hooks, async hooks that
  cannot deliver a decision.
- **Configuration**: repository-supplied hooks, managed locks, broken or
  everything-matching matchers, matchers on events that ignore them, unknown
  events and handler types, the best-effort `if` filter, `disableAllHooks`,
  machine-specific paths, missing scripts, duplicates, `once` outside skills.

## Guarantees

Offline, read-only, deterministic; Python 3.10+ standard library only; hooks are
never executed; scripts are read as text inside the project only (64 KiB cap) and
listed as unassessed when they cannot be analysed; a refused audit never prints
CLEAN. See `SECURITY.md` for the threat model and the honest limits.
