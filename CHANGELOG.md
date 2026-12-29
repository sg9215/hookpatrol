# Changelog

All notable changes to this project will be documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

Initial release.

- `audit`: offline, read-only trust audit of Claude Code hooks - what each
  hook runs, what it can decide, how it fails, where it comes from.
- Standard sources (`--auto`: managed, user, project, local, plugin hook files,
  skill frontmatter presence) or explicit files (`-s`).
- 36 finding codes: HP-1xx what the hook does (download-and-execute,
  stdin-to-shell, runners, egress, secret egress, privileged commands,
  configuration writes, HTTP/MCP hooks, inline code, context injection,
  literal credentials), HP-2xx what it can decide (auto-allow, persisted
  permissions, rewriting, fail-open, async, deprecated decisions), HP-3xx
  configuration hygiene (repository-supplied hooks, managed locks, matchers,
  unknown events and types, the `if` filter, `disableAllHooks`, paths,
  missing scripts, duplicates, frontmatter, scripts that cannot be analysed).
- Inventory with per-hook status, guards, unassessed list, evidence lines.
- Exit codes 0 CLEAN / 1 findings / 2 refused or usage / 3 internal.
- Examples replayed in CI; 184 tests; independent review record, security report and release gates.
