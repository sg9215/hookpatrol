# Security test report - hookpatrol 1.0.0

Run 2026-12-29 against `hookpatrol.py` in this repository. Every item below
was executed; anything not run would be listed as NOT RUN at the end. A test
run is evidence about the tests, not proof that the tool is secure (see
`SECURITY.md`).

## Suite

`python3 -m unittest discover -s tests -t tests` on Python 3.10, 3.11, 3.12 and
3.13: **184 tests, all passing on all four versions.** `pyflakes` reports
nothing on the engine and the tests.

| Module | Tests | What it covers |
| :- | :- | :- |
| `test_engine.py` | 43 | matchers and their defects, the events table, content detection (download-and-run, stdin-to-shell, runners, egress, secret egress, privileged commands, configuration writes, credentials, HTTP/MCP/unknown handlers), script reading, decisions (allow, persistence, rewriting, context injection, async, fail-open, legacy, `if`), hygiene (repository hooks, locks, events, matchers, disable, once, duplicates, frontmatter, plugin placeholders) |
| `test_security.py` | 28 | static guarantees on the module, no execution, planted-module isolation, stdin, internal error, refusals (malformed, oversized, devices, too many hooks), report overwrite protection, control/bidi characters, evil matchers, JSON edge cases, look-alike names, symlink escape, evidence budget, determinism |
| `test_cli.py` | 22 | exit codes, formats, report schema, `--auto` sources and precedence, managed locks, HTTP allowlists, plugins, home override, example replay |
| `test_docs.py` | 9 | SKILL.md frontmatter, finding codes reference, hooks reference, README commands executed as documented, changelog, policy files, licence, CI pins, design coverage |
| `test_regressions.py` | 36 | one test per bug found during development, including the review remediation (hidden programs, hostile shapes) |
| `test_probe_regressions.py` | 15 | indirect forms found by probing the engine with obfuscated commands (assignments hiding commands, heredoc code, `awk`/`su`/`parallel`/`find -exec` sinks, variables run as commands, `printf \| sh`) |
| `test_review_regressions.py` | 31 | one test per finding of the independent review (`docs/REVIEW.md`); all 31 fail on the reviewed snapshot |

## Adversarial cases and results

| Attack on the tool | Test | Result |
| :- | :- | :- |
| Hook commands executed while auditing | `test_hooks_are_never_executed`: five hooks, three pointing at scripts that create a marker file | marker absent, exit 0 |
| Planted `json.py` next to the script | `test_cli_in_a_directory_with_a_planted_module`, run with `python3 -I` | report produced, nothing planted ran |
| Process, network or dynamic-execution primitives in the module | `SourceTests` parse the module's AST | none present; imports are argparse, hashlib, json, os, re, sys, pathlib, typing |
| Control, bidi and invisible characters in events, matchers, URLs, headers, commands | `test_control_and_bidi_characters_are_escaped_everywhere`, `test_tag_and_filler_characters_are_escaped` | escaped as `\uXXXX` in JSON and text output |
| Literal credentials in configuration | `test_literal_credential`, `test_credential_never_reaches_any_part_of_the_report` | finding raised; token absent from the whole report (evidence, `runs`, subjects) |
| URL userinfo | `test_http_handler` | password never reaches the report |
| Symlink from the project to a secret outside it | `test_symlink_out_of_the_project_is_not_read` | refused; the secret's text is absent from the report |
| `--out` aimed at a script of the same audit through a symlink | `test_output_aliasing_an_input_through_a_symlink_is_refused` | refused; the file is unchanged |
| `..` in a placeholder path | `test_parent_path_escape_is_not_read`, `test_path_escape_is_machine_specific` | refused as "path escapes the project" |
| FIFO, device, directory passed as input | `test_devices_sockets_and_directories_are_not_read` | refused with "not a regular file" |
| Oversized settings (256 KiB cap) or script (64 KiB cap) | `test_oversized_*` | settings refused whole; script listed as not read |
| JSON bomb: 2000+ handlers, deep nesting, NaN/Infinity, duplicate keys, two documents | `test_too_many_handlers_are_refused`, `test_malformed_files_are_refused`, `test_json_edge_cases`, `test_very_deep_nesting_is_refused` | refused, or last key wins as Claude Code's parser does |
| Catastrophic regular expressions in matchers | `test_evil_matchers_do_not_hang_or_crash`, `test_deeply_nested_matcher_is_not_an_internal_error` | classified, no hang, never exit 3 |
| 64 KiB command string | `test_hostile_command_is_bounded` | 0.3 s (about 10 s before the review's fix) |
| 2000 hooks pointing at a script of about 60 KiB | `test_work_budget_refuses_deterministically` | refused with exit 2, identical output on a second run |
| Many-star allowlist entry | `test_wildcard_allowlist_is_linear` | matched in linear time |
| Program or code hidden behind a variable | `HiddenProgramTests` (8 tests) | resolved from plain assignments, or HP-317; never CLEAN |
| Binary or encoded command run by a hook | `test_bare_script_names_are_resolved`, `test_unanalysed_script_is_a_review_finding`, `test_encoded_command_is_unassessed` | listed unassessed with HP-316 (REVIEW) |
| Overwriting an input or an existing report | `test_report_never_overwrites_an_input_or_without_force` | refused unless `--force` |
| Internal error printed as CLEAN | `test_internal_error_is_three_and_never_clean` | exit 3, empty stdout |
| stdin read during audit | `test_stdin_is_never_read` | never touched |
| Non-deterministic reports | `test_deterministic_reports`, `test_examples_are_deterministic` | byte-identical |

## Bugs the adversarial tests found (all fixed, each with a regression test)

While building:

1. Redirect regex required `>>`, so no write target (settings file, rc file,
   `CLAUDE.md`) was ever detected.
2. Substitutions inside double quotes (`eval "$(curl …)"`) were skipped.
3. `apply_status` read the handler type before it was set, so
   `allowedHttpHookUrls` never blocked anything.
4. A symlinked script could lead the reader outside the project.
5. `>&2` was tokenised as a command named `2`; `cmd=$(jq -r …)` made `-r` a
   program; adjacent quoted words split into two tokens (so a referenced
   script was not read).

While remediating the independent review (`docs/REVIEW.md`):

6. A program or code held in a variable was only an unresolved name, so
   a downloader assigned to a variable and piped into a shell, and `eval "$CMD"`, were CLEAN.
7. A matcher nested about a thousand groups deep ended in exit 3.
8. An empty or `$$$` header value was reported as an embedded credential.
9. A many-star allowlist entry was compiled into a backtracking regex.
10. A language rule and a command rule both seeing an egress produced two
    findings with the same code; the internal substitution marker could
    appear as an evidence line; shells with inline code were listed as
    unresolved programs.

## Independent review

A separate agent reviewed the engine with the code and documentation but none
of the author's conclusions: 273 hostile configurations, 31 defect checks.
Eleven findings (three HIGH), all fixed with one regression test each. The
reviewer's defect script and case corpus were re-run against the fixed engine;
the counts and the three stale predicates are recorded in `docs/REVIEW.md`.

## NOT RUN

- No test executes a real Claude Code session; hook behaviour is taken from
  the documentation reviewed on 2026-12-29 (`references/claude-code-hooks.md`).
- macOS and Windows (PowerShell hooks) are not exercised; the PowerShell
  patterns are text rules tested on Linux only.
- Skill and subagent frontmatter hooks are not parsed by design.
- Timing bounds were measured on one Linux machine (3.10 to 3.13 under `uv`);
  other hardware may be slower.
