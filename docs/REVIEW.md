# Independent review - hookpatrol 1.0.0

Reviewed and remediated on 2026-12-29. This is the record of a review by a
separate agent that was given the code, the tests and the documentation but none
of the author's conclusions, and of what was done about every finding.

## How the review was run

- **Reviewed snapshot:** `hookpatrol.py` at 2245 lines, md5
  `cbba8e7f767663ea4f412168cf5daa5f`, taken before any fix below.
- **Method:** the reviewer read the engine, wrote 273 hostile configurations
  (258 of them are settings files the CLI can audit; the rest are size, timing
  and overwrite cases that need a driver), and a verification script that runs
  each reported defect once against the engine and prints whether it still
  reproduces. Only `hookpatrol.py` was executed, under `python3 -I`; nothing a
  hook declares was ever run. The corpus and the script lived in the session's
  temporary directory and are not shipped; every defect is pinned by a test in
  `tests/test_review_regressions.py`. Run against the reviewed snapshot, all 31
  of its tests fail.
- **Environment:** Linux, Python 3.12, one machine.

The reviewer reported no case of a hook being executed, found the reports
deterministic, the refusals correct, the README transcript accurate and the
guard semantics as documented. It reported eleven findings: three HIGH, five
MEDIUM, one MEDIUM-LOW, one LOW-MEDIUM and one LOW. All are fixed; none is open.

## HIGH findings

| # | Finding | Fix | Regression tests |
| :- | :- | :- | :- |
| H1 | A credential in the configuration was echoed back verbatim: in the evidence line of its own HP-114 finding, in `inventory[].runs` and in the `subject` of an HTTP hook's URL userinfo. | Every string that leaves the engine goes through `redact()` (all credential patterns replaced by `[redacted]`, URL userinfo by `[credentials]`) before it is escaped; the report is serialised from redacted strings only. | `HighFindings.test_credential_never_reaches_any_part_of_the_report` |
| H2 | Quadratic work on large commands: a 64 KiB command took about 10 s, a quarter-megabyte one minutes. Cause: `.*`-style regular expressions re-applied per token. | The `.*` regexes were removed in favour of the token scanner; script scans are cached per file; the keychain check is computed once per command; a deterministic work budget (4 MiB of scanned text per audit) refuses with exit 2 instead of running long. 64 KiB now takes 0.3 s. | `test_hostile_command_is_bounded`, `test_work_budget_refuses_deterministically` |
| H3 | Nineteen false CLEAN verdicts, each a pattern a real hook could use: a bare script name (`python3 deny.py`) never read; a binary run by path listed nowhere; an unquoted `$(curl … \| cat)` invisible to the tokenizer; `timeout`/`flock` wrappers hiding the command; deny forms in JavaScript and Python (`process.exitCode = 2`, `SystemExit(2)`, `os._exit(2)`); `subprocess` fed from stdin; `find -exec sh -c` around a download piped into a shell; `deno run <url>`; `npm x`; `go install …@latest`; `uv run --with`; inline Python writing `.claude/settings.json`; `-EncodedCommand`; `git config core.hooksPath` (camelCase against a lower-cased match); a `prompt` hook instructing an allow decision. | Each form is now detected (see the tests named); binaries, encoded commands and scripts outside the project are listed as unassessed with a REVIEW finding (HP-316) instead of being silent. | `test_bare_script_names_are_resolved`, `test_pipe_inside_an_unquoted_substitution_is_not_a_split`, `test_timeout_and_flock_do_not_hide_the_command`, `test_python_subprocess_from_input`, `test_find_exec_shell_pipe`, `test_more_runners_and_remote_scripts`, `test_inline_python_configuration_write`, `test_encoded_command_is_unassessed`, `test_git_camelcase_options`, `test_prompt_text_is_analysed` |

## MEDIUM findings

| # | Finding | Fix | Regression test |
| :- | :- | :- | :- |
| M1 | False "broken matcher" for valid JavaScript regexes: `(?:A\|B)`, `(?!…)`, `(?<=…)`, `(?<name>…)`, `(?'name'…)`, `(?i)`. The engine counted `(?` as a quantifier with nothing to repeat. | Group openers are parsed as such; lookbehind and named groups skip their names; only the documented flags are accepted. | `test_group_openers_are_not_quantifiers` |
| M2 | The HTTP header rule was inverted: a literal secret in a header was never reported, an empty header value was reported as one. | The rule now reports a literal value under a secret-named header only when the value looks like a credential (a known token pattern, or 20+ characters, or 12+ characters mixing letters and digits); a `$VAR` reference is exempt; environment-variable names are matched case-insensitively. | `test_header_literals_and_env_names`, `test_regressions.test_header_literals_that_are_not_secrets` |
| M3 | `shell: "powershell"` on a command hook was ignored: the string was scanned as bash and `iex (iwr …)` came out CLEAN. | The documented `shell` field selects the PowerShell rules. | `test_shell_powershell_is_scanned_as_powershell` |
| M4 | Heredoc bypass: an `echo "<<'EOF'"` made the rest of the script be treated as a heredoc body and skipped. | The heredoc marker is recognised only at an unquoted redirection position. | `test_quoted_heredoc_marker_does_not_hide_the_rest` |
| M5 | Severity gaps: a Python rule that saw a network call did not feed the egress lists, so `requests.post(open('.env').read())` was not HP-105; `curl … \| python3 -` was not HP-101. | Language rules feed the network and sensitive-file lists; `python3 -` and `node -` after a download are executions. | `test_severity_gaps` |

## MEDIUM-LOW, LOW-MEDIUM and LOW findings

| # | Finding | Fix | Regression test |
| :- | :- | :- | :- |
| E1 | Exit classes: a lone surrogate escaped as JSON raised (exit 3); 20000 nested JSON arrays raised `RecursionError` (exit 3); `timeout: 1e999` produced a report containing `Infinity`, which is not JSON; `--out` into a missing directory was an internal error. | Lone surrogates are escaped; nesting depth is checked iteratively and refused with exit 2; the `Infinity` literal is refused as not JSON and an overflowing number is reported as `null` with a note; a missing output directory is a refusal. | `ExitClassFindings` (5 tests) |
| L1 | `--out` could overwrite a script of the same audit reached through a symlink, despite "never an output". | Every path read in the audit is kept resolved; an output that resolves to one of them is refused. | `test_output_aliasing_an_input_through_a_symlink_is_refused` |
| L2 | Smaller gaps: more invisible characters left unescaped (variation selectors, tag characters, Hangul fillers); two hooks with the same 40-character prefix reported the same line; a symlinked directory was walked outside the project; `onFailure: "block"` on an event that ignores it raised a REVIEW; `-s` given twice for one file counted two inputs; `if: ""` was treated as a filter; managed `disableAllHooks: true` did not disable every level; README and SECURITY wording overstated what is assessed. | All fixed: the escape table covers the ranges named, line numbers come from a per-file cursor, directory symlinks are not walked, HP-306 is INFO on events that ignore `if`, inputs are de-duplicated, an empty `if` is no filter, a managed `disableAllHooks` is read as covering every level (documented as an assumption), wording corrected. | `LowFindings` (8 tests) |

## Re-verification after the fixes

- The reviewer's verification script, run unchanged against the fixed engine:
  31 checks, 28 print `NOT-REPRODUCED`. The three that still print `REPRODUCED`
  are stale predicates, checked by hand:
  - *binary by path*: the reviewer's file puts the binary at `evil.exe` while
    the command runs `bin/evil.exe`; the engine now refuses to call it CLEAN
    with HP-310 (script missing). A binary at the referenced path is HP-316
    (`test_bare_script_names_are_resolved`).
  - *literal secret in header*: the script looks for HP-110; the engine reports
    the secret as HP-114, which is the code for an embedded credential.
  - *same line number*: the reviewer's settings file is a single JSON line, so
    every hook is on line 1. The multi-line case is pinned by
    `test_identical_neighbour_hooks_get_their_own_line`.
- The reviewer's corpus, re-run against the reviewed snapshot and the fixed
  engine: 258 cases, slowest 1.6 s, exit codes only 0, 1 and 2 (no exit 3).
  Fifteen cases report fewer codes than before; each was examined:
  - six valid `(?:A\|B)` matchers no longer raise the false HP-303;
  - three credential-read-plus-egress cases report HP-105 instead of separate
    HP-104 and HP-106;
  - two matchers nested 2000 groups deep around the literal `Bash` are no longer
    crashed or called everything-matching: they match `Bash` only;
  - two `if: ""` hooks no longer raise HP-306;
  - two headers with an empty or `$$$` value no longer raise a CRITICAL.

## Defects found while fixing, not by the review

| Defect | Fix | Regression tests |
| :- | :- | :- |
| A program or code held in a variable was only an unresolved name: a downloader assigned to a variable and piped into a shell, and `eval "$CMD"`, came out CLEAN. | Named variables used as a program, as `eval`/`source` argument or as inline code are resolved from the plain assignments of the same scope (a self-referencing default `${X:-y}` falls back to its default); what cannot be resolved is HP-317, REVIEW. An unquoted expansion is split into words and never re-parsed, as the shell does. | `HiddenProgramTests` (8 tests), `test_program_in_a_variable_is_resolved_or_reported` |
| A matcher nested more than about 1000 groups deep ended in exit 3: the `re` engine recurses once per level. | Patterns nested more than 100 groups deep are not probed for matching everything (documented); `RecursionError` is caught. | `test_deeply_nested_matcher_is_not_an_internal_error` |
| A `*` wildcard in `allowedHttpHookUrls` was compiled into a `.*.*…` regular expression. | A linear wildcard matcher; no regular expression is built from configuration text. | `test_wildcard_allowlist_is_linear` |
| A language rule and a command rule both seeing an egress or a file read produced two findings with the same code for one hook. | One finding per code, with the evidence of both. | `test_one_finding_per_code_when_language_and_command_rules_both_see_it` |
| The internal substitution marker `__SUB__` could appear as an evidence line. | A value that came from a command substitution is not re-scanned as code. | `test_substitution_marker_never_reaches_evidence` |
| `bash -c '…'` listed `bash` as a program hookpatrol did not resolve. | Shells whose inline code is scanned are resolved. | `test_shell_with_inline_code_is_not_an_unresolved_program` |

## What this review could not test

- Hook behaviour itself: no Claude Code session was run; the rules encode the
  documentation reviewed on 2026-12-29 (`references/claude-code-hooks.md`).
- macOS and Windows: the PowerShell rules are text rules exercised on Linux only.
- Prompt and agent hooks, binaries and encoded payloads stay unassessed by
  design (HP-316 lists them); the review did not evaluate what they would do.
- Adversarial input was bounded by the session's time (commands up to 256 KiB,
  scripts up to 64 KiB, nesting up to 20000 levels); larger inputs are refused
  by size, not by measurement.
