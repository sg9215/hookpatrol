# Release gates - hookpatrol 1.0.0

Evaluated 2026-12-29. A gate passes only with evidence produced in this run; a
gate that was not evaluated is marked NOT RUN, never PASS.

## Mandatory gates

| # | Gate | Result | Evidence |
| :- | :- | :- | :- |
| 1 | Full test suite passes on Python 3.10 and 3.13 | PASS | `uv run --no-project --python 3.10/3.11/3.12/3.13 python -m unittest discover -s tests -t tests`: 184 tests OK on each of the four versions; `pyflakes` clean on the engine and the tests |
| 2 | Documentation agrees with code | PASS | `tests/test_docs.py` (9 tests): SKILL.md frontmatter (name, version, 50-1024 char description), every finding code documented once with its severity and title, README commands executed as documented, options present, CI actions pinned, changelog, licence |
| 3 | No CRITICAL or HIGH finding from the independent review is left open | PASS | `docs/REVIEW.md`: 11 findings, all fixed, 31 regression tests; the reviewer's defect script re-run against the fixed engine (28 of 31 not reproduced, 3 stale predicates examined) and its 258-case corpus re-run (no exit 3, every lost code accounted for) |
| 4 | Adversarial tests: never executes a hook, refuses instead of reporting CLEAN, escapes control characters, bounded reading and bounded work | PASS | `tests/test_security.py` (28 tests), `tests/test_regressions.py` (36), `tests/test_review_regressions.py` (31) |
| 5 | Examples replay with the documented verdicts | PASS | lean settings CLEAN (exit 0), hostile settings CRITICAL (exit 1), repository `--auto` exit 1 with HP-105 and HP-204, plugin hook file CRITICAL; two runs byte-identical (`cmp`) |
| 6 | Engine uses only the standard library, offline, read-only | PASS | AST test: imports are argparse, hashlib, json, os, re, sys, pathlib, typing; no process, socket or dynamic-execution primitives |
| 7 | No credential in the tree | PASS | preflight PF-15 passes; the engine's own credential patterns run over the 32 files of the tree find three dummy URL userinfo strings in tests and no token-shaped string |
| 8 | Skill Foundry preflight reviewed | PASS (with documented false positives) | 24 checks, 20 pass; every failure reviewed individually below |
| 9 | Verdict wording is honest | PASS | README, SECURITY.md and SKILL.md state that findings are pattern matches, that an audit is not a guarantee, and list what is not assessed; `docs/REVIEW.md` and this file record what was and was not run |

## Skill Foundry preflight

`foundry.py preflight hookpatrol/` - 24 checks, 20 pass. The scanner is
text-only: it matches strings, not behaviour. Each failure was reviewed
individually. A match in a detection table, in an audited string that a test
must detect, or in a fixture is an expected false positive; incidental wording
is fixed rather than explained away.

| Check | Verdict | Reason |
| :- | :- | :- |
| PF-13 destructive shell patterns | expected false positives | the formatting-tool name in the detection table of `hookpatrol.py`; the download-and-run forms in the audited strings of `tests/test_engine.py`, `tests/test_regressions.py` and `tests/test_probe_regressions.py`; the hostile example `examples/settings/project.settings.json` that the tests and CI replay on purpose; the same audited strings in `tests/test_cli.py` |
| PF-14 unsafe execution primitives | expected false positives | the `shell=` string is the regular expression that detects its use; the forbidden call named in the AST tests that assert its absence |
| PF-15 hardcoded secrets | pass | no credential-shaped literal in the tree: test tokens are built from fragments and use `example` hosts |
| PF-17 reach outside the project | expected false positives | home-relative secret paths appear in the README sample output, in the example hook (the thing being detected) and in test strings; the engine itself refuses such paths |
| PF-18 install-time execution | expected false positives | the package-manager install strings in `tests/test_engine.py` that the scanner must detect |

## Declarative limits

- Hooks are never executed; prompt and agent hooks are unassessed by design and
  raise HP-316 so a hook that runs them is not called CLEAN.
- Variables are followed only through plain assignments of the same scope.
- Skill and subagent frontmatter hooks are reported, not parsed.
- The documented behaviour was reviewed on 2026-12-29; `onFailure` needs
  Claude Code v2.1.295+.
