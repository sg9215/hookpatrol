# Contributing

Thank you for helping. hookpatrol stays small on purpose: one file, the
standard library only, no network, no subprocess. Please keep it that way.

## Ground rules

- **Standard library only**, Python 3.10-3.13. If a feature needs a package,
  it does not belong here.
- **Never execute a hook.** Not to "verify", not in tests, not behind a flag.
  Tests that need a command use the scanner on text and assert that a marker
  file was never created.
- **A test that was not run must be marked NOT RUN, never PASS.** Never weaken
  or remove a test to make the project pass.
- **Static analysis is not proof of security.** Say "matches the pattern",
  not "is safe".
- **Do not hardcode credentials** anywhere, including tests and examples. Use
  `$TOKEN` references and `example` hosts.

## Development

```bash
python3 -m unittest discover -s tests -t tests -v
python3 -I hookpatrol.py audit -s examples/settings/project.settings.json --repo examples/repo
```

Every bug fix comes with a regression test in `tests/test_regressions.py` that
fails without the fix. The findings of the independent review (`docs/REVIEW.md`)
are pinned in `tests/test_review_regressions.py`, one test per finding; the
obfuscated forms found by probing the engine are in
`tests/test_probe_regressions.py`. New finding codes go into `CODES` in `hookpatrol.py` and
`references/finding-codes.md` (generated from the table), and need a test for the
positive and the negative case. Claims about Claude Code behaviour must cite
`references/claude-code-hooks.md` and carry the review date.

## Pull requests

1. Fork, create a feature branch (`feat/<name>` or `fix/<name>`).
2. Add or update tests and documentation in the same change.
3. Run the suite on the oldest and newest supported Python (3.10 and 3.13).
4. Describe what you changed and what you actually ran, including anything that
   failed or was not run.
5. Open the pull request against `main`. CI runs the suite on 3.10-3.13 and
   replays the examples.

## Code style

Line length 100 where it helps, small functions, tables of tuples for
detection rules, `sanitize()` for every string that came from a file and is
about to be printed, `raise Refused` when the audit cannot proceed honestly.
