"""Documentation and code must agree; README commands must run as documented."""
import json
import re
import shlex
import tempfile
import unittest
from pathlib import Path

from util import HP, ROOT, env_for, quiet, sandbox

EX = ROOT / "examples"


def frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---\n"):
        return {}
    block = text[3:text.find("\n---", 3)]
    out: dict[str, str] = {}
    for line in block.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            out[key.strip()] = value.strip()
    return out


class SkillTests(unittest.TestCase):
    def test_frontmatter(self):
        meta = frontmatter((ROOT / "SKILL.md").read_text(encoding="utf-8"))
        self.assertEqual(set(meta), {"name", "version", "description"})
        if (ROOT / ".git").exists():   # the folder name is the skill name once it is a checkout
            self.assertEqual(meta["name"], ROOT.name)
        self.assertTrue(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", meta["name"]))
        self.assertEqual(meta["version"], HP.VERSION)
        self.assertTrue(50 <= len(meta["description"]) <= 1024, len(meta["description"]))
        self.assertIn("Claude Code hooks", meta["description"])
        self.assertIn(str(len(HP.CODES)) + " finding codes", meta["description"])


class ReferenceTests(unittest.TestCase):
    def test_every_code_is_documented_once(self):
        text = (ROOT / "references" / "finding-codes.md").read_text(encoding="utf-8")
        documented = re.findall(r"^\| (HP-\d{3}) \| (CRITICAL|REVIEW|INFO) \| (.+?) \|$", text, re.M)
        self.assertEqual({c for c, _s, _t in documented}, set(HP.CODES))
        self.assertEqual(len(documented), len(HP.CODES))
        for code, severity, title in documented:
            self.assertEqual((severity, title), HP.CODES[code], code)

    def test_hooks_reference_carries_the_review_date_and_sources(self):
        text = (ROOT / "references" / "claude-code-hooks.md").read_text(encoding="utf-8")
        self.assertIn("2026-12-29", text)
        self.assertIn("https://code.claude.com/docs/en/hooks", text)
        for phrase in ("allowManagedHooksOnly", "onFailure", "updatedPermissions", "best-effort",
                       "never trusted", "disableAllHooks", "allowedHttpHookUrls"):
            self.assertIn(phrase, text)
        self.assertIn("v2.1.295", text)   # the version onFailure needs
        for event in HP.EVENTS:
            self.assertIn(event, text)


class ReadmeTests(unittest.TestCase):
    def commands(self) -> list[list[str]]:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```(?:bash|sh)\n(.*?)```", text, re.S)
        commands = []
        for block in blocks:
            joined = block.replace("\\\n", " ")
            for line in joined.splitlines():
                line = line.strip()
                if line.startswith("python3") and "hookpatrol.py" in line:
                    tokens = shlex.split(line)[1:]
                    if tokens and tokens[0] == "-I":
                        tokens = tokens[1:]
                    commands.append(tokens)
        return commands

    def test_usage_section(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Usage", text)
        self.assertIn("## Limits", text)
        self.assertIn("## Guarantees", text)
        self.assertIn(HP.VERSION, text)
        self.assertIn(f"{len(HP.CODES)} codes", text)
        for option in ("--auto", "-s", "--repo", "--home", "--plugins", "-f", "--out", "--force",
                       "--no-scripts", "--no-frontmatter", "--max-hooks", "--version"):
            self.assertIn(option, text)

    def test_every_readme_command_runs_as_documented(self):
        with tempfile.TemporaryDirectory() as home:
            swaps = {"/path/to/project": str(EX / "repo"), ".claude/settings.json": str(EX / "repo/.claude/settings.json"),
                    ".": str(EX / "repo"), "./cloned-repo": str(EX / "repo"), "/home/alice": home,
                    "~/.claude/plugins": str(EX / "plugins"), "hooks.json": str(Path(home) / "hooks.json"),
                    "hooks-report.json": str(Path(home) / "hooks-report.json")}
            commands = [c for c in self.commands() if "grep" not in c]
            self.assertGreaterEqual(len(commands), 6)
            for args in commands:
                replaced = [swaps.get(token, token) for token in args[1:]]
                with self.subTest(command=" ".join(replaced)):
                    with env_for(sandbox(), config=False):
                        code, out, err = quiet(HP.main, replaced)
                self.assertEqual(code, HP.EXIT_FINDINGS, err or out)
                if "--out" in replaced:
                    written = Path(replaced[replaced.index("--out") + 1])
                    self.assertTrue(written.exists())
                    self.assertEqual(json.loads(written.read_text(encoding="utf-8"))["verdict"], "CRITICAL")
                elif "-f" in replaced:
                    self.assertEqual(json.loads(out)["verdict"], "CRITICAL")
                else:
                    self.assertIn("verdict: CRITICAL", out)


class ChangelogAndPolicyTests(unittest.TestCase):
    def test_changelog(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("Keep a Changelog", text)
        self.assertIn(f"## [{HP.VERSION}]", text)
        self.assertIn(f"{len(HP.CODES)} finding codes", text)

    def test_security_and_contributing(self):
        security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("## Threat model", security)
        self.assertIn("## What hookpatrol does not do", security)
        self.assertIn("It does not prove a hook is safe", security)
        self.assertNotRegex(security, r"\bprov(es|en|ide)\b.*\bsecure\b.*\bguarantee", re.I)
        contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        for phrase in ("Standard library only", "Never execute a hook", "NOT RUN, never PASS",
                       "Static analysis is not proof"):
            self.assertIn(phrase, contributing)

    def test_license_and_gates(self):
        self.assertIn("MIT License", (ROOT / "LICENSE").read_text(encoding="utf-8"))
        for name in ("docs/RESEARCH.md", "docs/DESIGN.md", "docs/SECURITY_TEST_REPORT.md",
                    "docs/RELEASE_GATES.md"):
            self.assertTrue((ROOT / name).exists(), name)
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", workflow)
        self.assertIn("actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065", workflow)
        self.assertNotRegex(workflow, r"uses:\s*\S+@(v\d|main|latest)")
        for version in ("3.10", "3.11", "3.12", "3.13"):
            self.assertIn(f'"{version}"', workflow)
        self.assertIn("permissions:\n  contents: read", workflow)

    def test_design_lists_every_code(self):
        design = (ROOT / "docs" / "DESIGN.md").read_text(encoding="utf-8")
        numbers = {code[3:] for code in HP.CODES}
        documented = set(re.findall(r"\b(\d{3})\b", design))
        self.assertLessEqual(numbers, documented)


if __name__ == "__main__":
    unittest.main()
