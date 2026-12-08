from __future__ import annotations

import json
from pathlib import Path
import re
import tokenize
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = REPO_ROOT / "skills"
ALLOWED_PLUGIN_FIELDS = {
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
}
KEBAB_CASE_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(((?:\.\./|\./)[^)#\s]+)\)")
EXPECTED_SKILLS = {
    "owasp-security-audit",
    "owasp-remediation",
    "owasp-threat-model",
    "owasp-pr-review",
    "owasp-pentest",
    "code-style-syntax",
}
EXPECTED_STYLE_REFERENCES = {
    "typescript-javascript.md",
    "python.md",
    "go.md",
    "java-kotlin.md",
    "php-laravel.md",
    "csharp-dotnet.md",
    "rust.md",
    "sql-shell-configs.md",
}


def parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}

    result: dict[str, str] = {}
    current_key: str | None = None
    buffer: list[str] = []
    for line in lines[1:end_idx]:
        if re.match(r"^[a-zA-Z0-9_-]+\s*:", line):
            if current_key is not None:
                result[current_key] = " ".join(buffer).strip()
            key, val = line.split(":", 1)
            current_key = key.strip()
            cleaned = val.strip()
            buffer = [] if cleaned in {">", ">-", "|", "|-"} else [cleaned]
        elif current_key is not None:
            buffer.append(line.strip())
    if current_key is not None:
        result[current_key] = " ".join(buffer).strip()
    return result


class TestSkillsAndPluginLint(unittest.TestCase):
    def test_plugin_manifest_valid(self) -> None:
        manifest_path = REPO_ROOT / "plugin.json"
        self.assertTrue(manifest_path.exists())
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(data["name"], "security-josjis")
        self.assertRegex(data["name"], KEBAB_CASE_RE)
        self.assertTrue(set(data.keys()).issubset(ALLOWED_PLUGIN_FIELDS))
        self.assertTrue(isinstance(data.get("description"), str) and len(data["description"]) >= 20)
        logo = data.get("logo")
        self.assertIsInstance(logo, str)
        self.assertTrue((REPO_ROOT / logo).exists())
        prompts = data.get("suggestedPrompts", [])
        self.assertIsInstance(prompts, list)
        self.assertTrue(1 <= len(prompts) <= 3)
        for prompt in prompts:
            self.assertTrue(isinstance(prompt, str) and prompt.strip())

    def test_expected_skills_and_frontmatter(self) -> None:
        discovered = {p.name for p in SKILLS_DIR.iterdir() if p.is_dir()}
        self.assertEqual(discovered, EXPECTED_SKILLS)

        descriptions: set[str] = set()
        for skill_dir in sorted(SKILLS_DIR.iterdir()):
            if not skill_dir.is_dir():
                continue
            skill_md = skill_dir / "SKILL.md"
            self.assertTrue(skill_md.exists(), f"Missing SKILL.md in {skill_dir}")
            content = skill_md.read_text(encoding="utf-8")
            self.assertLessEqual(len(content.splitlines()), 350, f"{skill_md} exceeds concise limit")
            fm = parse_frontmatter(content)
            self.assertEqual(fm.get("name"), skill_dir.name)
            self.assertRegex(fm.get("name", ""), KEBAB_CASE_RE)
            desc = fm.get("description", "")
            self.assertGreaterEqual(len(desc), 40)
            self.assertNotIn(desc, descriptions)
            descriptions.add(desc)

    def test_all_relative_markdown_links_resolve(self) -> None:
        docs_dir = REPO_ROOT / "docs"
        md_files = list(SKILLS_DIR.rglob("*.md")) + list(docs_dir.rglob("*.md")) + [REPO_ROOT / "README.md"]
        self.assertGreater(len(md_files), 17)
        for md_file in md_files:
            content = md_file.read_text(encoding="utf-8")
            for match in MD_LINK_RE.finditer(content):
                rel_target = match.group(1)
                resolved = (md_file.parent / rel_target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken link '{rel_target}' in {md_file.relative_to(REPO_ROOT)}",
                )

    def test_user_docs_have_no_em_dashes(self) -> None:
        doc_files = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "rules" / "AGENTS.md",
            REPO_ROOT / "docs" / "getting-started.md",
            REPO_ROOT / "docs" / "advanced-setup.md",
            REPO_ROOT / "docs" / "pentest-guide.md",
            REPO_ROOT / "skills" / "code-style-syntax" / "SKILL.md",
            *sorted((SKILLS_DIR / "code-style-syntax" / "references").glob("*.md")),
            REPO_ROOT / "skills" / "owasp-pentest" / "SKILL.md",
            *sorted((SKILLS_DIR / "owasp-pentest" / "references").glob("*.md")),
            *sorted((SKILLS_DIR / "owasp-pentest" / "resources").glob("*.md")),
        ]
        for doc_file in doc_files:
            self.assertTrue(doc_file.exists(), f"Missing doc file {doc_file}")
            content = doc_file.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, f"Em dash found in {doc_file.relative_to(REPO_ROOT)}")

    def test_plugin_rules_and_code_style_references_present(self) -> None:
        rules_file = REPO_ROOT / "rules" / "AGENTS.md"
        self.assertTrue(rules_file.exists())
        rules_content = rules_file.read_text(encoding="utf-8")
        self.assertGreater(len(rules_content.strip()), 200)
        self.assertFalse(rules_content.lstrip().startswith("---"))

        style_refs_dir = SKILLS_DIR / "code-style-syntax" / "references"
        found = {p.name for p in style_refs_dir.glob("*.md")}
        self.assertEqual(found, EXPECTED_STYLE_REFERENCES)

    def test_all_owasp_references_and_crosswalk_present(self) -> None:
        refs_dir = SKILLS_DIR / "owasp-security-audit" / "references"
        self.assertTrue((refs_dir / "owasp-editions-crosswalk.md").exists())
        for idx in range(1, 11):
            prefix = f"A{idx:02d}-"
            matches = list(refs_dir.glob(f"{prefix}*.md"))
            self.assertEqual(len(matches), 1, f"Expected single reference for {prefix}")
            body = matches[0].read_text(encoding="utf-8")
            self.assertIn("Cross-Edition Mapping", body)

    def test_no_unnecessary_comments_in_python_code(self) -> None:
        py_files = list(SKILLS_DIR.rglob("*.py")) + list((REPO_ROOT / "tests").rglob("*.py"))
        self.assertGreater(len(py_files), 4)
        for py_file in py_files:
            with py_file.open("rb") as handle:
                comments = [tok.string for tok in tokenize.tokenize(handle.readline) if tok.type == tokenize.COMMENT]
            self.assertEqual(comments, [], f"Unexpected comments in {py_file.relative_to(REPO_ROOT)}: {comments}")


if __name__ == "__main__":
    unittest.main()
