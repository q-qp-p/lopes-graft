import re
from pathlib import Path
from urllib.parse import unquote

import yaml

FORBIDDEN_PATTERNS = (
    "/usr/local/google",
    "joelopes",
    "googlers.com",
    "@google.com",
)

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "__pycache__",
    "dist",
    "build",
}

MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
FENCED_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
INLINE_CODE_SPLIT_RE = re.compile(r"(`[^`]+`)")
HTML_ANCHOR_RE = re.compile(r"""<a\s+[^>]*(?:id|name)=["']([^"']+)["']""", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"</?[a-zA-Z][^>]*>")


def _github_heading_slug(heading: str) -> str:
    cleaned_heading = re.sub(r"\s+#+$", "", heading).strip()
    parts = INLINE_CODE_SPLIT_RE.split(cleaned_heading)
    rendered: list[str] = []
    for part in parts:
        if part.startswith("`") and part.endswith("`") and len(part) >= 2:
            rendered.append(part[1:-1])
        else:
            segment = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", part)
            segment = HTML_TAG_RE.sub("", segment)
            segment = re.sub(r"\*{1,3}|~{2}", "", segment)
            segment = re.sub(r"(?<!\w)_{1,2}(?=\w)|(?<=\w)_{1,2}(?!\w)", "", segment)
            rendered.append(segment)

    text = "".join(rendered).strip().lower()
    slug_chars = [ch for ch in text if ch.isalnum() or ch in (" ", "-", "_")]
    return "".join(slug_chars).replace(" ", "-")


def _extract_markdown_anchors(md_path: Path) -> set[str]:
    raw_content = md_path.read_text(encoding="utf-8")
    stripped_content = FENCED_BLOCK_RE.sub("", raw_content)
    slug_counts: dict[str, int] = {}
    anchors: set[str] = set()

    for match in HEADING_RE.finditer(stripped_content):
        base = _github_heading_slug(match.group(2))
        if not base:
            continue
        count = slug_counts.get(base, 0)
        slug_counts[base] = count + 1
        anchors.add(base if count == 0 else f"{base}-{count}")

    for match in HTML_ANCHOR_RE.finditer(stripped_content):
        anchors.add(match.group(1))

    return anchors


def _tracked_files() -> list[Path]:
    root = Path(".")
    excluded = EXCLUDED_DIRS | {"exports", "layers", "htmlcov"}
    files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in excluded or part.endswith(".egg-info") for part in p.parts):
            continue
        if p.name.startswith(".env") and p.name != ".env.example":
            continue
        if p.is_file():
            files.append(p)
    return files


def test_no_workstation_paths_or_corporate_identifiers_in_tracked_files() -> None:
    self_rel = Path("tests/unit/core/test_documentation_integrity.py")
    violations: list[str] = []
    for path in _tracked_files():
        if not path.is_file() or path == self_rel:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        for pattern in FORBIDDEN_PATTERNS:
            if pattern in content:
                violations.append(f"{path}: contains forbidden pattern '{pattern}'")

        if path.suffix == ".md" and "file:///" in content:
            violations.append(f"{path}: contains local 'file:///' URI")

    assert not violations, "Sensitive or local path leaks detected:\n" + "\n".join(violations)


def test_github_heading_slug_rules() -> None:
    assert (
        _github_heading_slug("2. Account Provisioning & Permissions Setup (Step-by-Step)")
        == "2-account-provisioning--permissions-setup-step-by-step"
    )
    assert (
        _github_heading_slug("Recipe 11: Creating & Retiring Datasets (`datasets/<name>.yaml`)")
        == "recipe-11-creating--retiring-datasets-datasetsnameyaml"
    )
    assert (
        _github_heading_slug("Overview of `foo_bar` and _italic_ baz_qux")
        == "overview-of-foo_bar-and-italic-baz_qux"
    )


def test_markdown_relative_links_resolve() -> None:
    broken_links: list[str] = []
    md_files = [p for p in _tracked_files() if p.suffix == ".md" and p.is_file()]
    anchor_cache: dict[Path, set[str]] = {}

    def _get_anchors(target_md: Path) -> set[str]:
        if target_md not in anchor_cache:
            anchor_cache[target_md] = _extract_markdown_anchors(target_md)
        return anchor_cache[target_md]

    for md_path in md_files:
        raw_content = md_path.read_text(encoding="utf-8")
        stripped_content = FENCED_BLOCK_RE.sub("", raw_content)

        for match in MARKDOWN_LINK_RE.finditer(stripped_content):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "file://")):
                continue

            rel_path_str, has_fragment, raw_fragment = target.partition("#")
            if not rel_path_str:
                resolved = md_path.resolve()
            else:
                resolved = (md_path.parent / rel_path_str).resolve()
                if not resolved.exists():
                    broken_links.append(f"{md_path}: broken relative link '{target}'")
                    continue

            fragment = unquote(raw_fragment)
            if (
                has_fragment
                and fragment
                and resolved.is_file()
                and resolved.suffix == ".md"
                and fragment not in _get_anchors(resolved)
            ):
                broken_links.append(f"{md_path}: broken anchor '{target}'")

    assert not broken_links, "Broken Markdown relative links:\n" + "\n".join(broken_links)


def test_governance_and_release_files_complete() -> None:
    for required_file in (
        "README.md",
        "LICENSE",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "CHANGELOG.md",
    ):
        assert Path(required_file).is_file(), f"Missing required governance file: {required_file}"

    license_text = Path("LICENSE").read_text(encoding="utf-8")
    assert "[yyyy] [name of copyright owner]" not in license_text


def test_core_and_cli_have_no_hardcoded_secops_coupled_branches() -> None:
    for core_py in sorted(Path("src/graft/core").rglob("*.py")):
        content = core_py.read_text(encoding="utf-8").lower()
        for eng_token in ("secops", "gti"):
            assert eng_token not in content, (
                f"Driving Core file {core_py} contains engine-specific '{eng_token}' reference"
            )

    for cli_py in sorted(Path("src/graft/cli").rglob("*.py")):
        if cli_py.name == "main.py":
            continue
        content = cli_py.read_text(encoding="utf-8").lower()
        for eng_token in ("secops", "gti"):
            assert eng_token not in content, (
                f"Driving CLI file {cli_py} contains engine-specific '{eng_token}' reference"
            )

    engine_controller = Path("src/graft/cli/engine_controller.py").read_text(encoding="utf-8")
    assert "adapter: Any" not in engine_controller, (
        "engine_controller.py must type adapter as EngineAdapter, not Any"
    )

    root_env_example = Path(".env.example").read_text(encoding="utf-8").lower()
    for eng_token in ("secops", "gti"):
        assert eng_token not in root_env_example, (
            "Root .env.example must remain core-only; engine templates belong in "
            "src/graft/engines/<engine>/.env.example"
        )


def test_unit_tests_have_no_secops_references() -> None:
    self_rel = Path("tests/unit/core/test_documentation_integrity.py")
    violations: list[str] = []
    for test_py in sorted(Path("tests/unit").rglob("*.py")):
        if test_py == self_rel:
            continue
        content = test_py.read_text(encoding="utf-8").lower()
        if "secops" in content or "gti" in content:
            violations.append(str(test_py))

    assert not violations, (
        "Engine-specific ('secops' / 'gti') references found in tests/unit/ "
        "(move engine tests to tests/engines/<engine>/):\n" + "\n".join(violations)
    )


def test_engine_docs_co_located_in_engine_packages() -> None:
    engines_docs_dir = Path("docs/engines")
    if engines_docs_dir.is_dir():
        extra_files = [p.name for p in sorted(engines_docs_dir.iterdir()) if p.name != "README.md"]
        assert not extra_files, (
            "Engine-specific documentation must live under src/graft/engines/<engine>/docs/, "
            f"not docs/engines/: {extra_files}"
        )

    for manifest_path in sorted(Path("src/graft/engines").glob("*/engine.yaml")):
        engine_dir = manifest_path.parent
        engine_docs_readme = engine_dir / "docs" / "README.md"
        assert engine_docs_readme.is_file(), (
            f"Missing co-located engine documentation hub: {engine_docs_readme}"
        )

    for operator_doc in (
        Path("docs/operators/cicd_and_infrastructure.md"),
        Path("docs/operators/security.md"),
    ):
        content = operator_doc.read_text(encoding="utf-8")
        assert "gcloud iam workload-identity-pools" not in content, (
            f"{operator_doc} contains SecOps-specific gcloud WIF provisioning commands "
            "(move to src/graft/engines/secops/docs/)"
        )
        assert "gcloud iam service-accounts" not in content, (
            f"{operator_doc} contains SecOps-specific gcloud SA provisioning commands "
            "(move to src/graft/engines/secops/docs/)"
        )


def test_agent_skills_frontmatter_and_structure() -> None:
    expected_skills = (
        "scaffold-dataset",
        "scaffold-rule",
        "scaffold-tests",
        "review-rule",
        "analyze-coverage",
    )
    skills_root = Path(".agents/skills")
    assert skills_root.is_dir(), "Missing .agents/skills directory"

    for skill_name in expected_skills:
        skill_file = skills_root / skill_name / "SKILL.md"
        assert skill_file.is_file(), f"Missing skill file: {skill_file}"

        text = skill_file.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"{skill_file}: missing YAML frontmatter start"
        parts = text.split("---\n", 2)
        assert len(parts) == 3, f"{skill_file}: malformed YAML frontmatter"

        frontmatter = yaml.safe_load(parts[1])
        assert isinstance(frontmatter, dict), f"{skill_file}: frontmatter is not a mapping"
        assert frontmatter.get("name") == skill_name
        assert (
            isinstance(frontmatter.get("description"), str) and frontmatter["description"].strip()
        )
        assert not frontmatter.get("disable-model-invocation")


def test_agents_md_and_track_readmes_index_all_docs_and_skills() -> None:
    agents_md = Path("AGENTS.md").read_text(encoding="utf-8")

    for doc_path in sorted(Path("docs").rglob("*.md")):
        if doc_path == Path("docs/README.md"):
            continue
        rel_str = doc_path.as_posix()
        assert rel_str in agents_md, (
            f"Unindexed documentation file '{rel_str}': add a link to AGENTS.md §1"
        )
        if doc_path.name != "README.md" and doc_path.parent != Path("docs"):
            track_readme = doc_path.parent / "README.md"
            assert track_readme.is_file(), f"Missing track README: {track_readme}"
            track_text = track_readme.read_text(encoding="utf-8")
            assert doc_path.name in track_text, (
                f"Unindexed guide '{doc_path.name}': add a link in {track_readme}"
            )

    for skill_path in sorted(Path(".agents/skills").glob("*/SKILL.md")):
        rel_str = skill_path.as_posix()
        assert rel_str in agents_md, (
            f"Unindexed agent skill '{rel_str}': add a link to AGENTS.md §1"
        )
