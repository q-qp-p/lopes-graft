import re
import stat
from pathlib import Path
from typing import Any

import yaml

SHA_PIN_RE = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+@[0-9a-f]{40}$")


def test_github_workflows_exist_and_are_valid_yaml() -> None:
    workflows_dir = Path(".github/workflows")
    assert workflows_dir.is_dir(), ".github/workflows directory must exist"

    pr_workflow = workflows_dir / "pr-validation.yml"
    deploy_workflow = workflows_dir / "deploy-production.yml"

    assert pr_workflow.is_file(), "pr-validation.yml must exist"
    assert deploy_workflow.is_file(), "deploy-production.yml must exist"

    with pr_workflow.open("r", encoding="utf-8") as f:
        pr_data = yaml.safe_load(f)
    assert isinstance(pr_data, dict), "pr-validation.yml must be a valid YAML mapping"

    with deploy_workflow.open("r", encoding="utf-8") as f:
        deploy_data = yaml.safe_load(f)
    assert isinstance(deploy_data, dict), "deploy-production.yml must be a valid YAML mapping"


def test_pr_validation_workflow_structure() -> None:
    pr_path = Path(".github/workflows/pr-validation.yml")
    with pr_path.open("r", encoding="utf-8") as f:
        data: dict[str, Any] = yaml.safe_load(f)

    # 1. Trigger verification
    triggers = data.get("on") or data.get("pull_request")
    assert triggers is not None, "Workflow must define triggers"
    assert "pull_request" in triggers, "Workflow must trigger on pull_request"
    pr_paths = triggers["pull_request"].get("paths", [])
    assert "schemas/**" not in pr_paths, "Stale top-level schemas/** path filter must be removed"
    assert "datasets/**" in pr_paths, "Must trigger on datasets/** changes"
    assert ".github/dependabot.yml" in pr_paths, "Must trigger on .github/dependabot.yml changes"

    # 2. Least-privilege permissions
    permissions = data.get("permissions", {})
    assert permissions == {"contents": "read"}, (
        "Top-level workflow permissions must be restricted to contents: read"
    )
    jobs = data.get("jobs", {})
    assert len(jobs) >= 1, "Workflow must define at least one job"

    # 3. Step verification
    all_steps: list[dict[str, Any]] = []
    for job in jobs.values():
        all_steps.extend(job.get("steps", []))

    step_runs = [s.get("run", "") for s in all_steps if "run" in s]
    step_uses = [s.get("uses", "") for s in all_steps if "uses" in s]

    sync_runs = [r for r in step_runs if "uv sync" in r]
    assert sync_runs and all("uv sync --locked" in r for r in sync_runs), (
        "All uv sync steps in pr-validation.yml must use --locked"
    )
    assert any("ruff check" in r for r in step_runs), "Must execute ruff check"
    assert any("ruff format" in r for r in step_runs), "Must execute ruff format check"
    assert any("mypy" in r for r in step_runs), "Must execute mypy strict"
    assert any("pytest" in r for r in step_runs), "Must execute pytest"
    assert any("graft lint" in r for r in step_runs), "Must execute graft lint"

    assert any(u.startswith("actions/checkout@") for u in step_uses), "Must use actions/checkout"
    assert any(u.startswith("astral-sh/setup-uv@") for u in step_uses), (
        "Must use astral-sh/setup-uv"
    )
    assert "github.event.pull_request.number" in str(data.get("concurrency", {}).get("group", ""))

    for job_name, job in jobs.items():
        job_perms = job.get("permissions", {})
        if any(v == "write" for v in job_perms.values()):
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("astral-sh/setup-uv@"):
                    assert step.get("with", {}).get("enable-cache") is False, (
                        f"Privileged job '{job_name}' must disable setup-uv caching"
                    )


def test_deploy_production_workflow_structure() -> None:
    deploy_path = Path(".github/workflows/deploy-production.yml")
    with deploy_path.open("r", encoding="utf-8") as f:
        data: dict[str, Any] = yaml.safe_load(f)

    # 1. Trigger verification
    triggers = data.get("on") or data.get("push")
    assert triggers is not None, "Workflow must define triggers"
    assert "push" in triggers, "Workflow must trigger on push to main"
    push_paths = triggers["push"].get("paths", [])
    assert "schemas/**" not in push_paths, "Stale top-level schemas/** path filter must be removed"
    assert "datasets/**" in push_paths, "Must trigger on datasets/** changes"
    schedule = triggers.get("schedule", [])
    assert isinstance(schedule, list) and any(
        isinstance(item, dict) and item.get("cron") == "0 0 * * *" for item in schedule
    ), "deploy-production.yml must include a daily UTC cron schedule ('0 0 * * *') for TTL expiry"

    # 2. Least-privilege permissions
    permissions = data.get("permissions", {})
    assert permissions.get("contents") == "read", (
        "deploy-production.yml only needs contents: read (uploads Actions artifacts)"
    )
    jobs = data.get("jobs", {})
    has_id_token = permissions.get("id-token") == "write" or any(
        j.get("permissions", {}).get("id-token") == "write" for j in jobs.values()
    )
    assert has_id_token, "Workflow must declare id-token: write for OIDC federation"

    # 3. Steps
    all_steps: list[dict[str, Any]] = []
    for job in jobs.values():
        all_steps.extend(job.get("steps", []))

    step_runs = [s.get("run", "") for s in all_steps if "run" in s]
    step_uses = [s.get("uses", "") for s in all_steps if "uses" in s]

    sync_runs = [r for r in step_runs if "uv sync" in r]
    assert sync_runs and all("uv sync --locked" in r for r in sync_runs), (
        "All uv sync steps in deploy-production.yml must use --locked"
    )
    assert any(u.startswith("actions/checkout@") for u in step_uses), "Must use actions/checkout"
    assert any(u.startswith("astral-sh/setup-uv@") for u in step_uses), (
        "Must use astral-sh/setup-uv"
    )
    for step in all_steps:
        if str(step.get("uses", "")).startswith("astral-sh/setup-uv@"):
            assert step.get("with", {}).get("enable-cache") is False, (
                "deploy-production.yml must disable setup-uv caching to prevent cache poisoning"
            )
    assert any("graft export navigator" in r for r in step_runs), (
        "Must export threat matrix layer using canonical 'graft export navigator'"
    )
    assert any("graft export catalog" in r for r in step_runs), "Must export catalog"
    assert any(u.startswith("actions/upload-artifact@") for u in step_uses), (
        "Must upload release artifacts with actions/upload-artifact"
    )


def test_dependabot_configuration() -> None:
    dependabot_path = Path(".github/dependabot.yml")
    assert dependabot_path.is_file(), ".github/dependabot.yml must exist"

    with dependabot_path.open("r", encoding="utf-8") as f:
        data: dict[str, Any] = yaml.safe_load(f)

    assert data.get("version") == 2
    updates: list[dict[str, Any]] = data.get("updates", [])
    ecosystems = {u.get("package-ecosystem"): u for u in updates}

    assert "pip" not in ecosystems, "Dependabot must use 'uv' ecosystem instead of 'pip'"
    assert "uv" in ecosystems, "Dependabot must configure 'uv' package-ecosystem"
    assert "github-actions" in ecosystems, (
        "Dependabot must configure 'github-actions' package-ecosystem"
    )
    assert ecosystems["uv"].get("commit-message", {}).get("prefix") == "deps"
    assert ecosystems["github-actions"].get("commit-message", {}).get("prefix") == "ci"
    for eco, cfg in ecosystems.items():
        cooldown = cfg.get("cooldown", {})
        assert isinstance(cooldown, dict) and cooldown.get("default-days", 0) >= 7, (
            f"Dependabot ecosystem '{eco}' must configure cooldown.default-days >= 7"
        )


def test_security_guardrails_workflow_alignment_and_action_pinning() -> None:
    sec_path = Path(".github/workflows/security.yml")
    assert sec_path.is_file(), ".github/workflows/security.yml must exist"
    sec_data: dict[Any, Any] = yaml.safe_load(sec_path.read_text(encoding="utf-8"))

    triggers = sec_data.get("on") or sec_data.get(True)
    assert isinstance(triggers, dict)
    pr_types = triggers.get("pull_request", {}).get("types", [])
    for required_type in ("opened", "synchronize", "reopened", "labeled", "unlabeled"):
        assert required_type in pr_types, (
            f"security.yml on.pull_request.types must include '{required_type}'"
        )

    assert sec_data.get("permissions") == {"contents": "read"}
    sec_uses = str(sec_data.get("jobs", {}).get("security", {}).get("uses", ""))
    assert sec_uses == "lopes/.github/.github/workflows/security.yml@main"

    for wf in sorted(Path(".github/workflows").glob("*.yml")):
        wf_data: dict[str, Any] = yaml.safe_load(wf.read_text(encoding="utf-8"))
        for job_name, job in (wf_data.get("jobs") or {}).items():
            job_uses = job.get("uses")
            if job_uses and not str(job_uses).startswith("lopes/.github/"):
                assert SHA_PIN_RE.match(str(job_uses)), (
                    f"{wf.name}:{job_name} reusable workflow must be SHA-pinned: {job_uses}"
                )
            for step in job.get("steps", []):
                uses = step.get("uses")
                if not uses:
                    continue
                uses_str = str(uses)
                if not uses_str.startswith("lopes/.github/"):
                    assert SHA_PIN_RE.match(uses_str), (
                        f"{wf.name}:{job_name} step '{step.get('name')}' "
                        f"must pin third-party action to 40-char SHA: {uses_str}"
                    )
                if uses_str.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False, (
                        f"{wf.name}:{job_name} checkout must set persist-credentials: false"
                    )


def test_pre_commit_hook_exists_and_is_executable() -> None:
    hook_path = Path(".githooks/pre-commit")
    assert hook_path.is_file(), ".githooks/pre-commit hook must exist"

    # Verify executable bit
    mode = hook_path.stat().st_mode
    assert bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)), (
        ".githooks/pre-commit must be executable"
    )

    content = hook_path.read_text(encoding="utf-8")
    assert "uv lock --check" in content, "Pre-commit hook must verify uv.lock integrity"
    assert "mypy --strict" in content, "Pre-commit hook must execute mypy --strict"
    assert "graft lint" in content, "Pre-commit hook must execute graft lint"
    assert "ruff" in content, "Pre-commit hook must execute ruff"


def test_gitignore_covers_generated_exports_and_layers() -> None:
    content = Path(".gitignore").read_text(encoding="utf-8")
    assert "exports/*" in content
    assert "layers/" in content


def test_workflows_do_not_reference_secrets_in_if_conditionals() -> None:
    workflows_dir = Path(".github/workflows")
    for wf in workflows_dir.glob("*.yml"):
        with wf.open("r", encoding="utf-8") as f:
            data: dict[str, Any] = yaml.safe_load(f)
        jobs = data.get("jobs", {})
        for job_name, job_data in jobs.items():
            job_if = str(job_data.get("if", ""))
            assert "secrets." not in job_if, (
                f"Workflow {wf.name} job {job_name} references secrets in 'if': {job_if}. "
                "GitHub Actions disallows secrets in 'if:' expressions."
            )
            for step in job_data.get("steps", []):
                step_name = step.get("name", "unnamed")
                step_if = str(step.get("if", ""))
                assert "secrets." not in step_if, (
                    f"Workflow {wf.name} step {step_name} references secrets in 'if': {step_if}. "
                    "GitHub Actions disallows secrets in 'if:' expressions."
                )


def test_workflows_safe_env_interpolation_and_dual_tenant_auth() -> None:
    pr_data: dict[str, Any] = yaml.safe_load(
        Path(".github/workflows/pr-validation.yml").read_text(encoding="utf-8")
    )
    pr_paths = pr_data["on"]["pull_request"]["paths"]
    for expected in ("docs/**", "AGENTS.md", ".agents/**", ".githooks/**", ".github/workflows/**"):
        assert expected in pr_paths

    for job in pr_data["jobs"].values():
        for step in job.get("steps", []):
            run_body = str(step.get("run", ""))
            assert "${{" not in run_body, (
                f"Step '{step.get('name')}' interpolates '${{{{ }}}}' directly in run script; "
                "bind GitHub context via step env: instead"
            )

    deploy_data: dict[str, Any] = yaml.safe_load(
        Path(".github/workflows/deploy-production.yml").read_text(encoding="utf-8")
    )
    deploy_job = deploy_data["jobs"]["deploy-production"]
    assert "lopes/graft" not in str(deploy_job.get("if", "")), (
        "deploy-production.yml must not hardcode a personal repository slug"
    )
