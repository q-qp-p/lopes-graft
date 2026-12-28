from __future__ import annotations

import logging
import shutil
import subprocess
from pathlib import Path

logger = logging.getLogger("graft.core.git")


def get_changed_files(base_ref: str | None = None, cwd: Path | None = None) -> set[Path]:
    effective_cwd = cwd if cwd is not None else Path.cwd()
    git_bin = shutil.which("git") or "git"
    changed_paths: set[Path] = set()

    def _run_git(args: list[str]) -> tuple[int, list[str]]:
        try:
            proc = subprocess.run(  # noqa: S603  # nosemgrep
                [git_bin, "-c", "core.quotepath=false", *args],
                cwd=effective_cwd,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            return proc.returncode, lines
        except subprocess.SubprocessError as exc:
            logger.debug("Git command failed %s: %s", args, exc)
            return 1, []

    # 1. Branch diff against base
    if base_ref is not None and base_ref.startswith("-"):
        raise ValueError(f"Invalid git base_ref (cannot start with '-'): {base_ref!r}")
    candidates = [base_ref] if base_ref else ["origin/main...HEAD", "main...HEAD", "HEAD~1...HEAD"]
    branch_files: list[str] = []
    for target in candidates:
        if not target:
            continue
        code, files = _run_git(["diff", "--name-only", "--end-of-options", target, "--"])
        if code == 0:
            branch_files = files
            break

    for f in branch_files:
        changed_paths.add((effective_cwd / f).resolve())

    # 2. Uncommitted tracked changes
    _, uncommitted = _run_git(["diff", "--name-only", "HEAD"])
    for f in uncommitted:
        changed_paths.add((effective_cwd / f).resolve())

    # 3. Untracked files
    _, untracked = _run_git(["ls-files", "--others", "--exclude-standard"])
    for f in untracked:
        changed_paths.add((effective_cwd / f).resolve())

    return changed_paths
