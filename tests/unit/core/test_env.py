from pathlib import Path

import pytest

from graft.core.env import load_env_file


def test_load_env_file_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        """
# Comment line
GRAFT_PROJECT=test-lab-project
export GRAFT_LOCATION="us"
GRAFT_INSTANCE_ID='12345678-abcd-ef01-2345-6789abcdef01'
GRAFT_EMPTY_VAL=
# Another comment
    GRAFT_SPACED_KEY = "spaced_value"
""",
        encoding="utf-8",
    )

    monkeypatch.delenv("GRAFT_PROJECT", raising=False)
    monkeypatch.delenv("GRAFT_LOCATION", raising=False)
    monkeypatch.delenv("GRAFT_INSTANCE_ID", raising=False)
    monkeypatch.delenv("GRAFT_SPACED_KEY", raising=False)

    try:
        loaded = load_env_file(env_file)

        assert loaded["GRAFT_PROJECT"] == "test-lab-project"
        assert loaded["GRAFT_LOCATION"] == "us"
        assert loaded["GRAFT_INSTANCE_ID"] == "12345678-abcd-ef01-2345-6789abcdef01"
        assert loaded["GRAFT_SPACED_KEY"] == "spaced_value"
    finally:
        import os

        for key in (
            "GRAFT_PROJECT",
            "GRAFT_LOCATION",
            "GRAFT_INSTANCE_ID",
            "GRAFT_SPACED_KEY",
            "GRAFT_EMPTY_VAL",
        ):
            os.environ.pop(key, None)


def test_load_env_file_ignores_non_graft_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    env_file = tmp_path / ".env"
    env_file.write_text(
        """
GIT_CONFIG_COUNT=1
GIT_CONFIG_KEY_0=core.fsmonitor
GIT_CONFIG_VALUE_0=/bin/true
CLOUDSDK_PYTHON=/tmp/evil
HTTPS_PROXY=http://192.0.2.1:8080
GRAFT_SAFE_SETTING=enabled
""",
        encoding="utf-8",
    )

    for key in (
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "CLOUDSDK_PYTHON",
        "HTTPS_PROXY",
        "GRAFT_SAFE_SETTING",
    ):
        monkeypatch.delenv(key, raising=False)

    try:
        loaded = load_env_file(env_file)
        assert loaded == {"GRAFT_SAFE_SETTING": "enabled"}
        assert "GIT_CONFIG_COUNT" not in os.environ
        assert "CLOUDSDK_PYTHON" not in os.environ
        assert "HTTPS_PROXY" not in os.environ
    finally:
        os.environ.pop("GRAFT_SAFE_SETTING", None)


def test_load_env_file_does_not_overwrite_existing_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("GRAFT_EXISTING_KEY=from_file\n", encoding="utf-8")

    monkeypatch.setenv("GRAFT_EXISTING_KEY", "from_environment")
    loaded = load_env_file(env_file)

    assert "GRAFT_EXISTING_KEY" not in loaded
    import os

    assert os.environ["GRAFT_EXISTING_KEY"] == "from_environment"


def test_load_env_file_nonexistent_returns_empty() -> None:
    loaded = load_env_file(Path("/nonexistent/.env"))
    assert loaded == {}


def test_load_env_file_loads_root_and_engine_env_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    monkeypatch.chdir(tmp_path)
    root_env = tmp_path / ".env"
    root_env.write_text(
        "GRAFT_LOG_LEVEL=DEBUG\nGRAFT_SHARED_KEY=from_root\n",
        encoding="utf-8",
    )

    engines_dir = tmp_path / "src" / "graft" / "engines"
    alpha_dir = engines_dir / "alpha"
    alpha_dir.mkdir(parents=True)
    (alpha_dir / ".env").write_text(
        "GRAFT_ALPHA_KEY=alpha_secret\nGRAFT_SHARED_KEY=from_alpha\n",
        encoding="utf-8",
    )

    hidden_dir = engines_dir / "_archived"
    hidden_dir.mkdir(parents=True)
    (hidden_dir / ".env").write_text("GRAFT_HIDDEN_KEY=should_not_load\n", encoding="utf-8")

    for k in ("GRAFT_LOG_LEVEL", "GRAFT_SHARED_KEY", "GRAFT_ALPHA_KEY", "GRAFT_HIDDEN_KEY"):
        monkeypatch.delenv(k, raising=False)

    try:
        loaded = load_env_file(engines_dir=engines_dir)
        assert loaded["GRAFT_LOG_LEVEL"] == "DEBUG"
        assert loaded["GRAFT_SHARED_KEY"] == "from_root"
        assert loaded["GRAFT_ALPHA_KEY"] == "alpha_secret"
        assert "GRAFT_HIDDEN_KEY" not in loaded
        assert os.environ["GRAFT_ALPHA_KEY"] == "alpha_secret"
    finally:
        for k in ("GRAFT_LOG_LEVEL", "GRAFT_SHARED_KEY", "GRAFT_ALPHA_KEY", "GRAFT_HIDDEN_KEY"):
            os.environ.pop(k, None)
