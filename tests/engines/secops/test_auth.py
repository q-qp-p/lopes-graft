import subprocess
from unittest.mock import MagicMock

import pytest

from graft.engines.secops.auth import SecOpsAuthError, SecOpsAuthResolver


def test_auth_resolver_explicit_token() -> None:
    resolver = SecOpsAuthResolver(token="explicit-token-abc")
    assert resolver.get_token() == "explicit-token-abc"
    assert resolver.get_authorization_header() == {"Authorization": "Bearer explicit-token-abc"}


def test_auth_resolver_env_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFT_TOKEN", "env-token-xyz")
    resolver = SecOpsAuthResolver()
    assert resolver.get_token() == "env-token-xyz"


def test_auth_resolver_secops_token_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFT_SECOPS_TOKEN", "secops-token-1")
    monkeypatch.setenv("GRAFT_GCP_TOKEN", "gcp-token-2")
    monkeypatch.setenv("GRAFT_TOKEN", "graft-token-3")
    resolver = SecOpsAuthResolver()
    assert resolver.get_token() == "secops-token-1"


def test_auth_resolver_gcp_token_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAFT_SECOPS_TOKEN", raising=False)
    monkeypatch.setenv("GRAFT_GCP_TOKEN", "gcp-token-2")
    monkeypatch.setenv("GRAFT_TOKEN", "graft-token-3")
    resolver = SecOpsAuthResolver()
    assert resolver.get_token() == "gcp-token-2"


def test_auth_resolver_gcloud_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAFT_TOKEN", raising=False)

    mock_run = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["gcloud", "auth", "print-access-token"],
            returncode=0,
            stdout="gcloud-token-123\n",
            stderr="",
        )
    )
    monkeypatch.setattr(subprocess, "run", mock_run)

    resolver = SecOpsAuthResolver()
    token = resolver.get_token()

    assert token == "gcloud-token-123"
    mock_run.assert_called_once_with(
        ["gcloud", "auth", "print-access-token"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )


def test_auth_resolver_gcloud_impersonation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAFT_TOKEN", raising=False)

    mock_run = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=[
                "gcloud",
                "auth",
                "print-access-token",
                "--impersonate-service-account=sa@proj.iam.gserviceaccount.com",
            ],
            returncode=0,
            stdout="impersonated-token-456\n",
            stderr="",
        )
    )
    monkeypatch.setattr(subprocess, "run", mock_run)

    resolver = SecOpsAuthResolver(service_account_email="sa@proj.iam.gserviceaccount.com")
    token = resolver.get_token()

    assert token == "impersonated-token-456"
    mock_run.assert_called_once_with(
        [
            "gcloud",
            "auth",
            "print-access-token",
            "--impersonate-service-account=sa@proj.iam.gserviceaccount.com",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )


def test_auth_resolver_gcloud_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAFT_TOKEN", raising=False)

    mock_run = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["gcloud", "auth", "print-access-token"],
            returncode=1,
            stdout="",
            stderr="ERROR: (gcloud.auth.print-access-token) There are no credentials.\n",
        )
    )
    monkeypatch.setattr(subprocess, "run", mock_run)

    resolver = SecOpsAuthResolver()
    with pytest.raises(SecOpsAuthError, match="Failed to acquire GCP access token"):
        resolver.get_token()


def test_auth_resolver_gcloud_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAFT_TOKEN", raising=False)

    def mock_raise(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError("No such file or directory: 'gcloud'")

    monkeypatch.setattr(subprocess, "run", mock_raise)

    resolver = SecOpsAuthResolver()
    with pytest.raises(SecOpsAuthError, match="gcloud CLI not found"):
        resolver.get_token()


def test_auth_resolver_gcloud_timeout_and_token_caching(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("GRAFT_SECOPS_TOKEN", "GRAFT_GCP_TOKEN", "GRAFT_TOKEN"):
        monkeypatch.delenv(key, raising=False)

    def mock_timeout(*args: object, **kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd=["gcloud", "auth", "print-access-token"], timeout=15.0)

    monkeypatch.setattr(subprocess, "run", mock_timeout)
    resolver = SecOpsAuthResolver()
    with pytest.raises(SecOpsAuthError, match="timed out"):
        resolver.get_token()

    mock_run = MagicMock(
        side_effect=[
            subprocess.CompletedProcess(
                args=["gcloud", "auth", "print-access-token"],
                returncode=0,
                stdout="cached-token-1\n",
                stderr="",
            ),
            subprocess.CompletedProcess(
                args=["gcloud", "auth", "print-access-token"],
                returncode=0,
                stdout="refreshed-token-2\n",
                stderr="",
            ),
        ]
    )
    monkeypatch.setattr(subprocess, "run", mock_run)
    cached_resolver = SecOpsAuthResolver()
    assert cached_resolver.get_token() == "cached-token-1"
    assert cached_resolver.get_token() == "cached-token-1"
    assert mock_run.call_count == 1

    cached_resolver.invalidate()
    assert cached_resolver.get_token() == "refreshed-token-2"
    assert mock_run.call_count == 2


def test_auth_resolver_rejects_invalid_service_account_email() -> None:
    with pytest.raises(ValueError, match="service_account_email"):
        SecOpsAuthResolver(service_account_email="--impersonate-flag")
    with pytest.raises(ValueError, match="service_account_email"):
        SecOpsAuthResolver(service_account_email="not-an-email")
    with pytest.raises(ValueError, match="service_account_email"):
        SecOpsAuthResolver(service_account_email="sa@proj.iam.gserviceaccount.com\n")
