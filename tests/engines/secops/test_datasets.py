import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from graft.core.models.dataset import DatasetEnvelope, DatasetMetadata
from graft.core.models.rule import (
    BaseDeploymentConfig,
    RuleEnvelope,
    RuleMetadata,
    Runbook,
    TestEvent,
    TestVector,
)
from graft.core.ports.dataset import DatasetPort
from graft.engines.secops.adapter import SecOpsAdapter
from graft.engines.secops.client import SecOpsApiError, SecOpsClient
from graft.engines.secops.compiler import SecOpsCompilerAdapter
from graft.engines.secops.config import SecOpsConfig
from graft.engines.secops.datasets import SecOpsDatasetAdapter
from graft.engines.secops.replay import SecOpsReplayAdapter


class MockSecOpsClient(SecOpsClient):
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.responses: list[dict[str, object] | Exception] = []

    def queue_response(self, resp: dict[str, object] | Exception) -> None:
        self.responses.append(resp)

    def request(
        self,
        method: str,
        path: str,
        body: Mapping[str, object] | None = None,
        params: Mapping[str, str] | None = None,
        api_version: str | None = None,
    ) -> dict[str, object]:
        self.calls.append(
            {
                "method": method,
                "path": path,
                "body": dict(body) if body is not None else None,
                "params": dict(params) if params is not None else None,
                "api_version": api_version,
            }
        )
        if not self.responses:
            return {}
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _sample_dataset() -> DatasetEnvelope:
    return DatasetEnvelope(
        metadata=DatasetMetadata(
            name="known_scanner_ips",
            description="Authorized internal vulnerability scanners.",
            owners=("Security Operations",),
            tags=("network", "scanner"),
            references=("https://lopes.id/log/detection-rules-netscan-portscan/",),
        ),
        values=("10.10.0.50", "10.10.0.51"),
    )


def test_secops_dataset_adapter_conforms_to_protocol() -> None:
    client = MockSecOpsClient()
    adapter = SecOpsDatasetAdapter(client=client)
    assert isinstance(adapter, DatasetPort)

    engine_adapter = SecOpsAdapter(client=client)
    assert isinstance(engine_adapter.get_dataset(), SecOpsDatasetAdapter)


def test_create_dataset_posts_table_and_bulk_replaces_rows() -> None:
    client = MockSecOpsClient()
    client.queue_response(
        {"name": "projects/p/locations/us/instances/i/dataTables/known_scanner_ips"}
    )
    client.queue_response({"dataTableRows": []})

    adapter = SecOpsDatasetAdapter(client=client)
    ds = _sample_dataset()
    created_name = adapter.create_dataset(ds)

    assert created_name == "known_scanner_ips"
    assert len(client.calls) == 2

    create_call = client.calls[0]
    assert create_call["method"] == "POST"
    assert create_call["path"] == "dataTables"
    assert create_call["params"] == {"dataTableId": "known_scanner_ips"}
    assert create_call["api_version"] == "v1"
    assert create_call["body"] == {
        "description": "Authorized internal vulnerability scanners.",
        "columnInfo": [
            {
                "columnIndex": 0,
                "originalColumn": "value",
                "columnType": "STRING",
            }
        ],
    }

    rows_call = client.calls[1]
    assert rows_call["method"] == "POST"
    assert rows_call["path"] == "dataTables/known_scanner_ips/dataTableRows:bulkReplace"
    assert rows_call["api_version"] == "v1"
    assert rows_call["body"] == {
        "requests": [
            {"dataTableRow": {"values": ["10.10.0.50"]}},
            {"dataTableRow": {"values": ["10.10.0.51"]}},
        ]
    }


def test_update_dataset_patches_description_and_bulk_replaces_rows_with_partial_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = MockSecOpsClient()
    client.queue_response(
        {"name": "projects/p/locations/us/instances/i/dataTables/known_scanner_ips"}
    )
    client.queue_response({"dataTableRows": []})

    adapter = SecOpsDatasetAdapter(client=client)
    ds = _sample_dataset()
    adapter.update_dataset(ds)

    assert len(client.calls) == 2
    patch_call = client.calls[0]
    assert patch_call["method"] == "PATCH"
    assert patch_call["path"] == "dataTables/known_scanner_ips"
    assert patch_call["params"] == {"updateMask": "description"}
    assert patch_call["api_version"] == "v1"
    assert patch_call["body"] == {"description": "Authorized internal vulnerability scanners."}

    # Verify two-stage partial failure logs WARNING when bulkReplace fails after PATCH
    client2 = MockSecOpsClient()
    client2.queue_response(
        {"name": "projects/p/locations/us/instances/i/dataTables/known_scanner_ips"}
    )
    client2.queue_response(
        SecOpsApiError(
            "Row replacement failed",
            status_code=500,
            method="POST",
            path="dataTables/known_scanner_ips/dataTableRows:bulkReplace",
        )
    )
    adapter2 = SecOpsDatasetAdapter(client=client2)
    caplog.set_level(logging.WARNING, logger="graft.secops.datasets")
    with pytest.raises(SecOpsApiError):
        adapter2.update_dataset(ds)
    assert "partial" in caplog.text.lower() or "bulkReplace" in caplog.text


def test_create_empty_dataset_posts_table_header_and_skips_bulk_replace() -> None:
    client = MockSecOpsClient()
    client.queue_response(
        {"name": "projects/p/locations/us/instances/i/dataTables/security_assessment_ips"}
    )

    adapter = SecOpsDatasetAdapter(client=client)
    empty_ds = DatasetEnvelope(
        metadata=DatasetMetadata(
            name="security_assessment_ips",
            description="Authorized penetration testing source IPs.",
            owners=("SOC",),
            tags=("network", "pentest"),
            references=("https://lopes.id/log/detection-rules-netscan-portscan/",),
        ),
        values=(),
    )
    created_name = adapter.create_dataset(empty_ds)

    assert created_name == "security_assessment_ips"
    assert len(client.calls) == 1
    assert client.calls[0]["method"] == "POST"
    assert client.calls[0]["path"] == "dataTables"
    assert client.calls[0]["params"] == {"dataTableId": "security_assessment_ips"}


def test_update_empty_dataset_patches_description_and_deletes_existing_rows() -> None:
    client = MockSecOpsClient()
    # 1. PATCH dataTables/security_assessment_ips
    client.queue_response(
        {"name": "projects/p/locations/us/instances/i/dataTables/security_assessment_ips"}
    )
    # 2. GET dataTables/security_assessment_ips/dataTableRows
    client.queue_response(
        {
            "dataTableRows": [
                {
                    "name": (
                        "projects/p/locations/us/instances/i/dataTables/"
                        "security_assessment_ips/dataTableRows/row_1"
                    ),
                    "values": ["192.0.2.10"],
                },
                {
                    "name": (
                        "projects/p/locations/us/instances/i/dataTables/"
                        "security_assessment_ips/dataTableRows/row_2"
                    ),
                    "values": ["198.51.100.25"],
                },
            ]
        }
    )
    # 3. DELETE row_1 and row_2
    client.queue_response({})
    client.queue_response({})

    adapter = SecOpsDatasetAdapter(client=client)
    deprecated_ds = DatasetEnvelope(
        metadata=DatasetMetadata(
            name="security_assessment_ips",
            description="Deprecated on Graft",
            owners=("SOC",),
            tags=("network", "pentest"),
            references=("https://lopes.id/log/detection-rules-netscan-portscan/",),
        ),
        values=(),
        deprecated=True,
    )
    adapter.update_dataset(deprecated_ds)

    assert [c["method"] for c in client.calls] == ["PATCH", "GET", "DELETE", "DELETE"]
    assert client.calls[0]["path"] == "dataTables/security_assessment_ips"
    assert client.calls[0]["body"] == {"description": "Deprecated on Graft"}
    assert client.calls[1]["path"] == "dataTables/security_assessment_ips/dataTableRows"
    assert client.calls[2]["path"] == "dataTables/security_assessment_ips/dataTableRows/row_1"
    assert client.calls[3]["path"] == "dataTables/security_assessment_ips/dataTableRows/row_2"


def test_list_datasets_by_names_handles_existing_and_404_missing() -> None:
    client = MockSecOpsClient()
    # 1st dataset exists
    client.queue_response(
        {
            "name": "projects/p/locations/us/instances/i/dataTables/known_scanner_ips",
            "description": "Authorized internal vulnerability scanners.",
            "columnInfo": [{"columnIndex": 0, "originalColumn": "value", "columnType": "STRING"}],
        }
    )
    client.queue_response(
        {
            "dataTableRows": [
                {"values": ["10.10.0.50"]},
                {"values": ["10.10.0.51"]},
            ]
        }
    )
    # 2nd dataset returns 404 Not Found
    client.queue_response(
        SecOpsApiError(
            "Not found",
            status_code=404,
            status="NOT_FOUND",
            method="GET",
            path="dataTables/security_assessment_ips",
        )
    )

    adapter = SecOpsDatasetAdapter(client=client)
    found = adapter.list_datasets(names=("known_scanner_ips", "security_assessment_ips"))
    assert len(found) == 1
    assert found[0].metadata.name == "known_scanner_ips"
    assert found[0].values == ("10.10.0.50", "10.10.0.51")


def test_list_datasets_discovery_filters_incompatible_tables() -> None:
    client = MockSecOpsClient()
    client.queue_response(
        {
            "dataTables": [
                {
                    "name": "projects/p/locations/us/instances/i/dataTables/known_scanner_ips",
                    "description": "Scanner IPs",
                    "columnInfo": [
                        {"columnIndex": 0, "originalColumn": "value", "columnType": "STRING"}
                    ],
                },
                {
                    "name": "projects/p/locations/us/instances/i/dataTables/multi_col_cmdb",
                    "description": "Multi-column table",
                    "columnInfo": [
                        {"columnIndex": 0, "originalColumn": "ip", "columnType": "CIDR"},
                        {"columnIndex": 1, "originalColumn": "owner", "columnType": "STRING"},
                    ],
                },
            ]
        }
    )
    client.queue_response(
        {
            "dataTableRows": [
                {"values": ["10.10.0.50"]},
            ]
        }
    )

    adapter = SecOpsDatasetAdapter(client=client)
    pulled = adapter.list_datasets(names=None)
    assert len(pulled) == 1
    assert pulled[0].metadata.name == "known_scanner_ips"
    assert pulled[0].values == ("10.10.0.50",)


def test_compiler_verify_rule_substitutes_undeployed_local_dataset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    ds_dir = tmp_path / "datasets"
    ds_dir.mkdir()
    (ds_dir / "known_scanner_ips.yaml").write_text(
        """metadata:
  name: "known_scanner_ips"
  description: "Authorized internal vulnerability scanners."
  owners: ["SOC"]
  tags: ["network"]
  references: ["https://lopes.id/log/detection-rules-netscan-portscan/"]
values:
  - "10.10.0.50"
""",
        encoding="utf-8",
    )
    (ds_dir / "security_assessment_ips.yaml").write_text(
        """metadata:
  name: "security_assessment_ips"
  description: "Temporary security assessment source IPs."
  owners: ["SOC"]
  tags: ["network"]
  references: ["https://lopes.id/log/detection-rules-netscan-portscan/"]
values:
  - "192.0.2.10"
""",
        encoding="utf-8",
    )

    client = MockSecOpsClient()
    # First :verifyRuleText fails on the first missing table with Chronicle's exact error format
    client.queue_response(
        {
            "success": False,
            "compilationDiagnostics": [
                {
                    "message": (
                        "compilation error compiling query: data table version and metadata "
                        "fetching: metadata unavailable for data table known_scanner_ips, got "
                        "error: generic::not_found: Could not find Data Table for Customer Id: "
                        "24ccd1ccc4364c5c8b292769a2ec1634 and Data Table Name: known_scanner_ips\n"
                        "line: 10 \ncolumn: 9-44 : invalid argument"
                    ),
                    "startLine": 1,
                    "startColumn": 1,
                    "severity": "ERROR",
                }
            ],
        }
    )
    # Second :verifyRuleText (with placeholders substituted for all local datasets) succeeds
    client.queue_response({"success": True})

    compiler = SecOpsCompilerAdapter(client=client)
    rule = RuleEnvelope(
        metadata=RuleMetadata(
            id="11111111-2222-3333-4444-555555555555",
            name="multiple_ports_scanned",
            description="Detects port scanning.",
            owners=("SOC",),
            mitre={"discovery": ("T1046",)},
        ),
        logic=(
            "events:\n"
            '  $e.metadata.event_type = "NETWORK_CONNECTION"\n'
            "  $e.principal.ip = $src_ip\n"
            "  not $src_ip in %known_scanner_ips.value\n"
            "  not $src_ip in %security_assessment_ips.value\n"
            "condition:\n"
            "  $e"
        ),
        deployment=BaseDeploymentConfig(enabled=True, alerting=True, run_frequency="live"),
        runbook=Runbook(context="c", triage="t", response="r"),
        tests=(),
    )

    result = compiler.verify_rule(rule)
    assert result.success is True
    assert len(client.calls) == 2
    second_rule_text = str(client.calls[1]["body"]["ruleText"])
    assert "%known_scanner_ips.value" not in second_rule_text
    assert "%security_assessment_ips.value" not in second_rule_text


def test_replay_pre_syncs_referenced_local_datasets_to_staging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    ds_dir = tmp_path / "datasets"
    ds_dir.mkdir()
    (ds_dir / "known_scanner_ips.yaml").write_text(
        """metadata:
  name: "known_scanner_ips"
  description: "Authorized internal vulnerability scanners."
  owners: ["SOC"]
  tags: ["network"]
  references: ["https://lopes.id/log/detection-rules-netscan-portscan/"]
values:
  - "10.10.0.50"
""",
        encoding="utf-8",
    )

    client = MockSecOpsClient()
    # 1. Dataset pre-sync: GET dataTables/known_scanner_ips -> 404 Not Found
    client.queue_response(
        SecOpsApiError(
            "Not found", status_code=404, method="GET", path="dataTables/known_scanner_ips"
        )
    )
    # 2. POST dataTables?dataTableId=known_scanner_ips
    client.queue_response(
        {"name": "projects/s/locations/us/instances/i/dataTables/known_scanner_ips"}
    )
    # 3. POST dataTables/known_scanner_ips/dataTableRows:bulkReplace
    client.queue_response({"dataTableRows": []})
    # 4. POST :udmIngest
    client.queue_response({})
    # 5. POST rules (create quarantined rule)
    client.queue_response({"name": "projects/s/locations/us/instances/i/rules/ru_test_1"})
    # 6. PATCH rules/ru_test_1/deployment
    client.queue_response({})
    # 7. POST rules/ru_test_1:run
    client.queue_response({"detectionCount": 1})
    # 8. DELETE rules/ru_test_1
    client.queue_response({})

    staging_cfg = SecOpsConfig(project="staging-proj", location="us", instance_id="staging-inst")
    replay = SecOpsReplayAdapter(client=client, config=staging_cfg)

    rule = RuleEnvelope(
        metadata=RuleMetadata(
            id="11111111-2222-3333-4444-555555555555",
            name="multiple_hosts_scanned",
            description="Detects host scanning.",
            owners=("SOC",),
            mitre={"discovery": ("T1018",)},
        ),
        logic=(
            "events:\n"
            '  $e.metadata.event_type = "NETWORK_CONNECTION"\n'
            "  not $e.principal.ip in %known_scanner_ips.value\n"
            "condition:\n"
            "  $e"
        ),
        deployment=BaseDeploymentConfig(enabled=True, alerting=True, run_frequency="live"),
        runbook=Runbook(context="c", triage="t", response="r"),
        tests=(),
    )
    vec = TestVector(
        id="test_scan",
        description="Test scan",
        expect=1,
        events=(
            TestEvent(
                timestamp="2026-10-01T12:00:00Z",
                payload={"metadata": {"event_type": "NETWORK_CONNECTION"}},
            ),
        ),
    )

    res = replay.run_test_vector(rule, vec)
    assert res.passed is True
    paths = [c["path"] for c in client.calls]
    assert paths[:3] == [
        "dataTables/known_scanner_ips",
        "dataTables",
        "dataTables/known_scanner_ips/dataTableRows:bulkReplace",
    ]


def test_clear_rows_ignores_404_and_fetch_rows_stops_at_max_rows() -> None:
    client = MockSecOpsClient()
    # GET rows returns 2 rows; first DELETE returns 404 (already deleted), second DELETE succeeds
    client.queue_response(
        {
            "dataTableRows": [
                {"name": ".../dataTableRows/row_gone", "values": ["192.0.2.1"]},
                {"name": ".../dataTableRows/row_live", "values": ["198.51.100.2"]},
            ]
        }
    )
    client.queue_response(SecOpsApiError("Row not found", status_code=404))
    client.queue_response({})

    adapter = SecOpsDatasetAdapter(client=client)
    adapter._clear_rows("known_scanner_ips")
    delete_calls = [c for c in client.calls if c["method"] == "DELETE"]
    assert len(delete_calls) == 2

    # _fetch_rows with exactly _MAX_DATASET_ROWS items and nextPageToken stops without extra page
    client_max = MockSecOpsClient()
    client_max.queue_response(
        {
            "dataTableRows": [{"values": [f"val_{i}"]} for i in range(1000)],
            "nextPageToken": "unnecessary_page_2",
        }
    )
    adapter_max = SecOpsDatasetAdapter(client=client_max)
    fetched = adapter_max._fetch_rows("known_scanner_ips")
    assert len(fetched) == 1000
    assert len(client_max.calls) == 1
