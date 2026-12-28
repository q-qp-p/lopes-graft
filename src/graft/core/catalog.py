import csv
import functools
import importlib.resources
import io
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from graft.core.blame import extract_git_metadata
from graft.core.mitre_intelligence import enrich_rule_mitre_metadata, sanitize_csv_cell
from graft.core.models.managed import ManagedState
from graft.core.models.rule import RuleEnvelope
from graft.core.ports.engine import EngineAdapter


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    name: str
    engine: str
    rule_type: str
    status: str
    description: str
    mitre_attack: tuple[str, ...]
    tags: tuple[str, ...]
    author: str
    owners: tuple[str, ...]
    owner_count: int
    created_at: str
    last_modified_at: str
    review_count: int
    contributor_count: int


@functools.cache
def _get_tactic_id_map() -> dict[str, str]:
    resource = importlib.resources.files("graft.data").joinpath("mitre_attack.json")
    data: dict[str, Any] = json.loads(resource.read_text(encoding="utf-8"))
    tactics: dict[str, dict[str, str]] = data.get("tactics", {})
    return {slug: info.get("id", slug.upper()) for slug, info in tactics.items()}


def _enrich_from_pairs(mitre_pairs: Sequence[str]) -> dict[str, Any]:
    techs = [p.split(":", 1)[1] for p in mitre_pairs if ":" in p]
    return enrich_rule_mitre_metadata({"_": techs})


def resolve_mitre_attack_pairs(
    mitre: Mapping[str, Sequence[str]],
) -> tuple[str, ...]:
    tactic_map = _get_tactic_id_map()
    pairs: list[str] = []
    for slug, techniques in mitre.items():
        ta_id = tactic_map.get(slug, slug.upper())
        for tech in techniques:
            pairs.append(f"{ta_id}:{tech}")
    return tuple(sorted(set(pairs)))


def resolve_rule_deployment_status(
    rule: RuleEnvelope,
    engine: str | None = None,
    adapter: EngineAdapter | None = None,
    managed_state: ManagedState | None = None,
) -> str:
    if adapter is None and engine and engine != "custom":
        from graft.core.engine_registry import EngineRegistry

        reg = EngineRegistry()
        if reg.has(engine):
            try:
                adapter = reg.load_adapter(engine)
            except Exception:
                adapter = None
    if adapter is not None and hasattr(adapter, "resolve_deployment_status"):
        return adapter.resolve_deployment_status(rule, managed_state=managed_state)
    if rule.is_managed or not bool(rule.deployment.get("enabled", True)):
        return "disabled"
    if rule.deployment.get("alerting") is False:
        return "silent"
    return "enabled"


def build_catalog_entry_from_rule(
    rule: RuleEnvelope,
    engine: str,
    path: Path | str | None = None,
    adapter: EngineAdapter | None = None,
    status: str | None = None,
    managed_state: ManagedState | None = None,
) -> CatalogEntry:
    author = "Unknown"
    created_at = "Unknown"
    last_modified_at = "Unknown"
    review_count = 0
    contributor_count = 0

    if path is not None:
        p = Path(path)
        if p.is_file():
            git_meta = extract_git_metadata(p)
            author = git_meta.author
            created_at = git_meta.created_at
            last_modified_at = git_meta.last_modified_at
            review_count = git_meta.commit_count
            contributor_count = git_meta.contributor_count

    resolved_status = status or resolve_rule_deployment_status(
        rule, engine, adapter, managed_state=managed_state
    )
    mitre_attack = resolve_mitre_attack_pairs(rule.metadata.mitre)

    return CatalogEntry(
        id=rule.metadata.id,
        name=rule.metadata.name,
        engine=engine,
        rule_type=rule.rule_type,
        status=resolved_status,
        description=rule.metadata.description,
        mitre_attack=mitre_attack,
        tags=rule.metadata.tags,
        author=author,
        owners=rule.metadata.owners,
        owner_count=len(rule.metadata.owners),
        created_at=created_at,
        last_modified_at=last_modified_at,
        review_count=review_count,
        contributor_count=contributor_count,
    )


def render_catalog_table(entries: Sequence[CatalogEntry], enrich: bool = False) -> str:
    if not entries:
        return "No rules found in catalog."

    headers = [
        "Rule Name",
        "Engine",
        "Type",
        "Status",
        "MITRE ATT&CK",
        "Owners",
        "Reviews",
        "Updated",
    ]
    if enrich:
        headers.extend(["Platforms", "Data Components", "Groups"])

    rows: list[list[str]] = []
    for e in entries:
        mitre_str = ", ".join(e.mitre_attack) if e.mitre_attack else "-"
        owners_str = ", ".join(e.owners) if e.owners else "-"
        row = [
            e.name,
            e.engine,
            e.rule_type,
            e.status,
            mitre_str,
            owners_str,
            str(e.review_count),
            e.last_modified_at if e.last_modified_at != "Unknown" else "-",
        ]
        if enrich:
            enr = _enrich_from_pairs(e.mitre_attack)
            row.extend(
                [
                    ", ".join(enr["platforms"]) or "-",
                    ", ".join(enr["data_components"]) or "-",
                    str(enr["group_count"]),
                ]
            )
        rows.append(row)

    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], len(cell))

    header_line = "  ".join(h.ljust(col_widths[i]) for i, h in enumerate(headers))
    separator_line = "  ".join("-" * col_widths[i] for i in range(len(headers)))
    lines = [header_line, separator_line]

    for row in rows:
        line = "  ".join(row[i].ljust(col_widths[i]) for i in range(len(row)))
        lines.append(line)

    return "\n".join(lines)


def _escape_md_cell(val: str) -> str:
    return val.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ").replace("|", r"\|")


def export_catalog_markdown(entries: Sequence[CatalogEntry], enrich: bool = False) -> str:
    headers = [
        "Rule Name",
        "Engine",
        "Type",
        "Status",
        "MITRE ATT&CK",
        "Author",
        "Owners",
        "Owner Count",
        "Created",
        "Last Updated",
        "Reviews",
        "Contributors",
    ]
    if enrich:
        headers.extend(["Platforms", "Data Components", "Mitigations", "Groups"])

    lines: list[str] = [
        f"| {' | '.join(headers)} |",
        f"| {' | '.join(['---'] * len(headers))} |",
    ]

    for e in entries:
        mitre_str = ", ".join(e.mitre_attack) if e.mitre_attack else "-"
        owners_str = ", ".join(e.owners) if e.owners else "-"
        row = [
            f"`{e.name}`",
            e.engine,
            e.rule_type,
            e.status,
            mitre_str,
            e.author if e.author != "Unknown" else "-",
            owners_str,
            str(e.owner_count),
            e.created_at if e.created_at != "Unknown" else "-",
            e.last_modified_at if e.last_modified_at != "Unknown" else "-",
            str(e.review_count),
            str(e.contributor_count),
        ]
        if enrich:
            enr = _enrich_from_pairs(e.mitre_attack)
            row.extend(
                [
                    ", ".join(enr["platforms"]) or "-",
                    ", ".join(enr["data_components"]) or "-",
                    ", ".join(enr["mitigations"]) or "-",
                    str(enr["group_count"]),
                ]
            )
        lines.append(f"| {' | '.join(_escape_md_cell(c) for c in row)} |")

    return "\n".join(lines)


def export_catalog_csv(entries: Sequence[CatalogEntry], enrich: bool = False) -> str:
    fieldnames = [
        "id",
        "name",
        "engine",
        "rule_type",
        "status",
        "description",
        "mitre_attack",
        "tags",
        "author",
        "owners",
        "owner_count",
        "created_at",
        "last_modified_at",
        "review_count",
        "contributor_count",
    ]
    if enrich:
        fieldnames.extend(["platforms", "data_components", "mitigations", "group_count"])

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()

    for e in entries:
        row = asdict(e)
        row["mitre_attack"] = ";".join(e.mitre_attack)
        row["tags"] = ";".join(e.tags)
        row["owners"] = ";".join(e.owners)
        if enrich:
            enr = _enrich_from_pairs(e.mitre_attack)
            row["platforms"] = ";".join(enr["platforms"])
            row["data_components"] = ";".join(enr["data_components"])
            row["mitigations"] = ";".join(enr["mitigations"])
            row["group_count"] = enr["group_count"]
        writer.writerow({k: sanitize_csv_cell(v) for k, v in row.items()})

    return output.getvalue()


def export_catalog_json(
    entries: Sequence[CatalogEntry], enrich: bool = False
) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    for e in entries:
        d = asdict(e)
        d["mitre_attack"] = list(e.mitre_attack)
        d["tags"] = list(e.tags)
        d["owners"] = list(e.owners)
        if enrich:
            enr = _enrich_from_pairs(e.mitre_attack)
            d["platforms"] = enr["platforms"]
            d["data_components"] = enr["data_components"]
            d["mitigations"] = enr["mitigations"]
            d["group_count"] = enr["group_count"]
        payload.append(d)
    return payload
