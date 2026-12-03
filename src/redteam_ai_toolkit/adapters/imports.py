"""Import-only catalog entries, and the importers of tools whose run adapters live elsewhere.

An import parses a saved export into the engagement; it never launches the product. Every object it publishes
names the host (or cloud account) its record came from, through the PublishContext helpers.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from redteam_ai_toolkit import scope
from redteam_ai_toolkit.adapters.base import (Field, FieldKind, PublishContext, counted, import_adapter, imported,
                                              not_rated, outcome, parse_xml, severity_rating)
from redteam_ai_toolkit.adapters.web import import_ffuf, import_nuclei, rate_ffuf_import, rate_nuclei_import
from redteam_ai_toolkit.importers import prowler_fields, prowler_is_fail, prowler_records
from redteam_ai_toolkit.scope import Target, TargetKind
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="burp-suite",
        category=ToolCategory.WEB,
        risk=ToolRisk.LOW_NOISE,
        summary="Manual web application testing and evidence capture.",
        command_templates=[],
        prerequisites=["Configured proxy", "In-scope application"],
        evidence_outputs=["HTTP requests", "HTTP responses", "Screenshots"],
        safety_notes=["Do not send destructive requests without explicit approval."],
        actions=("import",),
    ),
    ToolDefinition(
        name="openapi-parser",
        category=ToolCategory.WEB,
        risk=ToolRisk.PASSIVE,
        summary="Import OpenAPI/Swagger documents to map routes, methods, schemas, and auth hints.",
        command_templates=[],
        prerequisites=["OpenAPI/Swagger file or URL from an in-scope lab system"],
        evidence_outputs=["API route inventory", "Schema notes", "Auth requirement hints"],
        safety_notes=["Treat specs as hints; validate behavior with evidence before drafting findings."],
        actions=("import",),
    ),
    ToolDefinition(
        name="graphql-analyzer",
        category=ToolCategory.WEB,
        risk=ToolRisk.PASSIVE,
        summary="Review GraphQL schemas or approved introspection output for object, role, and resolver test ideas.",
        command_templates=[],
        prerequisites=["Approved schema/introspection artifact"],
        evidence_outputs=["Types", "Queries/mutations", "Authorization review questions"],
        safety_notes=["Do not run introspection against systems where it is disabled or out of scope."],
        actions=("import",),
    ),
    ToolDefinition(
        name="nessus-importer",
        category=ToolCategory.VULNERABILITY,
        risk=ToolRisk.PASSIVE,
        summary="Import Nessus scan exports into evidence, findings, and retest queues.",
        command_templates=[],
        prerequisites=["Authorized Nessus export"],
        evidence_outputs=["Plugin findings", "Affected assets", "Severity and remediation metadata"],
        safety_notes=["Imported scanner results require validation before final reporting."],
        actions=("import",),
    ),
    ToolDefinition(
        name="openvas-importer",
        category=ToolCategory.VULNERABILITY,
        risk=ToolRisk.PASSIVE,
        summary="Import Greenbone/OpenVAS reports into evidence, findings, and retest queues.",
        command_templates=[],
        prerequisites=["Authorized Greenbone/OpenVAS export"],
        evidence_outputs=["NVT findings", "Affected assets", "Severity and remediation metadata"],
        safety_notes=["Imported scanner results require validation before final reporting."],
        actions=("import",),
    ),
    ToolDefinition(
        name="bloodhound-ce-importer",
        category=ToolCategory.ACTIVE_DIRECTORY,
        risk=ToolRisk.PASSIVE,
        summary="Import BloodHound CE data for relationship analysis without collecting from AD directly.",
        command_templates=[],
        prerequisites=["Approved BloodHound export"],
        evidence_outputs=["AD graph relationships", "Privilege path hypotheses", "Remediation candidates"],
        safety_notes=["Keep AD graph data confidential and use only authorized collection artifacts."],
        actions=("import",),
    ),
    ToolDefinition(
        name="zeek-importer",
        category=ToolCategory.TELEMETRY,
        risk=ToolRisk.PASSIVE,
        summary="Import Zeek logs to correlate red-team activity with network telemetry.",
        command_templates=[],
        prerequisites=["Authorized Zeek log bundle"],
        evidence_outputs=["Connection logs", "HTTP/DNS/TLS observations", "Detection coverage notes"],
        safety_notes=["Use telemetry to validate detection and timeline, not to expand target scope."],
        actions=("import",),
    ),
    ToolDefinition(
        name="suricata-importer",
        category=ToolCategory.TELEMETRY,
        risk=ToolRisk.PASSIVE,
        summary="Import Suricata alerts and EVE JSON to validate detection coverage for lab activity.",
        command_templates=[],
        prerequisites=["Authorized Suricata/EVE output"],
        evidence_outputs=["Alerts", "Flow metadata", "Detection gaps"],
        safety_notes=["Map alerts to approved tests and note expected versus missing detections."],
        actions=("import",),
    ),
    ToolDefinition(
        name="sigma-mapper",
        category=ToolCategory.TELEMETRY,
        risk=ToolRisk.PASSIVE,
        summary="Map observed activity and findings to Sigma-style detection opportunities.",
        command_templates=[],
        prerequisites=["Observed activity, logs, or finding context"],
        evidence_outputs=["Detection opportunities", "Rule mapping notes", "Telemetry prerequisites"],
        safety_notes=["Clearly distinguish available telemetry from recommended future detection."],
        actions=("import",),
    ),
)


def _text(value: str | None, limit: int = 800) -> str:
    return " ".join((value or "").split())[:limit]


def import_burp(context: PublishContext, path: Path) -> dict[str, int]:
    """Burp issue XML: one note per issue, anchored at the issue's host."""
    added = 0
    for issue in parse_xml(path).iter("issue"):
        element = issue.find("host")
        host = _text(element.text if element is not None else "")
        origin = scope.host_of(host) or (scope.host_of(element.get("ip", "")) if element is not None else "")
        location = _text(issue.findtext("location")) or _text(issue.findtext("path"))
        # A path joined to its URL host reads as one URL, so its file names are not taken for hosts.
        where = f"{host.rstrip('/')}{location}" if "://" in host and location.startswith("/") else location
        severity = _text(issue.findtext("severity")) or "unknown"
        detail = _text(issue.findtext("issueDetail")) or _text(issue.findtext("issueBackground"))
        if context.note(f"Burp {_text(issue.findtext('name')) or 'Burp issue'}",
                        (f"{detail} Host: {host or 'not parsed'}. Location: {where or 'not parsed'}. Severity: {severity}. "
                         f"Confidence: {_text(issue.findtext('confidence')) or 'unknown'}.").strip(),
                        host=origin, source="burp-importer", tags=["burp", severity.casefold()]) is not None:
            added += 1
    return {"discovery_notes_added": added}


def _rate_burp(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    # Burp's own words: High, Medium, Low, Information, False positive.
    names = [_text(issue.findtext("severity")) or "unknown" for issue in parse_xml(path).iter("issue")]
    return severity_rating([name for name in names if name.casefold() != "false positive"], "Burp issue", "in the import")


def import_openapi(context: PublishContext, path: Path, asset_id: str) -> dict[str, int]:
    """OpenAPI routes as paths on the chosen asset."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    routes = [(route, method, detail) for route, methods in (raw.get("paths") or {}).items() if isinstance(methods, dict)
              for method, detail in methods.items()
              if method.casefold() in {"get", "post", "put", "patch", "delete", "head", "options"}]
    asset = context.asset_by_id(asset_id)
    if asset is None:
        context.refuse(len(routes))
        return {"endpoints_added": 0}
    added = 0
    for route, method, detail in routes:
        summary = detail.get("summary", "") if isinstance(detail, dict) else ""
        if context.endpoint(asset, str(route), method=method.upper(),
                            notes=f"Imported from OpenAPI spec. {summary}".strip()) is not None:
            added += 1
    return {"endpoints_added": added}


def import_graphql(context: PublishContext, path: Path, asset_id: str) -> dict[str, int]:
    """The GraphQL operation types a schema declares, as paths on the chosen asset, and one note anchored there."""
    text = path.read_text(encoding="utf-8")
    operations = [name for name in ("Query", "Mutation", "Subscription") if f"type {name}" in text]
    asset = context.asset_by_id(asset_id)
    if asset is None:
        context.refuse(len(operations) + 1)
        return {"endpoints_added": 0, "discovery_notes_added": 0}
    endpoints = sum(context.endpoint(asset, f"/graphql#{name.lower()}", method="POST",
                                     notes=f"Imported GraphQL {name} surface from schema artifact.") is not None
                    for name in operations)
    note = context.note("GraphQL schema imported", "Imported a GraphQL schema; review resolvers and role checks.",
                        host=asset.address, source="graphql-analyzer", tags=["graphql", "api"])
    return {"endpoints_added": endpoints, "discovery_notes_added": int(note is not None)}


def import_nessus(context: PublishContext, path: Path) -> dict[str, int]:
    """Nessus report items, each anchored at the ReportHost it sits under."""
    added = 0
    for report_host in parse_xml(path).iter("ReportHost"):
        host = report_host.get("name", "")
        for item in report_host.iter("ReportItem"):
            name = item.get("pluginName") or item.get("pluginID") or "Nessus finding"
            severity = item.get("severity", "unknown")
            detail = item.findtext("description") or item.findtext("synopsis") or "Imported Nessus report item."
            if context.note(f"Nessus {name}", f"{detail} Host: {host or 'not parsed'} Severity: {severity}.",
                            host=host, source="nessus-importer", tags=["nessus", str(severity)]) is not None:
                added += 1
    return {"discovery_notes_added": added}


# Nessus rates each report item 0 (informational) to 4 (critical).
NESSUS_SEVERITIES = {"0": "informational", "1": "low", "2": "medium", "3": "high", "4": "critical"}


def _rate_nessus(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    names = [NESSUS_SEVERITIES.get(item.get("severity", ""), "unknown") for item in parse_xml(path).iter("ReportItem")]
    return severity_rating(names, "Nessus item", "in the import")


def import_openvas(context: PublishContext, path: Path) -> dict[str, int]:
    """OpenVAS results, each anchored at its result's host."""
    added = 0
    for result in parse_xml(path).iter("result"):
        element = result.find("host")
        host = _text(element.text if element is not None else "")
        threat = result.findtext("threat") or "unknown"
        description = result.findtext("description") or "Imported OpenVAS result."
        if context.note(f"OpenVAS {result.findtext('name') or 'OpenVAS result'}",
                        f"{description} Host: {host or 'not parsed'}. Threat: {threat}.",
                        host=host, source="openvas-importer", tags=["openvas", threat]) is not None:
            added += 1
    return {"discovery_notes_added": added}


# OpenVAS threat levels; Log and Debug are informational, Alarm the highest.
OPENVAS_THREATS = {"alarm": "critical", "high": "high", "medium": "medium", "low": "low", "log": "informational",
                   "debug": "informational"}


def _rate_openvas(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    threats = [(result.findtext("threat") or "unknown").strip().casefold() for result in parse_xml(path).iter("result")]
    names = [OPENVAS_THREATS.get(threat, "unknown") for threat in threats if threat != "false positive"]
    return severity_rating(names, "OpenVAS result", "in the import")


def _zeek_rows(path: Path) -> list[tuple[str, dict[str, Any]]]:
    """Each record line with its fields, from a TSV log (named by its #fields header) or a JSON log."""
    rows: list[tuple[str, dict[str, Any]]] = []
    fields: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        if not line or line.startswith("#"):
            continue
        try:
            record = json.loads(line) if line.lstrip().startswith("{") else None
        except ValueError:
            record = None
        rows.append((line, record if isinstance(record, dict) else dict(zip(fields, line.split("\t")))))
    return rows


def import_zeek(context: PublishContext, path: Path) -> dict[str, int]:
    """The first 50 Zeek records, each anchored at its responder (else originator) address."""
    added = 0
    for line, record in _zeek_rows(path)[:50]:
        host = str(record.get("id.resp_h") or record.get("id.orig_h") or "")
        if context.note("Zeek telemetry observation", line[:1000], host=host, source="zeek-importer",
                        tags=["zeek", "telemetry"]) is not None:
            added += 1
    return {"discovery_notes_added": added}


def import_suricata(context: PublishContext, path: Path) -> dict[str, int]:
    """Suricata EVE events, each anchored at its destination (else source) address."""
    added = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        event_type = item.get("event_type", "event")
        signature = (item.get("alert") or {}).get("signature", event_type)
        host = str(item.get("dest_ip") or item.get("src_ip") or "")
        if context.note(f"Suricata {signature}", json.dumps(item, sort_keys=True)[:1500], host=host,
                        source="suricata-importer", tags=["suricata", event_type]) is not None:
            added += 1
    return {"discovery_notes_added": added}


def _rate_suricata(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    """amber for any alert event, which is worth reading; other EVE events are telemetry and not rated."""
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    alerts = sum(isinstance(item, dict) and item.get("event_type") == "alert" for item in events)
    if alerts:
        return outcome("amber", f"{counted(alerts, 'Suricata alert')} among {counted(len(events), 'event')} in the import.")
    return outcome("grey", f"{counted(len(events), 'Suricata event')} in the import, none an alert; telemetry is not rated.")


def import_sigma(context: PublishContext, path: Path) -> dict[str, Any]:
    """A Sigma rule names no host, so it is recorded in the run's result and evidence, not in the inventory."""
    title = "Sigma detection opportunity"
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("title:"):
            title = line.split(":", 1)[1].strip() or title
            break
    return {"rule_title": title, "discovery_notes_added": 0}


def _rate_sigma(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    return outcome("grey", f"Sigma rule {summary['rule_title']} recorded; a detection rule is not rated.")


def prowler_rating(records: list[Any], place: str) -> dict[str, str]:
    """amber for any failing check; rated on what Prowler reported, whether or not publication kept each note."""
    failing = sum(prowler_is_fail(prowler_fields(item)["status"]) for item in prowler_records(records))
    if not records:
        return outcome("grey", f"Prowler reported no check result {place}.")
    if failing:
        return outcome("amber", f"{counted(failing, 'failing Prowler check')} of {len(records)} {place}.")
    return outcome("green", f"All {len(records)} Prowler checks passed {place}.")


def _rate_prowler(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    records = json.loads(path.read_text(encoding="utf-8"))
    return prowler_rating(records if isinstance(records, list) else [], "in the import")


def _rate_bloodhound(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    return outcome("grey", f"BloodHound data imported: {imported(summary, context.refused)}; graph data is not rated.")


def publish_prowler(context: PublishContext, path: Path) -> dict[str, int]:
    """Failing Prowler checks (native or OCSF JSON), passing ones too when the import asks, each anchored at the AWS
    account its record names."""
    include_passing = context.options.get("include_passing") == "yes"
    added = skipped_passing = 0
    for record in prowler_records(json.loads(path.read_text(encoding="utf-8"))):
        fields = prowler_fields(record)
        if not include_passing and not prowler_is_fail(fields["status"]):
            skipped_passing += 1
            continue
        cloud = record.get("cloud") if isinstance(record.get("cloud"), dict) else {}
        account = cloud.get("account") if isinstance(cloud.get("account"), dict) else {}
        try:
            anchor = scope.make_target(TargetKind.AWS, str(account.get("uid") or record.get("AccountId") or ""))
        except ValueError:
            context.refuse()
            continue
        location = " ".join(part for part in (fields["service"], fields["region"], fields["resource"]) if part)
        if context.note(f"Prowler {fields['title']}",
                        (f"{fields['extended']} Status: {fields['status']}. Severity: {fields['severity']}. "
                         f"Resource: {location or 'not parsed'}.").strip(),
                        host=anchor, source="prowler-importer",
                        tags=["prowler", "cloud", fields["severity"].casefold()]) is not None:
            added += 1
    return {"discovery_notes_added": added, **({"skipped_passing": skipped_passing} if skipped_passing else {})}


def publish_bloodhound(context: PublishContext, path: Path, domain: Target | None = None) -> dict[str, int]:
    """The relationships of a BloodHound JSON file, anchored at the domain it was collected from when that is known."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    added = 0
    for index, item in enumerate((raw.get("relationships") if isinstance(raw, dict) else None) or [], start=1):
        source = str(item.get("source") or item.get("start") or "")
        target = str(item.get("target") or item.get("end") or "")
        if source and target and context.relationship(
                source, target, str(item.get("relationship_type") or item.get("type") or "ad-relationship"),
                f"Imported from BloodHound artifact {path.stem} relationship {index}.", host=domain) is not None:
            added += 1
    return {"relationships_added": added}



ADAPTERS = (
    import_adapter("nuclei", import_nuclei, ".jsonl", rate=rate_nuclei_import),
    import_adapter("ffuf", import_ffuf, ".json", rate=rate_ffuf_import, requires_asset=True),
    import_adapter("burp-suite", import_burp, ".xml", rate=_rate_burp),
    import_adapter("openapi-parser", import_openapi, ".json", rate=not_rated("OpenAPI document"), requires_asset=True),
    import_adapter("graphql-analyzer", import_graphql, ".graphql", rate=not_rated("GraphQL schema"),
                   requires_asset=True),
    import_adapter("nessus-importer", import_nessus, ".xml", rate=_rate_nessus),
    import_adapter("openvas-importer", import_openvas, ".xml", rate=_rate_openvas),
    import_adapter("bloodhound", publish_bloodhound, ".json", rate=_rate_bloodhound),
    import_adapter("bloodhound-ce-importer", publish_bloodhound, ".json", rate=_rate_bloodhound),
    import_adapter("prowler", publish_prowler, ".json", rate=_rate_prowler,
                   options=(Field("include_passing", FieldKind.CHOICE, "Also import passing checks", required=False,
                                  default="no", choices=("no", "yes")),)),
    import_adapter("zeek-importer", import_zeek, ".log", rate=not_rated("Zeek log")),
    import_adapter("suricata-importer", import_suricata, ".jsonl", rate=_rate_suricata),
    import_adapter("sigma-mapper", import_sigma, ".yml", rate=_rate_sigma),
)

# The short kinds the CLI's import-<kind> commands and the chat's /import-file name, and the tool each imports with.
IMPORT_KINDS = {
    "nmap": "nmap", "nuclei": "nuclei", "ffuf": "ffuf", "openapi": "openapi-parser", "graphql": "graphql-analyzer",
    "nessus": "nessus-importer", "openvas": "openvas-importer", "zeek": "zeek-importer",
    "suricata": "suricata-importer", "bloodhound": "bloodhound-ce-importer", "sigma": "sigma-mapper",
    "burp": "burp-suite", "prowler": "prowler",
}
