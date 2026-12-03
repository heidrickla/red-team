from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryConfidence, DiscoveryNote, Endpoint, Relationship, Service
from redteam_ai_toolkit.models import Engagement


def _parse_xml(path: Path) -> ET.Element:
    """Parse a scanner export, refusing entity declarations (Burp's ELEMENT and ATTLIST subset stays accepted)."""
    text = path.read_text(encoding="utf-8")
    if "<!ENTITY" in text:
        raise ValueError(f"{path.name}: XML with entity declarations is not imported.")
    return ET.fromstring(text)


def import_nmap_xml(engagement: Engagement, path: Path) -> dict[str, int]:
    root = _parse_xml(path)
    assets_added = 0
    services_added = 0
    known_addresses = {asset.address: asset for asset in engagement.attack_surface.assets}
    for host in root.findall("host"):
        address_el = host.find("address")
        if address_el is None:
            continue
        address = address_el.attrib.get("addr", "")
        if not address:
            continue
        asset = known_addresses.get(address)
        if asset is None:
            asset = Asset(
                id=engagement.attack_surface.next_asset_id(),
                name=f"Host {address}",
                asset_type=AssetType.HOST,
                address=address,
                tags=["nmap-import"],
            )
            engagement.attack_surface.assets.append(asset)
            known_addresses[address] = asset
            assets_added += 1
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is not None and state.attrib.get("state") != "open":
                continue
            service_el = port.find("service")
            service_name = service_el.attrib.get("name", "unknown") if service_el is not None else "unknown"
            product = service_el.attrib.get("product", "") if service_el is not None else ""
            asset.services.append(
                Service(
                    name=service_name,
                    protocol=port.attrib.get("protocol", ""),
                    port=int(port.attrib.get("portid", "0")),
                    product=product,
                    notes="Imported from Nmap XML.",
                )
            )
            services_added += 1
    return {"assets_added": assets_added, "services_added": services_added}


def import_nuclei_jsonl(engagement: Engagement, path: Path) -> dict[str, int]:
    notes_added = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        template = item.get("template-id") or item.get("templateID") or "nuclei-match"
        matched_at = item.get("matched-at") or item.get("matched") or item.get("host", "")
        severity = item.get("info", {}).get("severity", "unknown")
        note = DiscoveryNote(
            id=engagement.attack_surface.next_discovery_id(),
            title=f"Nuclei {template}",
            detail=f"Matched {template} at {matched_at} with severity {severity}.",
            source="nuclei",
            confidence=DiscoveryConfidence.MEDIUM,
            tags=["nuclei", str(severity)],
        )
        engagement.attack_surface.discovery_notes.append(note)
        notes_added += 1
    return {"discovery_notes_added": notes_added}


def import_ffuf_json(engagement: Engagement, path: Path, asset_id: str) -> dict[str, int]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    asset = engagement.attack_surface.find_asset(asset_id)
    endpoints_added = 0
    for result in raw.get("results", []):
        url = result.get("url", "")
        path_part = "/" + url.split("/", 3)[3] if "://" in url and len(url.split("/", 3)) > 3 else url
        asset.endpoints.append(
            Endpoint(
                path=path_part,
                method="GET",
                auth_required=True,
                notes=f"Imported from FFUF with status {result.get('status', 'unknown')}.",
            )
        )
        endpoints_added += 1
    return {"endpoints_added": endpoints_added}


def import_openapi_spec(engagement: Engagement, path: Path, asset_id: str) -> dict[str, int]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    asset = engagement.attack_surface.find_asset(asset_id)
    endpoints_added = 0
    for route, methods in raw.get("paths", {}).items():
        if not isinstance(methods, dict):
            continue
        for method, detail in methods.items():
            if method.casefold() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            summary = detail.get("summary", "") if isinstance(detail, dict) else ""
            asset.endpoints.append(
                Endpoint(
                    path=route,
                    method=method.upper(),
                    auth_required=True,
                    notes=f"Imported from OpenAPI spec. {summary}".strip(),
                )
            )
            endpoints_added += 1
    return {"endpoints_added": endpoints_added}


def import_graphql_schema(engagement: Engagement, path: Path, asset_id: str) -> dict[str, int]:
    text = path.read_text(encoding="utf-8")
    asset = engagement.attack_surface.find_asset(asset_id)
    endpoints = 0
    for operation_type in ("Query", "Mutation", "Subscription"):
        marker = f"type {operation_type}"
        if marker in text:
            asset.endpoints.append(
                Endpoint(
                    path=f"/graphql#{operation_type.lower()}",
                    method="POST",
                    auth_required=True,
                    notes=f"Imported GraphQL {operation_type} surface from schema artifact.",
                )
            )
            endpoints += 1
    note = DiscoveryNote(
        id=engagement.attack_surface.next_discovery_id(),
        title="GraphQL schema imported",
        detail=f"Imported GraphQL schema artifact {path.name}; review resolvers and role checks.",
        source="graphql-analyzer",
        confidence=DiscoveryConfidence.MEDIUM,
        tags=["graphql", "api"],
    )
    engagement.attack_surface.discovery_notes.append(note)
    return {"endpoints_added": endpoints, "discovery_notes_added": 1}


def import_nessus_report(engagement: Engagement, path: Path) -> dict[str, int]:
    root = _parse_xml(path)
    notes_added = 0
    for item in root.findall(".//ReportItem"):
        plugin_name = item.attrib.get("pluginName") or item.attrib.get("pluginID") or "Nessus finding"
        severity = item.attrib.get("severity", "unknown")
        host = ""
        parent = item
        while parent is not None:
            parent = None
            break
        detail = item.findtext("description") or item.findtext("synopsis") or "Imported Nessus report item."
        engagement.attack_surface.discovery_notes.append(
            DiscoveryNote(
                id=engagement.attack_surface.next_discovery_id(),
                title=f"Nessus {plugin_name}",
                detail=f"{detail} Host: {host or 'not parsed'} Severity: {severity}.",
                source="nessus-importer",
                confidence=DiscoveryConfidence.MEDIUM,
                tags=["nessus", str(severity)],
            )
        )
        notes_added += 1
    return {"discovery_notes_added": notes_added}


def import_openvas_report(engagement: Engagement, path: Path) -> dict[str, int]:
    root = _parse_xml(path)
    notes_added = 0
    for result in root.findall(".//result"):
        name = result.findtext("name") or "OpenVAS result"
        threat = result.findtext("threat") or "unknown"
        host = result.findtext("host") or "not parsed"
        description = result.findtext("description") or "Imported OpenVAS result."
        engagement.attack_surface.discovery_notes.append(
            DiscoveryNote(
                id=engagement.attack_surface.next_discovery_id(),
                title=f"OpenVAS {name}",
                detail=f"{description} Host: {host}. Threat: {threat}.",
                source="openvas-importer",
                confidence=DiscoveryConfidence.MEDIUM,
                tags=["openvas", threat],
            )
        )
        notes_added += 1
    return {"discovery_notes_added": notes_added}


def import_zeek_log(engagement: Engagement, path: Path) -> dict[str, int]:
    notes_added = 0
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    for line in lines[:50]:
        engagement.attack_surface.discovery_notes.append(
            DiscoveryNote(
                id=engagement.attack_surface.next_discovery_id(),
                title="Zeek telemetry observation",
                detail=line[:1000],
                source="zeek-importer",
                confidence=DiscoveryConfidence.MEDIUM,
                tags=["zeek", "telemetry"],
            )
        )
        notes_added += 1
    return {"discovery_notes_added": notes_added}


def import_suricata_eve(engagement: Engagement, path: Path) -> dict[str, int]:
    notes_added = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        event_type = item.get("event_type", "event")
        alert = item.get("alert", {})
        signature = alert.get("signature", event_type)
        engagement.attack_surface.discovery_notes.append(
            DiscoveryNote(
                id=engagement.attack_surface.next_discovery_id(),
                title=f"Suricata {signature}",
                detail=json.dumps(item, sort_keys=True)[:1500],
                source="suricata-importer",
                confidence=DiscoveryConfidence.MEDIUM,
                tags=["suricata", event_type],
            )
        )
        notes_added += 1
    return {"discovery_notes_added": notes_added}


def import_bloodhound_json(engagement: Engagement, path: Path) -> dict[str, int]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    relationships_added = 0
    relationships = raw.get("relationships") if isinstance(raw, dict) else None
    for index, relationship in enumerate(relationships or [], start=1):
        source = str(relationship.get("source") or relationship.get("start") or "")
        target = str(relationship.get("target") or relationship.get("end") or "")
        rel_type = str(relationship.get("relationship_type") or relationship.get("type") or "ad-relationship")
        if not source or not target:
            continue
        engagement.attack_surface.relationships.append(
            Relationship(
                source=source,
                target=target,
                relationship_type=rel_type,
                notes=f"Imported from BloodHound artifact {path.name} relationship {index}.",
            )
        )
        relationships_added += 1
    return {"relationships_added": relationships_added}


def _clean_text(value: str | None, limit: int = 800) -> str:
    if not value:
        return ""
    collapsed = " ".join(value.split())
    return collapsed[:limit]


def import_burp_xml(engagement: Engagement, path: Path) -> dict[str, int]:
    """Import Burp Suite issue XML (``<issues><issue>...``) as discovery notes."""

    root = _parse_xml(path)
    notes_added = 0
    for issue in root.iter("issue"):
        name = _clean_text(issue.findtext("name")) or "Burp issue"
        severity = _clean_text(issue.findtext("severity")) or "unknown"
        confidence = _clean_text(issue.findtext("confidence")) or "unknown"
        host = _clean_text(issue.findtext("host")) or "not parsed"
        location = _clean_text(issue.findtext("location")) or _clean_text(issue.findtext("path"))
        detail = _clean_text(issue.findtext("issueDetail")) or _clean_text(issue.findtext("issueBackground"))
        engagement.attack_surface.discovery_notes.append(
            DiscoveryNote(
                id=engagement.attack_surface.next_discovery_id(),
                title=f"Burp {name}",
                detail=(
                    f"{detail} Host: {host}. Location: {location or 'not parsed'}. "
                    f"Severity: {severity}. Confidence: {confidence}."
                ).strip(),
                source="burp-importer",
                confidence=DiscoveryConfidence.MEDIUM,
                tags=["burp", severity.casefold()],
            )
        )
        notes_added += 1
    return {"discovery_notes_added": notes_added}


def prowler_records(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        for key in ("findings", "results"):
            value = raw.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def prowler_fields(record: dict[str, Any]) -> dict[str, str]:
    """Normalize a Prowler record across native (v3) and OCSF (v4) shapes."""

    # Native Prowler JSON.
    status = record.get("Status") or record.get("status_code") or record.get("status")
    title = record.get("CheckTitle") or record.get("check_title")
    severity = record.get("Severity") or record.get("severity")
    service = record.get("ServiceName") or record.get("service_name")
    region = record.get("Region") or record.get("region")
    resource = record.get("ResourceId") or record.get("resource_id")
    extended = record.get("StatusExtended") or record.get("status_detail")

    # OCSF nested shapes (Prowler v4).
    finding_info = record.get("finding_info")
    if isinstance(finding_info, dict):
        title = title or finding_info.get("title")
    if severity is None:
        severity = record.get("severity_id")
    resources = record.get("resources")
    if not resource and isinstance(resources, list) and resources:
        first = resources[0]
        if isinstance(first, dict):
            resource = first.get("uid") or first.get("name")
            region = region or first.get("region")
            group = first.get("group")
            if isinstance(group, dict):
                service = service or group.get("name")

    return {
        "status": _clean_text(str(status)) if status is not None else "unknown",
        "title": _clean_text(str(title)) if title else "Prowler check",
        "severity": _clean_text(str(severity)) if severity is not None else "unknown",
        "service": _clean_text(str(service)) if service else "unknown",
        "region": _clean_text(str(region)) if region else "",
        "resource": _clean_text(str(resource)) if resource else "",
        "extended": _clean_text(str(extended)) if extended else "",
    }


def prowler_is_fail(status: str) -> bool:
    return status.casefold() in {"fail", "failed", "new"}


def import_prowler_json(
    engagement: Engagement, path: Path, include_passing: bool = False
) -> dict[str, int]:
    """Import Prowler cloud posture findings (native or OCSF JSON) as discovery notes.

    By default only failing checks are imported; pass ``include_passing`` to
    import passing checks as well.
    """

    raw = json.loads(path.read_text(encoding="utf-8"))
    notes_added = 0
    skipped_passing = 0
    for record in prowler_records(raw):
        fields = prowler_fields(record)
        if not include_passing and not prowler_is_fail(fields["status"]):
            skipped_passing += 1
            continue
        location = " ".join(part for part in (fields["service"], fields["region"], fields["resource"]) if part)
        engagement.attack_surface.discovery_notes.append(
            DiscoveryNote(
                id=engagement.attack_surface.next_discovery_id(),
                title=f"Prowler {fields['title']}",
                detail=(
                    f"{fields['extended']} Status: {fields['status']}. "
                    f"Severity: {fields['severity']}. Resource: {location or 'not parsed'}."
                ).strip(),
                source="prowler-importer",
                confidence=DiscoveryConfidence.MEDIUM,
                tags=["prowler", "cloud", fields["severity"].casefold()],
            )
        )
        notes_added += 1
    result = {"discovery_notes_added": notes_added}
    if skipped_passing:
        result["skipped_passing"] = skipped_passing
    return result


def import_sigma_rules(engagement: Engagement, path: Path) -> dict[str, int]:
    text = path.read_text(encoding="utf-8")
    title = "Sigma detection opportunity"
    for line in text.splitlines():
        if line.strip().startswith("title:"):
            title = line.split(":", 1)[1].strip() or title
            break
    engagement.attack_surface.discovery_notes.append(
        DiscoveryNote(
            id=engagement.attack_surface.next_discovery_id(),
            title=title,
            detail=f"Imported Sigma-style rule artifact {path.name}; map to telemetry and findings during reporting.",
            source="sigma-mapper",
            confidence=DiscoveryConfidence.MEDIUM,
            tags=["sigma", "detection"],
        )
    )
    return {"discovery_notes_added": 1}
