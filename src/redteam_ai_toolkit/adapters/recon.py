"""Subfinder: passive subdomain enumeration of one scoped domain."""
from __future__ import annotations

import json
from typing import Any

from redteam_ai_toolkit import noise
from redteam_ai_toolkit.adapters.base import Adapter, Field, FieldKind, PublishContext, counted, outcome
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.scope import Target, TargetKind, normalize_domain
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="subfinder",
        category=ToolCategory.RECON,
        risk=ToolRisk.PASSIVE,
        summary="Asks passive sources for hostnames under one in-scope domain and adds them to the inventory without resolving any.",
        command_templates=["subfinder -d <domain> -o <output-file>"],
        prerequisites=["Authorized, owned domain in scope"],
        evidence_outputs=["Discovered subdomains", "Source attribution"],
        safety_notes=["Confirm every discovered host is in scope before any active testing."],
        actions=("run",),
    ),
)
# The banner is "[INF] Current Version: v2.17.0"; the pin lives in packaging/node/tools/subfinder.toml.
SUBFINDER = Binary("subfinder", ("-version",), r"(?i)current version:?\s*v?2\.17\.0")
# The default passive set of the pinned release; choosing one narrows a run to it, leaving it empty keeps them all.
SOURCES = (
    "alienvault", "anubis", "bevigil", "bufferover", "c99", "censys", "certspotter", "chaos", "chinaz", "crtname",
    "crtsh", "digitorus", "dnsdumpster", "dnsrepo", "domainsproject", "driftnet", "fofa", "fullhunt", "hackertarget",
    "intelx", "leakix", "onyphe", "profundis", "pugrecon", "quake", "redhuntlabs", "robtex", "rsecloud", "scanmalware",
    "securitytrails", "shodan", "shodanct", "submd", "subdomaincenter", "urlscan", "virustotal", "whoisxmlapi", "windvane",
)
OUTPUT = "subfinder.json"
MAX_HOSTS = 500


def _processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    # Passive only: no -active/-nW resolution, no -pc (provider keys stay in the node user's own config), no -all.
    # -duc stops the update check; -cs attributes each host to its sources; time and rate are bounded.
    args = ("-d", options["domain"], "-silent", "-no-color", "-duc", "-json", "-cs", "-o", OUTPUT,
            "-timeout", "30", "-max-time", "5", "-rate-limit", "10",
            *(("-s", options["sources"]) if options.get("sources") else ()))
    args = noise.tune("subfinder", args)
    return (ProcessSpec(args, binary=SUBFINDER, outputs=(Output(OUTPUT),), timeout=330),)


def _read(path: Any, domain: str) -> tuple[dict[str, set[str]], int]:
    """Hostnames under the domain mapped to their reporting sources; and how many lines were set aside."""
    found: dict[str, set[str]] = {}
    skipped = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            raw = item["host"]
            host = normalize_domain(raw) if isinstance(raw, str) else ""
            if not host or not (host == domain or host.endswith("." + domain)):
                raise ValueError(host)
            reported = item.get("sources") or [item.get("source")]
            names = {name.strip().lower() for name in reported if isinstance(name, str) and name.strip()}
        except (ValueError, KeyError, TypeError, AttributeError):
            skipped += 1
            continue
        found.setdefault(host, set()).update(names)
    return found, skipped


def _parse(context: PublishContext) -> dict[str, Any]:
    domain = context.options["domain"]
    found, skipped = _read(context.run_dir / OUTPUT, domain)
    surface = context.engagement.attack_surface
    known = {asset.address for asset in surface.assets}
    added = 0
    for host in sorted(found)[:MAX_HOSTS]:
        if host in known:
            continue
        sources = sorted(found[host])
        if context.asset_for(host, name=host, tags=["subfinder", *sources],
                             notes=f"Reported by {', '.join(sources) or 'an unnamed source'}; not resolved.") is not None:
            added += 1
    by_source: dict[str, int] = {}
    for sources in found.values():
        for name in sources:
            by_source[name] = by_source.get(name, 0) + 1
    rating = (outcome("amber", f"{counted(len(found), 'hostname')} reported under {domain}, none resolved.") if found
              else outcome("green", f"No hostname reported under {domain}."))
    summary = {"domain": domain, "hostnames": len(found), "assets_added": added, "lines_set_aside": skipped,
               "by_source": dict(sorted(by_source.items())), "truncated": len(found) > MAX_HOSTS, "outcome": rating}
    context.note(f"Subfinder passive results for {domain}",
                 f"{len(found)} hostnames reported; {added} added to the inventory without resolution.",
                 host=Target(TargetKind.DOMAIN, domain), source="subfinder", tags=["subfinder"])
    return summary


ADAPTERS = (
    Adapter("subfinder", "run",
            fields=(Field("domain", FieldKind.DOMAIN, "Domain"),
                    Field("sources", FieldKind.CHOICE, "Passive source (all defaults when empty)", required=False, choices=SOURCES)),
            network=True, processes=_processes, binaries=(SUBFINDER,), parse=_parse, followups=False),
)
