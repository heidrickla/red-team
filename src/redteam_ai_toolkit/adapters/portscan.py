"""Naabu: a bounded TCP-connect port discovery run against scoped addresses."""
from __future__ import annotations

import json
from typing import Any

from redteam_ai_toolkit import noise
from redteam_ai_toolkit import scope
from redteam_ai_toolkit.adapters.base import Adapter, Field, FieldKind, PublishContext, counted, outcome
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.inventory import Service
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="naabu",
        category=ToolCategory.NETWORK,
        risk=ToolRisk.NOISY,
        summary="Connect-scans chosen or top TCP ports across an in-scope IP or range of up to 64 addresses at 100 probes a second.",
        command_templates=["naabu -host <target> -rate 100 -o <output.txt>"],
        prerequisites=["In-scope host or narrow lab range", "Approved rate limit"],
        evidence_outputs=["Open ports", "Scan parameters", "Output file"],
        safety_notes=["Keep rates conservative unless the lab range owner approves higher volume."],
        actions=("run",),
    ),
)
NAABU = Binary("naabu", ("-version",), r"Current Version: 2\.7\.0")
OUTPUT = "naabu.json"
TOP_PORTS = ("100", "1000")
RATE = "100"
TIMEOUT_MS = "1000"
# 64 addresses x 1000 ports at 100 probes a second is about 11 minutes; the step timeout allows for that.
STEP_TIMEOUT = 900


def _processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    ports = ("-top-ports", options["top_ports"]) if "top_ports" in options else ("-port", ",".join(map(str, options["ports"])))
    # Connect scan needs no raw sockets. No discovery, CDN, reverse-PTR or resolver flags, so no name is ever looked up;
    # -duc stops the update check and -no-stdin stops it reading targets from the console.
    args = ("-host", options["target"], *ports, "-scan-type", "c", "-rate", RATE, "-c", "10", "-retries", "1",
            "-timeout", TIMEOUT_MS, "-json", "-o", OUTPUT, "-silent", "-no-color", "-duc", "-no-stdin")
    args = noise.tune("naabu", args)
    return (ProcessSpec(args, binary=NAABU, outputs=(Output(OUTPUT),), timeout=STEP_TIMEOUT),)


def _pairs(path, targets) -> tuple[list[tuple[str, int]], int]:
    """Distinct open (ip, port) pairs inside the run's targets, and how many reported pairs were outside them."""
    found: dict[tuple[str, int], None] = {}
    outside = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            record = json.loads(line)
            address = str(record.get("ip") or record.get("host") or "")
            port = int(record["port"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if not 1 <= port <= 65535:
            continue
        if not scope.address_matches(address, targets):
            outside += 1
            continue
        found[(str(scope.parse_ip(address)), port)] = None
    return sorted(found, key=lambda pair: (scope.parse_ip(pair[0]).version, int(scope.parse_ip(pair[0])), pair[1])), outside


def _parse(context: PublishContext) -> dict[str, Any]:
    pairs, outside = _pairs(context.run_dir / OUTPUT, context.targets)
    added = 0
    for address, port in pairs:
        asset = context.asset_for(address, tags=["naabu"])
        if asset is None:
            context.refuse()
            continue
        if any(service.port == port and service.protocol == "tcp" for service in asset.services):
            continue
        asset.services.append(Service("unknown", "tcp", port, notes="Open port found by naabu connect scan."))
        added += 1
    hosts = len({address for address, _ in pairs})
    target = context.options["target"]
    rating = (outcome("amber", f"{counted(len(pairs), 'open TCP port')} on {counted(hosts, 'host')} in {target}.") if pairs
              else outcome("green", f"No open TCP port found in {target}."))
    return {"target": target, "open_ports": len(pairs), "hosts": hosts, "services_added": added,
            "ignored_outside_targets": outside, "summary": f"{len(pairs)} open ports on {hosts} hosts", "outcome": rating}


ADAPTERS = (
    Adapter("naabu", "run",
            fields=(Field("target", FieldKind.CIDR, "Target IP or CIDR", maximum=64),
                    Field("ports", FieldKind.PORTS, "TCP ports", required=False, default="22,80,443", maximum=64),
                    Field("top_ports", FieldKind.CHOICE, "Top ports instead of the list", required=False, choices=TOP_PORTS)),
            network=True, processes=_processes, binaries=(NAABU,), parse=_parse),
)
