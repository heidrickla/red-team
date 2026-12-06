"""Nmap: a bounded TCP-connect scan of one IP, a light service scan of a range, and import of saved XML."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from redteam_ai_toolkit import noise
from redteam_ai_toolkit import scope
from redteam_ai_toolkit.adapters.base import (Adapter, Field, FieldKind, PublishContext, Task, counted, import_adapter,
                                              outcome, parse_xml)
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.inventory import Service
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="nmap",
        category=ToolCategory.NETWORK,
        risk=ToolRisk.NOISY,
        summary="Connect-scans up to 32 chosen TCP ports on one in-scope IP and records the open ones.",
        command_templates=["nmap -sV <target>"],
        prerequisites=["Written authorization for target asset", "Rate/noise expectations"],
        evidence_outputs=["Open ports", "Service banners", "Scan timing"],
        safety_notes=["Avoid broad ranges unless explicitly scoped."],
        actions=("run", "import"),
    ),
    ToolDefinition(
        name="nmap-services",
        category=ToolCategory.NETWORK,
        risk=ToolRisk.NOISY,
        summary="Connect-scans chosen TCP ports across an in-scope range of up to 256 addresses with light version probes.",
        command_templates=["nmap -sT -sV --version-intensity 2 -T3 -p <ports> <range>"],
        prerequisites=["Written authorization for every address in the range", "Rate/noise expectations"],
        evidence_outputs=["Hosts up", "Open ports", "Service names and versions"],
        safety_notes=["No scripts, OS detection or raw packets; version intensity 3 or less and timing T3 or slower.",
                      "Split a range around any address that must not be touched; a range that overlaps the block list "
                      "is refused."],
        actions=("run",),
    ),
)
NMAP = Binary("nmap", ("--version",), r"Nmap version \d")


def _processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    target = job["options"]["target"]
    # Connect scan only: no scripts, version probes or raw packets; rate, retries and runtime bounded.
    args = (*(("-6",) if ":" in target else ()), "-sT", "-Pn", "-n", "--max-retries", "1", "--max-rate", "20",
            "--host-timeout", "60s", "-p", ",".join(map(str, job["options"]["ports"])), "-oX", "nmap.xml", target)
    return (ProcessSpec(args, binary=NMAP, outputs=(Output("nmap.xml"),), timeout=65),)


# Unprivileged discovery is a TCP connect to these ports; a refused connect also shows the host is up.
DISCOVERY_PORTS = "22,53,80,443,445,554,1883,3389,5000,8008,8080,8123,8443,9100,62078"
# Version probes at intensity 3 or less; timing T2 or T3, never faster.
INTENSITIES = range(0, 4)
TIMINGS = ("2", "3")


def _services_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    target = options["target"]
    # Connect scan with light version probes: no scripts (-sC/--script), no OS detection, no raw packets.
    args = (*(("-6",) if ":" in target else ()), "-sT", "-sV", "--version-intensity", str(options["intensity"]),
            f"-T{options['timing']}", "-n", "--max-retries", "1", "--host-timeout", "15m", f"-PS{DISCOVERY_PORTS}",
            "-p", ",".join(map(str, options["ports"])), "-oX", "nmap.xml", target)
    args = noise.tune("nmap", args)
    return (ProcessSpec(args, binary=NMAP, outputs=(Output("nmap.xml"),), timeout=3600),)


def _hosts(path: Path) -> list[tuple[str, list[Any]]]:
    """Each reported host's address (never its MAC) and open port elements."""
    hosts = []
    for host in parse_xml(path).findall("host"):
        address = next((item.get("addr", "") for item in host.findall("address") if item.get("addrtype") != "mac"), "")
        ports = [port for port in host.findall("./ports/port")
                 if port.find("state") is None or port.find("state").get("state") == "open"]
        hosts.append((address, ports))
    return hosts


def publish_nmap_xml(context: PublishContext, path: Path) -> dict[str, int]:
    """Each reported host's open ports, on the asset at the address nmap scanned; a host outside the bounds is refused."""
    surface = context.engagement.attack_surface
    assets_added = services_added = 0
    for address, ports in _hosts(path):
        known = len(surface.assets)
        asset = context.asset_for(address, tags=["nmap-import"])
        if asset is None:
            context.refuse(len(ports))
            continue
        assets_added += len(surface.assets) - known
        for port in ports:
            service = port.find("service")
            asset.services.append(Service(
                name=service.get("name", "unknown") if service is not None else "unknown",
                protocol=port.get("protocol", ""), port=int(port.get("portid", "0")),
                product=service.get("product", "") if service is not None else "", notes="Imported from Nmap XML."))
            services_added += 1
    return {"assets_added": assets_added, "services_added": services_added}


def _rate_import(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    """Rated on the open ports the export reports, on every host in it."""
    reported = _hosts(path)
    opened = sum(len(ports) for _, ports in reported)
    if not reported:
        return outcome("grey", "Nmap reported no host in the import.")
    if opened:
        return outcome("amber", f"{counted(opened, 'open TCP port')} on {counted(len(reported), 'host')} in the import.")
    return outcome("green", f"No open TCP port on {counted(len(reported), 'host')} in the import.")


def _parse(context: PublishContext) -> dict[str, Any]:
    path = context.run_dir / "nmap.xml"
    summary = publish_nmap_xml(context, path)
    target, scanned = context.options["target"], len(context.options["ports"])
    reported = _hosts(path)
    # Rated on what nmap saw at the target, whether or not publication kept it.
    opened = sum(len(ports) for address, ports in reported if scope.host_of(address) == target)
    if not reported:
        rating = outcome("grey", f"Nmap reported no host for {target}.")
    elif opened:
        rating = outcome("amber", f"{counted(opened, 'open TCP port')} of {scanned} scanned on {target}.")
    else:
        rating = outcome("green", f"No open TCP port among the {scanned} scanned on {target}.")
    return {"target": target, "import_summary": summary, "outcome": rating}


def _services_parse(context: PublishContext) -> dict[str, Any]:
    path = context.run_dir / "nmap.xml"
    summary = publish_nmap_xml(context, path)
    target = context.options["target"]
    reported = [(address, ports) for address, ports in _hosts(path) if context.admits(address)]
    opened = sum(len(ports) for _, ports in reported)
    if not reported:
        rating = outcome("green", f"No host in {target} answered discovery.")
    elif opened:
        rating = outcome("amber", f"{counted(opened, 'open TCP port')} on {counted(len(reported), 'host')} in {target}.")
    else:
        rating = outcome("green", f"{counted(len(reported), 'host')} up in {target}, no open TCP port scanned.")
    return {"target": target, "hosts_up": len(reported), "open_ports": opened, "import_summary": summary,
            "outcome": rating}


ADAPTERS = (
    Adapter("nmap", "run", fields=(Field("target", FieldKind.IP, "Target IP"),
                                   Field("ports", FieldKind.PORTS, "TCP ports", required=False, default="22,80,443", maximum=32)),
            network=True, processes=_processes, binaries=(NMAP,), parse=_parse),
    Adapter("nmap-services", "run",
            fields=(Field("target", FieldKind.CIDR, "Target IP or range", maximum=256),
                    Field("ports", FieldKind.PORTS, "TCP ports", maximum=256),
                    Field("intensity", FieldKind.INT, "Version intensity", required=False, default="2",
                          minimum=INTENSITIES.start, maximum=INTENSITIES.stop - 1),
                    Field("timing", FieldKind.CHOICE, "Timing template", required=False, default="3", choices=TIMINGS)),
            network=True, processes=_services_processes, binaries=(NMAP,), parse=_services_parse),
    import_adapter("nmap", publish_nmap_xml, ".xml", rate=_rate_import,
                   task=Task("import", "Review a scanner export", "Analyze an existing local output file; does not launch a scanner.")),
)
