"""A recurring light sweep of an internal estate, and its comparison with the sweep before it.

A definition file names the ranges, the addresses that must never be touched, and the scan options. A sweep splits
each range around the excluded addresses, so no tool is ever given one, runs an nmap-services scan of every block,
then testssl and nuclei on each web endpoint found, all as ordinary managed runs in one engagement. The endpoints of
several devices can be checked at once, never two of one device. Each sweep keeps
a snapshot under <engagement>/sweeps/<id>/, and its report is the difference from the last completed sweep: ports
opened or closed, services that changed, and certificates that changed.

A known-state list (known.toml beside the definition, outside its identity hash) names findings already explained:
each entry matches a tool, finding ids and hosts, gives its reason, and expires. The report lists only the findings
no live entry matches, and keeps the known ones in a collapsed section under their reasons.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import threading
import tomllib
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from redteam_ai_toolkit import scope
from redteam_ai_toolkit.adapters.base import counted, parse_xml
from redteam_ai_toolkit.adapters.web import NUCLEI_MAX_SECONDS, NUCLEI_SECONDS
from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.host_checks import load_checks, report_lines
from redteam_ai_toolkit.live_tools import ACTIVE, LiveTools
from redteam_ai_toolkit.models import Engagement, EnvironmentProfile
from redteam_ai_toolkit.storage import (_lock_file, _unlock_file, atomic_json, load_engagement, save_engagement,
                                       workspace_lock)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
MAX_BLOCK = 256
MAX_PARALLEL = 8
MAX_INTENSITY = 3
TIMINGS = ("2", "3")
MEDIUM_OR_ABOVE = frozenset({"medium", "high", "critical"})
SWEEPS = "sweeps"
LOCK_FILE = ".sweep.lock"
KNOWN_FILE = "known.toml"
RECORD_SUFFIX = ".md"
# How an HTTP status line appears inside an nmap service fingerprint, which escapes the dot.
HTTP_ANSWER = '"HTTP/1\\.'


@dataclass(frozen=True)
class Range:
    name: str
    network: Network


@dataclass(frozen=True)
class Exclusion:
    network: Network
    reason: str


@dataclass(frozen=True)
class Addresses:
    """A set of addresses written as single addresses, CIDR blocks or first-last ranges, or the word "any"."""

    spans: tuple[tuple[int, int, int], ...]  # (version, first, last)
    everything: bool = False

    @classmethod
    def parse(cls, items: Any, label: str) -> Addresses:
        if not isinstance(items, list) or not items or not all(isinstance(item, str) for item in items):
            raise ValueError(f"{label} must list at least one address, CIDR block, first-last range or \"any\".")
        if "any" in items:
            if len(items) > 1:
                raise ValueError(f"{label}: \"any\" stands alone.")
            return cls((), True)
        spans = []
        for item in items:
            try:
                if "-" in item:
                    first, last = (ipaddress.ip_address(part.strip()) for part in item.split("-", 1))
                else:
                    network = ipaddress.ip_network(item.strip(), strict=True)
                    first, last = network.network_address, network.broadcast_address
            except ValueError as exc:
                raise ValueError(f"{label}: {item!r} is not an address, CIDR block or first-last range.") from exc
            if first.version != last.version or int(first) > int(last):
                raise ValueError(f"{label}: {item!r} runs backwards or mixes IPv4 and IPv6.")
            spans.append((first.version, int(first), int(last)))
        return cls(tuple(spans))

    def __contains__(self, address: object) -> bool:
        try:
            ip = ipaddress.ip_address(str(address))
        except ValueError:
            return False
        return self.everything or any(version == ip.version and first <= int(ip) <= last
                                      for version, first, last in self.spans)


def _ports(items: Any, label: str) -> tuple[int, ...]:
    if items is None:
        return ()
    if (not isinstance(items, list) or not items
            or not all(isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 for port in items)):
        raise ValueError(f"{label} must list TCP ports from 1 to 65535.")
    return tuple(sorted(set(items)))


def _keys(raw: dict[str, Any], allowed: set[str], label: str) -> None:
    """Refuse a key the format does not have, so a misspelt match term never widens or voids an entry silently."""
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"{label}: unknown key {', '.join(sorted(unknown))}.")


def _record(value: Any, label: str) -> str:
    """The name of a Markdown file that describes the device or service, such as nas.md: a bare name, never a path."""
    text = str(value or "")
    if text and (not text.endswith(RECORD_SUFFIX) or "/" in text or "\\" in text or text.startswith(".")):
        raise ValueError(f"{label}: record is a Markdown file name such as nas.md.")
    return text


@dataclass(frozen=True)
class Known:
    """A known state: the findings it matches are explained by `reason` until `expires` has passed."""

    reason: str
    record: str
    expires: date
    tool: str
    checks: tuple[str, ...]
    hosts: Addresses
    ports: tuple[int, ...] = ()

    def matches(self, finding: dict[str, Any]) -> bool:
        address, port = split_endpoint(str(finding.get("endpoint", "")))
        return (finding.get("tool") == self.tool and address in self.hosts
                and (not self.ports or port in self.ports)
                and any(fnmatchcase(str(finding.get("id", "")), pattern) for pattern in self.checks))

    def live(self, today: date) -> bool:
        return today <= self.expires


@dataclass(frozen=True)
class KnownList:
    entries: tuple[Known, ...] = ()
    digest: str = ""


def load_known(path: Path) -> KnownList:
    """Read a known-state list; a missing file is an empty list, and a malformed entry refuses the whole file."""
    if not path.is_file():
        return KnownList()
    data = path.read_bytes()
    raw = tomllib.loads(data.decode("utf-8"))
    _keys(raw, {"known"}, path.name)
    entries = []
    for index, item in enumerate(raw.get("known", []), 1):
        label = f"{path.name} entry {index}"
        _keys(item, {"reason", "record", "expires", "match"}, label)
        match = item.get("match")
        if not isinstance(match, dict):
            raise ValueError(f"{label} needs its match table.")
        _keys(match, {"tool", "checks", "hosts", "ports"}, f"{label} match")
        reason, expires, tool = str(item.get("reason", "")).strip(), item.get("expires"), str(match.get("tool", ""))
        checks = match.get("checks")
        if not reason:
            raise ValueError(f"{label} needs its reason.")
        if not isinstance(expires, date) or isinstance(expires, datetime):
            raise ValueError(f"{label}: expires is a date such as 2026-12-28.")
        if not tool:
            raise ValueError(f"{label}: match.tool names the tool, such as testssl.")
        if not isinstance(checks, list) or not checks or not all(isinstance(check, str) and check for check in checks):
            raise ValueError(f"{label}: match.checks lists finding ids or globs such as cert_*.")
        entries.append(Known(reason, _record(item.get("record"), label), expires, tool, tuple(checks),
                             Addresses.parse(match.get("hosts"), f"{label} match.hosts"),
                             _ports(match.get("ports"), f"{label} match.ports")))
    return KnownList(tuple(entries), hashlib.sha256(data).hexdigest())


@dataclass(frozen=True)
class Device:
    """One device answering at several addresses, such as a gateway on each VLAN. nmap scans every address; each web
    service is checked once, at the first address it was found on."""

    name: str
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class TimeLimit:
    hosts: Addresses
    ports: tuple[int, ...]
    seconds: int


@dataclass(frozen=True)
class Definition:
    name: str
    operator: str
    ranges: tuple[Range, ...]
    exclusions: tuple[Exclusion, ...]
    ports: tuple[int, ...]
    intensity: int = 2
    timing: str = "3"
    testssl_checks: str = "light"
    nuclei_profile: str = "light"
    digest: str = ""
    # address -> the name its certificate is issued for, sent as SNI (and Host) so the check matches it
    hostnames: tuple[tuple[str, str], ...] = ()
    ca_bundle: str = ""
    nuclei_seconds: int = NUCLEI_SECONDS
    nuclei_limits: tuple[TimeLimit, ...] = ()
    devices: tuple[Device, ...] = ()
    # How many devices are checked at once after the nmap scans
    parallel: int = 1
    # Read from known.toml beside the definition; not part of `digest`.
    known: KnownList = field(default_factory=KnownList)

    def excluded(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return True  # anything that is not an address is never handed on
        return any(ip in item.network for item in self.exclusions)

    def server_name(self, address: str) -> str:
        return dict(self.hostnames).get(address, "")

    def device(self, address: str) -> str:
        """The device an address belongs to: its [[devices]] name, else the address itself."""
        return next((item.name for item in self.devices if address in item.addresses), address)

    def nuclei_limit(self, address: str, port: int) -> int:
        """The time limit of nuclei on one endpoint: the last matching override, else the definition's default."""
        chosen = self.nuclei_seconds
        for limit in self.nuclei_limits:
            if address in limit.hosts and (not limit.ports or port in limit.ports):
                chosen = limit.seconds
        return chosen


def _seconds(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 60 <= value <= NUCLEI_MAX_SECONDS:
        raise ValueError(f"{label} must be 60 to {NUCLEI_MAX_SECONDS} seconds.")
    return value


def _scanned_address(value: Any, ranges: tuple[Range, ...], exclusions: tuple[Exclusion, ...], label: str) -> str:
    """One address inside a range and outside every exclusion, in canonical form."""
    ip = ipaddress.ip_address(str(value))
    if not any(ip in entry.network for entry in ranges) or any(ip in entry.network for entry in exclusions):
        raise ValueError(f"{label}: {ip} is not an address the sweep scans.")
    return str(ip)


def _devices(raw: list[Any], ranges: tuple[Range, ...], exclusions: tuple[Exclusion, ...]) -> tuple[Device, ...]:
    devices: list[Device] = []
    seen: set[str] = set()
    for item in raw:
        _keys(item, {"name", "addresses", "record"}, "devices")
        name, listed = str(item.get("name", "")).strip(), item.get("addresses")
        if not name or name in {device.name for device in devices}:
            raise ValueError("devices: every device needs a name of its own.")
        if not isinstance(listed, list) or len(listed) < 2:
            raise ValueError(f"devices {name}: addresses lists the two or more addresses the device answers at.")
        _record(item.get("record"), f"devices {name}")
        addresses = tuple(_scanned_address(value, ranges, exclusions, f"devices {name}") for value in listed)
        for address in addresses:
            if address in seen:
                raise ValueError(f"devices: {address} is named twice.")
            seen.add(address)
        devices.append(Device(name, addresses))
    return tuple(devices)


def _hostnames(raw: list[Any], ranges: tuple[Range, ...], exclusions: tuple[Exclusion, ...]) -> tuple[tuple[str, str], ...]:
    names: dict[str, str] = {}
    for item in raw:
        _keys(item, {"address", "name", "record"}, "hostnames")
        address = _scanned_address(item.get("address", ""), ranges, exclusions, "hostnames")
        if address in names:
            raise ValueError(f"hostnames: {address} is named twice.")
        _record(item.get("record"), f"hostnames {address}")
        names[address] = scope.normalize_domain(str(item.get("name", "")))
    return tuple(names.items())


def load_definition(path: Path, known: Path | None = None) -> Definition:
    """Read and check a definition; anything outside the light-scan limits is refused, not clamped.

    The known-state list is read from `known`, else from known.toml beside the definition; it never changes the
    definition's digest, which covers the definition file's bytes alone."""
    data = path.read_bytes()
    raw = tomllib.loads(data.decode("utf-8"))
    engagement = raw.get("engagement", {})
    nmap = raw.get("nmap", {})
    ranges = tuple(Range(str(item["name"]), ipaddress.ip_network(str(item["cidr"]), strict=True))
                   for item in raw.get("ranges", []))
    exclusions = tuple(Exclusion(ipaddress.ip_network(str(item["address"]), strict=True), str(item["reason"]))
                       for item in raw.get("exclusions", []))
    if not ranges:
        raise ValueError("The definition names no range.")
    if any(not item.reason.strip() for item in exclusions):
        raise ValueError("Every exclusion needs its reason.")
    ports = tuple(sorted({int(port) for port in nmap.get("ports", [])}))
    if not ports or not all(1 <= port <= 65535 for port in ports) or len(ports) > 256:
        raise ValueError("nmap.ports must list 1 to 256 TCP ports.")
    intensity, timing = int(nmap.get("intensity", 2)), str(nmap.get("timing", "3"))
    if not 0 <= intensity <= MAX_INTENSITY:
        raise ValueError(f"nmap.intensity must be 0 to {MAX_INTENSITY}.")
    if timing not in TIMINGS:
        raise ValueError("nmap.timing must be 2 or 3; nothing faster than T3.")
    parallel = engagement.get("parallel", 1)
    if not isinstance(parallel, int) or isinstance(parallel, bool) or not 1 <= parallel <= MAX_PARALLEL:
        raise ValueError(f"engagement.parallel must be 1 to {MAX_PARALLEL} devices.")
    testssl_table, nuclei_table = raw.get("testssl", {}), raw.get("nuclei", {})
    _keys(testssl_table, {"checks", "ca_bundle"}, "testssl")
    _keys(nuclei_table, {"profile", "max_seconds", "time_limits"}, "nuclei")
    testssl = str(testssl_table.get("checks", "light"))
    nuclei = str(nuclei_table.get("profile", "light"))
    if testssl != "light" or nuclei != "light":
        raise ValueError("A sweep runs testssl and nuclei with the light profile only.")
    ca_bundle = str(testssl_table.get("ca_bundle", ""))
    if ca_bundle:
        ca_bundle = scope.normalize_path(ca_bundle)
    limits = []
    for item in nuclei_table.get("time_limits", []):
        _keys(item, {"hosts", "ports", "max_seconds"}, "nuclei.time_limits")
        limits.append(TimeLimit(Addresses.parse(item.get("hosts"), "nuclei.time_limits hosts"),
                                _ports(item.get("ports"), "nuclei.time_limits ports"),
                                _seconds(item.get("max_seconds"), "nuclei.time_limits max_seconds")))
    return Definition(str(engagement.get("name", "estate")), str(engagement.get("operator", "estate-sweep")),
                      ranges, exclusions, ports, intensity, timing, testssl, nuclei, hashlib.sha256(data).hexdigest(),
                      _hostnames(raw.get("hostnames", []), ranges, exclusions), ca_bundle,
                      _seconds(nuclei_table.get("max_seconds", NUCLEI_SECONDS), "nuclei.max_seconds"), tuple(limits),
                      _devices(raw.get("devices", []), ranges, exclusions), parallel,
                      load_known(known if known is not None else path.with_name(KNOWN_FILE)))


def blocks(definition: Definition) -> list[tuple[str, Network]]:
    """Every range as blocks of at most MAX_BLOCK addresses that together cover it, less every excluded address."""
    planned: list[tuple[str, Network]] = []
    for item in definition.ranges:
        remaining: list[Network] = [item.network]
        for exclusion in definition.exclusions:
            next_round: list[Network] = []
            for network in remaining:
                if exclusion.network.version != network.version or not network.overlaps(exclusion.network):
                    next_round.append(network)
                elif not network.subnet_of(exclusion.network):  # type: ignore[arg-type]
                    next_round.extend(network.address_exclude(exclusion.network))  # type: ignore[arg-type]
            remaining = next_round
        for network in ipaddress.collapse_addresses(remaining):  # type: ignore[type-var]
            if network.num_addresses > MAX_BLOCK:
                prefix = network.max_prefixlen - (MAX_BLOCK.bit_length() - 1)
                planned.extend((item.name, part) for part in network.subnets(new_prefix=prefix))
            else:
                planned.append((item.name, network))
    return planned


def prepare_workspace(workspace: Path, definition: Definition) -> None:
    """Create the engagement if it is new, then make its scope exactly the definition's: ranges in, exclusions blocked."""
    with workspace_lock(workspace):
        try:
            engagement = load_engagement(workspace)
        except FileNotFoundError:
            engagement = Engagement(definition.name, definition.operator)
            engagement.audit_log.append(AuditEvent.create("init-engagement", definition.operator,
                                                          name=definition.name).to_json())
        roe, controls = engagement.rules_of_engagement, engagement.agent_controls
        # testssl reads the CA bundle on the node, and a node path a run reads must be in scope.
        ranges = [str(item.network) for item in definition.ranges] + (
            [f"path:{definition.ca_bundle}"] if definition.ca_bundle else [])
        excluded = [str(item.network.network_address) if item.network.num_addresses == 1 else str(item.network)
                    for item in definition.exclusions]
        blocklist = [*controls.blocklist, *(entry for entry in excluded if entry not in controls.blocklist)]
        changed = (roe.allowed_assets != ranges or controls.blocklist != blocklist
                   or roe.environment_profile is not EnvironmentProfile.INTERNAL
                   or not controls.allow_tool_execution or not controls.allow_network_actions)
        if changed:
            roe.allowed_assets, controls.blocklist = ranges, blocklist
            roe.environment_profile = EnvironmentProfile.INTERNAL
            controls.allow_tool_execution = controls.allow_network_actions = True
            engagement.audit_log.append(AuditEvent.create("sweep-scope", definition.operator, ranges=ranges,
                                                          excluded=excluded, definition=definition.digest).to_json())
        save_engagement(workspace, engagement)


# --- Reading scan output --------------------------------------------------------------------------------------


def nmap_ports(path: Path) -> dict[str, dict[str, dict[str, str]]]:
    """{address: {"<port>/<proto>": {service, product, version, tunnel}}} for every open port nmap reported."""
    hosts: dict[str, dict[str, dict[str, str]]] = {}
    for host in parse_xml(path).findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        address = next((item.get("addr", "") for item in host.findall("address") if item.get("addrtype") != "mac"), "")
        ports = hosts.setdefault(address, {})
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            service = port.find("service")
            told = service.attrib if service is not None else {}
            name = told.get("name", "")
            # A service nmap could not name, whose fingerprint shows it answering a request with an HTTP status line
            # (Gitea on 3000 reads as the port table's "ppp"), is a web service.
            if told.get("method") == "table" and HTTP_ANSWER in told.get("servicefp", ""):
                name = "http"
            ports[f"{port.get('portid', '')}/{port.get('protocol', 'tcp')}"] = {
                "service": name, "product": told.get("product", ""), "version": told.get("version", ""),
                "tunnel": told.get("tunnel", "")}
    return hosts


def is_web(service: dict[str, str]) -> bool:
    return "http" in service["service"]


def is_tls(service: dict[str, str]) -> bool:
    return service["tunnel"] == "ssl" or service["service"] in {"https", "https-alt", "ssl"}


def web_endpoints(hosts: dict[str, dict[str, dict[str, str]]], block: Network,
                  definition: Definition) -> list[tuple[str, int, bool]]:
    """(address, port, tls) of each web service on an address inside the block that is not excluded."""
    found = []
    for address, ports in sorted(hosts.items()):
        try:
            inside = ipaddress.ip_address(address) in block
        except ValueError:
            inside = False
        if not inside or definition.excluded(address):
            continue
        for key, service in sorted(ports.items(), key=lambda item: int(item[0].split("/")[0])):
            if key.endswith("/tcp") and is_web(service):
                found.append((address, int(key.split("/")[0]), is_tls(service)))
    return found


def origin(address: str, port: int, tls: bool) -> str:
    host = f"[{address}]" if ":" in address else address
    return f"{'https' if tls else 'http'}://{host}:{port}"


def endpoint_key(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def split_endpoint(key: str) -> tuple[str, int]:
    """(address, port) of an endpoint_key; ("", 0) for anything else."""
    host, _, port = key.rpartition(":")
    try:
        return host.strip("[]"), int(port)
    except ValueError:
        return "", 0


# --- Comparison ---------------------------------------------------------------------------------------------


def _scanned(snapshot: dict[str, Any], address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in ipaddress.ip_network(block) for block in snapshot.get("scanned", []))


def compare(previous: dict[str, Any] | None, current: dict[str, Any]) -> dict[str, Any]:
    """What changed between two snapshots. A port counts as closed only when its address was scanned both times."""
    if previous is None:
        return {"baseline": True, "opened": [], "closed": [], "service_changed": [], "certificate_changed": []}
    old_hosts, new_hosts = previous.get("hosts", {}), current.get("hosts", {})
    opened, closed, changed = [], [], []
    for address in sorted(set(old_hosts) | set(new_hosts), key=_sort_key):
        old_ports, new_ports = old_hosts.get(address, {}), new_hosts.get(address, {})
        for key in sorted(set(old_ports) | set(new_ports), key=_port_key):
            before, after = old_ports.get(key), new_ports.get(key)
            if before is None and after is not None:
                opened.append({"address": address, "port": key, **after})
            elif after is None and before is not None:
                if _scanned(current, address) and _scanned(previous, address):
                    closed.append({"address": address, "port": key, **before})
            elif before != after:
                changed.append({"address": address, "port": key, "before": before, "after": after})
    old_certs, new_certs = previous.get("certificates", {}), current.get("certificates", {})
    certificates = [{"endpoint": key, "before": old_certs[key], "after": new_certs[key]}
                    for key in sorted(set(old_certs) & set(new_certs))
                    if old_certs[key].get("sha256") and new_certs[key].get("sha256")
                    and old_certs[key]["sha256"] != new_certs[key]["sha256"]]
    return {"baseline": False, "previous": previous.get("id", ""), "opened": opened, "closed": closed,
            "service_changed": changed, "certificate_changed": certificates}


def _sort_key(address: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(address)
    return ip.version, int(ip)


def _port_key(key: str) -> tuple[str, int]:
    number, _, protocol = key.partition("/")
    return protocol, int(number)


def previous_snapshot(workspace: Path, current_id: str) -> dict[str, Any] | None:
    """The latest completed sweep before `current_id` (ids sort by time), or None for the first."""
    root = workspace / SWEEPS
    earlier = sorted(path.parent.name for path in root.glob("*/snapshot.json") if path.parent.name < current_id)
    for sweep_id in reversed(earlier):
        record = json.loads((root / sweep_id / "sweep.json").read_text(encoding="utf-8"))
        if record.get("status") == "completed":
            return json.loads((root / sweep_id / "snapshot.json").read_text(encoding="utf-8"))
    return None


# --- Report -------------------------------------------------------------------------------------------------


def counts(snapshot: dict[str, Any]) -> dict[str, int]:
    hosts = snapshot.get("hosts", {})
    return {"hosts": len(hosts), "open_ports": sum(len(ports) for ports in hosts.values()),
            "web_endpoints": len(snapshot.get("web", [])),
            "tls_endpoints": sum(1 for item in snapshot.get("web", []) if item["tls"]),
            "findings_medium_or_above": sum(1 for item in snapshot.get("findings", [])
                                            if item["severity"] in MEDIUM_OR_ABOVE)}


def _service(item: dict[str, str]) -> str:
    text = " ".join(part for part in (item.get("service", ""), item.get("product", ""), item.get("version", "")) if part)
    return (text or "unknown") + (" (TLS)" if item.get("tunnel") == "ssl" else "")


def triage(findings: list[dict[str, Any]], known: KnownList, today: date) -> dict[str, Any]:
    """Split findings into new and known. An entry past its expiry suppresses nothing and is listed as expired."""
    live = [entry for entry in known.entries if entry.live(today)]
    matched: dict[int, list[dict[str, Any]]] = {index: [] for index in range(len(live))}
    new = []
    for item in findings:
        index = next((index for index, entry in enumerate(live) if entry.matches(item)), None)
        if index is None:
            new.append(item)
        else:
            matched[index].append(item)
    expired = [entry for entry in known.entries if not entry.live(today)]
    return {"new": new, "known": [(live[index], items) for index, items in matched.items()],
            "known_count": sum(len(items) for items in matched.values()), "expired": expired}


def _finding(item: dict[str, Any]) -> str:
    # testssl pads its cipher rows with runs of spaces; the text is the target's, so no markup of its own reaches the
    # report's HTML section.
    text = " ".join(str(item["finding"]).split()).replace("<", "&lt;").replace(">", "&gt;")
    return f"{item['severity']}: {item['tool']} {item['id']} at {item['endpoint']}: {text}"


def render_report(snapshot: dict[str, Any], difference: dict[str, Any], known: KnownList | None = None,
                  today: date | None = None) -> str:
    total = counts(snapshot)
    lines = [f"# Estate sweep {snapshot['id']}", "",
             f"Definition `{snapshot['definition'][:12]}`, {counted(len(snapshot['scanned']), 'block')} scanned, "
             f"{counted(len(snapshot['excluded']), 'excluded address')} never touched.", "",
             "| Hosts up | Open ports | Web endpoints | TLS endpoints | Findings medium or above |",
             "| --- | --- | --- | --- | --- |",
             f"| {total['hosts']} | {total['open_ports']} | {total['web_endpoints']} | {total['tls_endpoints']} "
             f"| {total['findings_medium_or_above']} |", ""]
    if difference["baseline"]:
        lines += ["This is the first sweep: the baseline the next one is compared with.", ""]
    else:
        lines += [f"Compared with sweep {difference['previous']}.", ""]
        sections = (("Opened", difference["opened"], lambda item: f"{item['address']} {item['port']}: {_service(item)}"),
                    ("Closed", difference["closed"], lambda item: f"{item['address']} {item['port']}: {_service(item)}"),
                    ("Service changed", difference["service_changed"],
                     lambda item: f"{item['address']} {item['port']}: {_service(item['before'])} to {_service(item['after'])}"),
                    ("Certificate changed", difference["certificate_changed"],
                     lambda item: f"{item['endpoint']}: {item['before'].get('sha256', '')[:16]} to "
                                  f"{item['after'].get('sha256', '')[:16]}, now {item['after'].get('subject', '')}, "
                                  f"expires {item['after'].get('expires', '')}"))
        for title, items, line in sections:
            lines += [f"## {title} ({len(items)})", ""]
            lines += [f"- {line(item)}" for item in items] or ["None."]
            lines.append("")
    serious = [item for item in snapshot.get("findings", []) if item["severity"] in MEDIUM_OR_ABOVE]
    known = known or KnownList()
    split = triage(serious, known, today or datetime.now(timezone.utc).date())
    lines += [f"## Findings medium or above ({len(serious)}: {split['known_count']} known, {len(split['new'])} new)", ""]
    if known.digest:
        lines += [f"Known states from `{KNOWN_FILE}` `{known.digest[:12]}`.", ""]
    for entry in split["expired"]:
        lines.append(f"- Expired {entry.expires.isoformat()}, no longer suppressing: {entry.reason}"
                     + (f" ({entry.record})" if entry.record else ""))
    if split["expired"]:
        lines.append("")
    lines += [f"### New ({len(split['new'])})", ""]
    lines += [f"- {_finding(item)}" for item in split["new"]] or ["None."]
    lines.append("")
    if split["known_count"]:
        lines += [f"<details><summary>Known ({split['known_count']})</summary>", ""]
        for entry, items in split["known"]:
            if items:
                where = f"{entry.record}, " if entry.record else ""
                lines.append(f"- {entry.reason} ({where}expires {entry.expires.isoformat()}): "
                             f"{counted(len(items), 'finding')}")
                lines += [f"  - {_finding(item)}" for item in items]
        lines += ["", "</details>", ""]
    if "host_checks" in snapshot:
        lines.extend(report_lines(snapshot["host_checks"]))
    repeated: dict[str, int] = {}
    for item in snapshot.get("repeated", []):
        repeated[item["device"]] = repeated.get(item["device"], 0) + 1
    if repeated:
        lines += ["## Devices with several addresses", ""]
        lines += [f"- {device}: {counted(total, 'web endpoint')} at its other addresses not checked again"
                  for device, total in repeated.items()]
        lines.append("")
    failed = snapshot.get("failed", [])
    lines += [f"## Runs that did not complete ({len(failed)})", ""]
    lines += [f"- {item['tool']} {item['target']}: {item['status']}, {item['error']}" for item in failed] or ["None."]
    return "\n".join(lines) + "\n"


def rerender(workspace: Path, sweep_id: str, known: KnownList, today: date | None = None) -> str:
    """A stored sweep's report rendered again from its snapshot and diff, with `known` applied as of `today`."""
    if not sweep_id or sweep_id != Path(sweep_id).name or sweep_id.startswith("."):
        raise ValueError("Name a sweep by its id, such as 2026-11-27T22-40-51Z.")
    directory = workspace / SWEEPS / sweep_id
    snapshot = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
    difference = json.loads((directory / "diff.json").read_text(encoding="utf-8"))
    return render_report(snapshot, difference, known, today)


# --- Running ------------------------------------------------------------------------------------------------


@contextmanager
def sweep_lock(workspace: Path) -> Iterator[None]:
    """Held for a whole sweep; a second sweep of the same engagement is refused rather than queued."""
    root = workspace / SWEEPS
    root.mkdir(parents=True, exist_ok=True)
    handle = os.open(root / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if not _lock_file(handle, False):
            raise ValueError("Another sweep of this engagement is running.")
        try:
            yield
        finally:
            _unlock_file(handle)
    finally:
        os.close(handle)


@dataclass
class Sweep:
    workspace: Path
    definition: Definition
    node_id: str = ""
    say: Callable[[str], None] = print
    check_manifest: Path | None = None
    runs: LiveTools = field(init=False)
    _ended: threading.Event = field(init=False, default_factory=threading.Event)

    def __post_init__(self) -> None:
        self.workspace = self.workspace.resolve()
        self.runs = LiveTools(self.workspace, self.definition.parallel)

    def _run(self, tool: str, **options: Any) -> dict[str, Any]:
        """Prepare and start one managed run; a refusal is returned as a failed record, never raised."""
        try:
            if self._ended.is_set():
                raise ValueError("The sweep was ended.")
            job = self.runs.prepare(tool, "run", self.node_id, **options)
            return self.runs.start(job["id"], background=False)
        except (PermissionError, ValueError) as exc:
            return {"id": "", "tool": tool, "status": "refused", "error": str(exc), "options": options}

    def _check(self, address: str, port: int, tls: bool,
               note: Callable[[dict[str, Any], str], bool]) -> tuple[dict[str, Any] | None, list[dict[str, str]]]:
        """testssl, where the service speaks TLS, then nuclei on one web endpoint: its certificate and findings."""
        key, name = endpoint_key(address, port), self.definition.server_name(address)
        certificate: dict[str, Any] | None = None
        findings: list[dict[str, str]] = []
        if tls:
            job = self._run("testssl", target=address, port=str(port), checks=self.definition.testssl_checks,
                            server_name=name, ca_bundle=self.definition.ca_bundle)
            if note(job, key):
                certificate = job["result"].get("summary", {}).get("certificate", {})
                findings += [{"tool": "testssl", "endpoint": key, "id": str(row.get("id", "")),
                              "severity": str(row.get("severity", "")).casefold(),
                              "finding": str(row.get("finding", ""))[:300]}
                             for row in job["result"].get("evidence", [])]
        job = self._run("nuclei", origin=origin(address, port, tls), profile=self.definition.nuclei_profile,
                        server_name=name, max_seconds=str(self.definition.nuclei_limit(address, port)))
        if note(job, key):
            findings += _nuclei_findings(self.runs.directory / job["id"] / "nuclei.jsonl", key)
        return certificate, findings

    def _check_devices(self, by_device: dict[str, list[tuple[str, int, bool]]], note: Callable[[dict[str, Any], str], bool],
                       ) -> dict[str, tuple[dict[str, Any] | None, list[dict[str, str]]]]:
        """Check every endpoint, `parallel` devices at a time and one endpoint of a device at a time. The devices with
        the most endpoints go first, so none is left running alone at the end."""
        def device(items: list[tuple[str, int, bool]]) -> dict[str, Any]:
            return {endpoint_key(address, port): self._check(address, port, tls, note)
                    for address, port, tls in items if not self._ended.is_set()}

        results: dict[str, Any] = {}
        with ThreadPoolExecutor(self.definition.parallel, thread_name_prefix="redteam-sweep") as pool:
            waiting: list[Future[dict[str, Any]]] = [pool.submit(device, items) for items in sorted(by_device.values(), key=len, reverse=True)]
            try:
                for future in waiting:
                    results.update(future.result())
            except BaseException:
                # The pool waits for its threads, so nothing more starts and what runs is stopped.
                self._ended.set()
                while wait(waiting, timeout=0.2).not_done:
                    for job in self.runs.list(limit=None):
                        if job["status"] in ACTIVE:
                            with suppress(ValueError):  # it finished in the meantime
                                self.runs.stop(job["id"])
                raise
        return results

    def execute(self, now: datetime | None = None) -> dict[str, Any]:
        """One sweep. Only one runs per engagement; what an earlier sweep left unfinished is closed first."""
        with sweep_lock(self.workspace):
            self._recover()
            return self._sweep(now)

    def _recover(self) -> None:
        """The sweep owns its engagement as a console process does: a run or sweep still marked live was left by a
        process that has gone (the lock proves no other sweep holds it), so it is marked interrupted, not replayed."""
        self.runs.recover_interrupted()
        for path in sorted((self.workspace / SWEEPS).glob("*/sweep.json")):
            record = json.loads(path.read_text(encoding="utf-8"))
            if record.get("status") == "running":
                record.update(status="interrupted", finished_at=datetime.now(timezone.utc).isoformat())
                atomic_json(path, record)

    def _sweep(self, now: datetime | None) -> dict[str, Any]:
        moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        sweep_id = moment.strftime("%Y-%m-%dT%H-%M-%SZ")
        directory = self.workspace / SWEEPS / sweep_id
        directory.mkdir(parents=True)
        prepare_workspace(self.workspace, self.definition)
        record: dict[str, Any] = {"id": sweep_id, "status": "running", "definition": self.definition.digest,
                                  "started_at": moment.isoformat(), "finished_at": "", "runs": []}
        atomic_json(directory / "sweep.json", record)
        snapshot: dict[str, Any] = {
            "id": sweep_id, "definition": self.definition.digest, "scanned": [],
            "excluded": [str(item.network) for item in self.definition.exclusions],
            "hosts": {}, "web": [], "repeated": [], "certificates": {}, "findings": [], "failed": []}

        noting = threading.Lock()  # devices checked at once share the record and the snapshot

        def note(job: dict[str, Any], target: str) -> bool:
            with noting:
                record["runs"].append({"id": job.get("id", ""), "tool": job["tool"], "target": target,
                                       "status": job["status"]})
                atomic_json(directory / "sweep.json", record)
                if job["status"] != "completed":
                    snapshot["failed"].append({"tool": job["tool"], "target": target, "status": job["status"],
                                               "error": str(job.get("error", ""))[:300]})
                    self.say(f"{job['tool']} {target}: {job['status']}")
                    return False
                return True

        planned = blocks(self.definition)
        endpoints: list[tuple[str, int, bool]] = []
        for index, (name, block) in enumerate(planned, 1):
            job = self._run("nmap-services", target=str(block), ports=",".join(map(str, self.definition.ports)),
                            intensity=str(self.definition.intensity), timing=self.definition.timing)
            if not note(job, str(block)):
                continue
            hosts = {address: ports for address, ports in
                     nmap_ports(self.runs.directory / job["id"] / "nmap.xml").items()
                     if not self.definition.excluded(address) and ipaddress.ip_address(address) in block}
            snapshot["scanned"].append(str(block))
            snapshot["hosts"].update({address: ports for address, ports in hosts.items() if ports})
            found = web_endpoints(hosts, block, self.definition)
            endpoints += found
            self.say(f"[{index}/{len(planned)}] {name} {block}: {counted(len(hosts), 'host')}, "
                     f"{counted(sum(map(len, hosts.values())), 'open port')}, {counted(len(found), 'web endpoint')}")
        by_device: dict[str, list[tuple[str, int, bool]]] = {}
        checked: dict[tuple[str, int], str] = {}
        for address, port, tls in endpoints:
            snapshot["web"].append({"address": address, "port": port, "tls": tls})
            device, key = self.definition.device(address), endpoint_key(address, port)
            first = checked.setdefault((device, port), key)
            if first == key:
                by_device.setdefault(device, []).append((address, port, tls))
            else:
                snapshot["repeated"].append({"endpoint": key, "device": device, "checked": first})
        results = self._check_devices(by_device, note)
        for address, port, _ in endpoints:
            key = endpoint_key(address, port)
            if key in results:
                certificate, findings = results[key]
                if certificate is not None:
                    snapshot["certificates"][key] = certificate
                snapshot["findings"] += findings
        self.say(f"{counted(len(results), 'web endpoint')} checked")
        if self.check_manifest is not None:
            snapshot["host_checks"] = load_checks(self.check_manifest, moment)
        difference = compare(previous_snapshot(self.workspace, sweep_id), snapshot)
        atomic_json(directory / "snapshot.json", snapshot)
        atomic_json(directory / "diff.json", difference)
        (directory / "report.md").write_text(render_report(snapshot, difference, self.definition.known, moment.date()),
                                             encoding="utf-8")
        split = triage([item for item in snapshot["findings"] if item["severity"] in MEDIUM_OR_ABOVE],
                       self.definition.known, moment.date())
        record.update(status="completed", finished_at=datetime.now(timezone.utc).isoformat(), counts=counts(snapshot),
                      failed=len(snapshot["failed"]), known=split["known_count"], new=len(split["new"]),
                      known_list=self.definition.known.digest)
        atomic_json(directory / "sweep.json", record)
        with workspace_lock(self.workspace):
            engagement = load_engagement(self.workspace)
            engagement.audit_log.append(AuditEvent.create("sweep-completed", self.definition.operator, sweep=sweep_id,
                                                          **record["counts"], failed=record["failed"]).to_json())
            save_engagement(self.workspace, engagement)
        return record


def _nuclei_findings(path: Path, key: str) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    rows: Iterable[str] = path.read_text(encoding="utf-8").split("\n")
    found = []
    for line in rows:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        found.append({"tool": "nuclei", "endpoint": key, "id": str(item.get("template-id", "")),
                      "severity": str(info.get("severity", "unknown")).casefold(),
                      "finding": str(info.get("name", item.get("matched-at", "")))[:300]})
    return found
