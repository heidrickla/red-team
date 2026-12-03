"""Typed targets and the scope entries that authorize them.

Nothing here resolves a hostname: a name is matched only against named scope
entries, so DNS can never move a run onto an address the operator did not list.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import Iterable
from urllib.parse import urlsplit


class TargetKind(str, Enum):
    IP = "ip"
    CIDR = "cidr"
    DOMAIN = "domain"
    PATH = "path"
    IMAGE = "image"
    AWS = "aws"
    AD = "ad"
    K8S_NODE = "k8s-node"


# Scope entries other than bare IPs and CIDRs carry their kind as a prefix, e.g. "domain:lab.example".
PREFIXED = (TargetKind.DOMAIN, TargetKind.PATH, TargetKind.IMAGE, TargetKind.AWS, TargetKind.AD, TargetKind.K8S_NODE)
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"(?:{_LABEL}\.)+[a-z][a-z0-9-]{{0,62}}(?<!-)")
NODE_NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/:-]{0,254}(?:@sha256:[0-9a-f]{64})?")
AWS_RE = re.compile(r"[0-9]{12}")
WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class Target:
    kind: TargetKind
    value: str

    def to_json(self) -> dict[str, str]:
        return {"kind": self.kind.value, "value": self.value}

    @classmethod
    def from_json(cls, item: dict[str, str]) -> Target:
        return cls(TargetKind(item["kind"]), item["value"])


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("Use one literal IPv4 or IPv6 address, not a hostname or range.") from exc
    if address.is_unspecified or address.is_multicast or "%" in value:
        raise ValueError("Unspecified, multicast and zone-qualified addresses are not supported.")
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("Use a literal IP network in CIDR form.") from exc
    if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        return ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}", strict=False)
    return network


def normalize_domain(value: str) -> str:
    name = value.strip().rstrip(".").casefold()
    if len(name) > 253 or not DOMAIN_RE.fullmatch(name):
        raise ValueError("Use a DNS domain name such as lab.example.com.")
    return name


def _flavor(*values: str) -> type[PurePath]:
    return PureWindowsPath if any(WINDOWS_PATH_RE.match(value) for value in values) else PurePosixPath


def normalize_path(value: str) -> str:
    path = _flavor(value)(value)
    if not path.is_absolute() or ".." in path.parts or any(ord(character) < 32 for character in value):
        raise ValueError("Use an absolute path without '..' components.")
    return str(path)


def _path_within(target: str, root: str) -> bool:
    flavor = _flavor(target, root)
    if flavor is PureWindowsPath:
        target, root = target.casefold(), root.casefold()
    child, parent = flavor(target), flavor(root)
    return child == parent or parent in child.parents


def _image_repository(reference: str) -> str:
    reference = reference.split("@", 1)[0]
    last = reference.rsplit("/", 1)[-1]
    return reference.rsplit(":", 1)[0] if ":" in last else reference


def make_target(kind: TargetKind, value: str) -> Target:
    """Validate and normalize one target; raises ValueError for anything malformed."""
    if kind is TargetKind.IP:
        return Target(kind, str(parse_ip(value)))
    if kind is TargetKind.CIDR:
        network = parse_network(value)
        if network.network_address.is_unspecified or network.is_multicast:
            raise ValueError("Unspecified and multicast networks are not supported.")
        return Target(kind, str(network))
    if kind in {TargetKind.DOMAIN, TargetKind.AD}:
        return Target(kind, normalize_domain(value))
    if kind is TargetKind.PATH:
        return Target(kind, normalize_path(value))
    if kind is TargetKind.IMAGE and IMAGE_RE.fullmatch(value):
        return Target(kind, value)
    if kind is TargetKind.AWS and AWS_RE.fullmatch(value):
        return Target(kind, value)
    if kind is TargetKind.K8S_NODE and NODE_NAME_RE.fullmatch(value.casefold()):
        return Target(kind, value.casefold())
    raise ValueError(f"Invalid {kind.value} target.")


def parse_entry(entry: str) -> Target | None:
    """A scope or blocklist entry as a target, or None for free-text entries such as technique names."""
    text = entry.strip()
    prefix, separator, rest = text.partition(":")
    if separator and prefix.casefold() in {kind.value for kind in PREFIXED}:
        try:
            return make_target(TargetKind(prefix.casefold()), rest.strip())
        except ValueError:
            return None
    try:
        # Bare entries are networks; "::/0" and "0.0.0.0/0" are valid scope even though unusable as targets.
        return Target(TargetKind.CIDR, str(parse_network(text)))
    except ValueError:
        return None


def _covers(entry: Target, target: Target, *, overlap: bool) -> bool:
    if entry.kind is TargetKind.CIDR and target.kind in {TargetKind.IP, TargetKind.CIDR}:
        network = ipaddress.ip_network(entry.value)
        if target.kind is TargetKind.IP:
            return ipaddress.ip_address(target.value) in network
        candidate = ipaddress.ip_network(target.value)
        if candidate.version != network.version:
            return False
        return candidate.overlaps(network) if overlap else candidate.subnet_of(network)  # type: ignore[arg-type]
    if entry.kind is not target.kind:
        return False
    if target.kind is TargetKind.DOMAIN:
        return target.value == entry.value or target.value.endswith("." + entry.value)
    if target.kind is TargetKind.PATH:
        return _path_within(target.value, entry.value)
    if target.kind is TargetKind.IMAGE:
        return target.value == entry.value or _image_repository(target.value) == entry.value
    return target.value == entry.value


def in_scope(target: Target, allowed: list[str]) -> bool:
    return any(entry is not None and _covers(entry, target, overlap=False) for entry in map(parse_entry, allowed))


def is_blocked(target: Target, blocklist: list[str]) -> bool:
    # A range is blocked when any of its addresses is, hence overlap rather than containment.
    return any(entry is not None and _covers(entry, target, overlap=True) for entry in map(parse_entry, blocklist))


def check(target: Target, allowed: list[str], blocklist: list[str]) -> None:
    label = "IP" if target.kind in {TargetKind.IP, TargetKind.CIDR} else target.kind.value
    if not in_scope(target, allowed):
        raise PermissionError(f"{target.value} is outside the authorized {label} scope.")
    if is_blocked(target, blocklist):
        raise PermissionError(f"{target.value} is blocklisted.")


_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\w)")
_IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:]|\.\d)", re.IGNORECASE)
_DOTTED_RE = re.compile(r"[\w-]+(?:\.[\w-]+)+")
_LABEL_RE = re.compile(r"[a-z0-9-]+", re.IGNORECASE)
_LAST_LABEL_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}", re.IGNORECASE)
# What a redaction leaves where a host outside the run's targets was named.
OUTSIDE = "[outside scope]"
# The unspecified addresses name every network, not a host to reach: "0.0.0.0/0" in a finding.
_UNSPECIFIED = frozenset({"0.0.0.0", "::"})


def _name_span(match: re.Match[str]) -> tuple[int, int, str] | None:
    """The DNS name a dotted word ends in: its trailing labels of letters, digits and hyphens, the last of them
    two or more letters. "Next.js" and "file.txt" count, as they could be hosts; "e.g." and "2.4.41" do not."""
    labels = match.group(0).split(".")
    if not _LAST_LABEL_RE.fullmatch(labels[-1]):
        return None
    first = len(labels) - 1
    while first and _LABEL_RE.fullmatch(labels[first - 1]):
        first -= 1
    if first == len(labels) - 1:
        return None
    start = match.start() + sum(len(label) + 1 for label in labels[:first])
    return start, match.end(), match.string[start:match.end()].casefold()


def _host_spans(text: str, *, names: bool = True) -> list[tuple[int, int, str]]:
    """(start, end, host) for every literal IP and DNS name the text names; a URL counts by its host alone."""
    spans: list[tuple[int, int, str]] = []
    rest = list(text)
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:)]}'\"")
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
        except ValueError:
            # Read as plain text instead, so the names and addresses in it still count.
            continue
        if host:
            authority = parts.netloc.rpartition("@")[2]
            length = authority.find("]") + 1 if authority.startswith("[") else len(authority.partition(":")[0])
            start = match.start() + url.index("://") + 3 + len(parts.netloc) - len(authority)
            spans.append((start, start + length, host))
        rest[match.start():match.end()] = " " * (match.end() - match.start())
    blanked = "".join(rest)
    for pattern in (_IPV4_RE, _IPV6_RE):
        for match in pattern.finditer(blanked):
            try:
                spans.append((match.start(), match.end(), str(ipaddress.ip_address(match.group(0)))))
            except ValueError:
                continue
    if names:
        spans.extend(span for match in _DOTTED_RE.finditer(blanked) if (span := _name_span(match)) is not None)
    return sorted(spans)


def hosts_in(text: str, *, names: bool = True) -> set[str]:
    """Every literal IP and DNS name a piece of text names, URL hosts included; nothing is resolved.

    With `names` off only URL hosts and IP literals count, for a URL path whose dotted segments are file names.
    """
    return {host for _, _, host in _host_spans(text, names=names)}


def host_matches(host: str, targets: list[Target]) -> bool:
    """An address matches IP and CIDR targets; a name matches domain and AD targets and their subdomains."""
    try:
        parse_ip(host)
    except ValueError:
        try:
            name = normalize_domain(host)
        except ValueError:
            return False
        return any(target.kind in {TargetKind.DOMAIN, TargetKind.AD}
                   and (name == target.value or name.endswith("." + target.value)) for target in targets)
    return address_matches(host, targets)


def address_matches(address: str, targets: list[Target]) -> bool:
    """Whether an observed address belongs to one of a run's IP or CIDR targets."""
    try:
        observed = parse_ip(address)
    except ValueError:
        return False
    for target in targets:
        if target.kind is TargetKind.IP and observed == ipaddress.ip_address(target.value):
            return True
        if target.kind is TargetKind.CIDR and observed in ipaddress.ip_network(target.value):
            return True
    return False


def host_target(host: str) -> Target:
    """A literal address or DNS name as an IP or domain target; raises ValueError for anything else."""
    text = host.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return Target(TargetKind.IP, str(parse_ip(text)))
    except ValueError:
        return Target(TargetKind.DOMAIN, normalize_domain(text))


def host_of(locator: str) -> str:
    """The host a URL, `host:port` or bare host names, normalized; empty when it names none."""
    text = locator.strip()
    try:
        return host_target(text).value
    except ValueError:
        pass
    try:
        host = urlsplit(text if "://" in text else "//" + text).hostname or ""
        return host_target(host).value
    except ValueError:
        return ""


def admitted(anchor: Target, targets: list[Target], blocklist: list[str]) -> bool:
    """Whether an object anchored at `anchor` may be published by a run over `targets`."""
    if anchor.kind is TargetKind.IP:
        return address_matches(anchor.value, targets) and not is_blocked(anchor, blocklist)
    if anchor.kind in {TargetKind.DOMAIN, TargetKind.AD}:
        return host_matches(anchor.value, targets) and not any(
            is_blocked(Target(kind, anchor.value), blocklist) for kind in (TargetKind.DOMAIN, TargetKind.AD))
    return any(_covers(target, anchor, overlap=False) for target in targets) and not is_blocked(anchor, blocklist)


def _host_admitted(host: str, targets: list[Target], blocklist: list[str]) -> bool:
    if host in _UNSPECIFIED:
        return True
    try:
        return admitted(host_target(host), targets, blocklist)
    except ValueError:
        return False


def redact(text: str, targets: list[Target], blocklist: list[str], *, names: bool = True) -> tuple[str, int]:
    """`text` with each host it names outside `targets` replaced by OUTSIDE, and how many were replaced."""
    pieces: list[str] = []
    last = count = 0
    for start, end, host in _host_spans(text, names=names):
        if start < last or _host_admitted(host, targets, blocklist):
            continue
        pieces += [text[last:start], OUTSIDE]
        last = end
        count += 1
    return "".join(pieces) + text[last:], count


def names_admitted(texts: Iterable[str], targets: list[Target], blocklist: list[str], *, names: bool = True) -> bool:
    """Whether every host the texts name may be published by a run over `targets`; naming none passes."""
    return all(_host_admitted(host, targets, blocklist)
               for text in texts for _, _, host in _host_spans(text, names=names))
