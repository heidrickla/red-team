"""The adapter contract: what a tool takes, what it runs, and how its output is read.

LiveTools owns the lifecycle (prepare, admin start, checkpoints, publication,
evidence). An adapter only validates inputs into typed targets, describes its
steps, and parses its outputs into the engagement.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Callable, Iterable, Sequence
from urllib.parse import urlsplit, urlunsplit
from xml.etree import ElementTree

from redteam_ai_toolkit import scope
from redteam_ai_toolkit.executors import Binary, ProcessSpec
from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryConfidence, DiscoveryNote, Endpoint, Relationship
from redteam_ai_toolkit.scope import Target, TargetKind

if TYPE_CHECKING:
    from redteam_ai_toolkit.models import Engagement

MAX_INPUT = 8 * 1024 * 1024
ACTIONS = ("run", "import")


class FieldKind(str, Enum):
    IP = "ip"                    # one literal address; target ip
    CIDR = "cidr"                # address or range up to `maximum` addresses; target cidr
    ORIGIN = "origin"            # http(s)://<literal ip>[:port] with no path, query or credentials; target ip
    PORTS = "ports"              # comma-separated ports, 1..`maximum` of them
    PORT = "port"                # one port
    INT = "int"                  # integer within minimum..maximum
    CHOICE = "choice"            # one of `choices`
    DOMAIN = "domain"            # DNS name, never resolved; target domain
    SERVER_NAME = "server-name"  # DNS name sent as TLS SNI and HTTP Host to a run's literal IP; never resolved, no target
    AD_DOMAIN = "ad-domain"      # Active Directory domain; target ad
    K8S_NODE = "k8s-node"        # Kubernetes node name; target k8s-node
    LOCAL_FILE = "local-file"    # console-host file up to 8 MiB, snapshotted as `snapshot`
    NODE_PATH = "node-path"      # absolute path on the executing host; target path
    IMAGE = "image"              # container image reference; target image
    RUN_REF = "run-ref"          # a completed run of `ref_tool`; its `ref_output` is staged as `snapshot`
    AWS_PROFILE = "aws-profile"  # profile name on the executing host; never a credential
    ACCOUNT = "account"          # plain account name, `$`-suffixed for machine accounts; never a UPN or user:secret
    AWS_ACCOUNT = "aws-account"  # 12-digit account; target aws
    REGIONS = "regions"          # comma-separated cloud regions, 1..`maximum`
    ASSET = "asset"              # an existing inventory asset ID


@dataclass(frozen=True)
class Field:
    name: str
    kind: FieldKind
    label: str
    required: bool = True
    default: str = ""
    choices: tuple[str, ...] = ()
    minimum: int = 0
    maximum: int = 0
    snapshot: str = ""
    ref_tool: str = ""
    ref_output: str = ""
    # node-path only: the subfolder of the node's data root the value must stay under, e.g. "nuclei-templates".
    root: str = ""

    def __post_init__(self) -> None:
        if self.root and (self.kind is not FieldKind.NODE_PATH or PurePosixPath(self.root).is_absolute()
                          or ".." in PurePosixPath(self.root).parts):
            raise ValueError(f"Field {self.name}: root is a relative subfolder and only for node-path fields.")

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "kind": self.kind.value, "label": self.label, "required": self.required,
                "default": self.default, "choices": list(self.choices), "minimum": self.minimum, "maximum": self.maximum,
                "snapshot": self.snapshot, "ref_tool": self.ref_tool, "ref_output": self.ref_output, "root": self.root}


@dataclass(frozen=True)
class Task:
    """An entry in the task-first picker."""

    id: str
    label: str
    note: str


@dataclass
class RunContext:
    """Given to an in-process (native) step."""

    job: dict[str, Any]
    run_dir: Path
    checkpoint: Callable[..., None]
    save: Callable[[dict[str, Any]], None]

    @property
    def options(self) -> dict[str, Any]:
        return self.job["options"]


@dataclass(frozen=True)
class StepRecord:
    """What the console itself observed of one finished process step, carried in memory to publication.

    `check` is what the step's check returned (None without one); `streams` is each stream file's length as the
    executor's reader counted it when the step ended. Neither is ever read back from a file a tool can write.
    """

    check: Any = None
    streams: dict[str, int] = field(default_factory=dict)


@dataclass
class Provenance:
    """What the publish helpers recorded while a parser ran; confinement reads it, and no published field carries it.

    `anchors` holds the targets each note or relationship a helper made was collected from; `additions` holds what
    `PublishContext.append` added to a field, so confinement can tell it from any other change to that field.
    Entries keep their object, so an id stays that object's for the life of the record.
    """

    anchors: dict[int, tuple[Any, tuple[Target, ...]]] = field(default_factory=dict)
    additions: dict[tuple[int, str], tuple[Any, list[Any]]] = field(default_factory=dict)

    def anchor(self, item: Any, anchors: Iterable[Target]) -> None:
        self.anchors[id(item)] = (item, tuple(dict.fromkeys(anchors)))

    def anchors_of(self, item: Any) -> tuple[Target, ...]:
        entry = self.anchors.get(id(item))
        return entry[1] if entry is not None and entry[0] is item else ()

    def record(self, item: Any, name: str, pieces: Iterable[Any]) -> None:
        self.additions.setdefault((id(item), name), (item, []))[1].extend(pieces)

    def added(self, item: Any, name: str) -> list[Any]:
        """The text pieces (for a text field) or items (for a list field) recorded as appended to item.name."""
        entry = self.additions.get((id(item), name))
        return entry[1] if entry is not None and entry[0] is item else []


@dataclass
class PublishContext:
    """Given to `parse` under the publication lock; the engagement is saved afterwards only if no step raised.

    A parser adds assets, endpoints, notes and relationships only through asset_for, asset_by_id, endpoint, note and
    relationship, each naming the host or typed target the object came from; one outside `bounds` is refused and
    counted, never created. It extends a field of an object it did not create only through `append`. `steps` holds
    what the console observed of each process step, in order.
    """

    engagement: Engagement
    job: dict[str, Any]
    run_dir: Path
    result: dict[str, Any]
    targets: list[Target]
    files: list[str] = field(default_factory=list)
    # What published objects may be anchored to: the run's targets, or the typed scope for an import.
    scope_targets: list[Target] | None = None
    refused: int = 0
    steps: list[StepRecord] = field(default_factory=list)
    provenance: Provenance = field(default_factory=Provenance)

    @property
    def options(self) -> dict[str, Any]:
        return self.job["options"]

    @property
    def bounds(self) -> list[Target]:
        return self.targets if self.scope_targets is None else self.scope_targets

    def add_file(self, name: str) -> Path:
        """Declare a file written in the run directory as an evidence artifact."""
        self.files.append(name)
        return self.run_dir / name

    def refuse(self, count: int = 1) -> None:
        self.refused += count

    def admits(self, anchor: Target | str) -> bool:
        try:
            target = anchor if isinstance(anchor, Target) else scope.host_target(anchor)
        except ValueError:
            return False
        return scope.admitted(target, self.bounds, self.engagement.agent_controls.blocklist)

    def asset_for(self, host: str, *, name: str = "", tags: Iterable[str] = (), notes: str = "") -> Asset | None:
        """The asset at `host`, created if new; None when `host` is outside the bounds (a refused new asset counts)."""
        try:
            address = scope.host_target(host).value
        except ValueError:
            address = ""
        surface = self.engagement.attack_surface
        existing = next((asset for asset in surface.assets if asset.address in {host, address} and asset.address), None)
        if not address or not self.admits(address):
            if existing is None:
                self.refuse()
            return None
        if existing is not None:
            return existing
        asset = Asset(surface.next_asset_id(), name or f"Host {address}", AssetType.HOST, address, tags=list(tags),
                      notes=notes)
        surface.assets.append(asset)
        return asset

    def asset_by_id(self, asset_id: str) -> Asset | None:
        """An existing asset chosen by the operator, or None when its address is outside the bounds."""
        asset = self.engagement.attack_surface.find_asset(asset_id)
        return asset if self.admits(asset.address) else None

    def endpoint(self, asset: Asset, locator: str, *, method: str = "GET", auth_required: bool = True,
                 notes: str = "") -> Endpoint | None:
        """Add a path on `asset`. A full URL keeps its host, which must be the asset's own, and is stored as its path."""
        path = locator
        if "://" in locator or locator.startswith("//"):
            try:
                parts = urlsplit(locator)
            except ValueError:
                parts = None
            if parts is None or not _same_host(scope.host_of(locator), asset.address):
                self.refuse()
                return None
            path = urlunsplit(("", "", parts.path or "/", parts.query, parts.fragment))
        if not path.startswith("/") or path.startswith("//"):
            self.refuse()
            return None
        endpoint = Endpoint(path, method, auth_required, notes=notes)
        asset.endpoints.append(endpoint)
        return endpoint

    def note(self, title: str, detail: str, *, host: str | Target | Sequence[str | Target], source: str,
             tags: Iterable[str] = (), confidence: DiscoveryConfidence = DiscoveryConfidence.MEDIUM) -> DiscoveryNote | None:
        """Add a discovery note anchored at the host (or hosts, or typed target) it came from; refused when any is outside."""
        origins = [host] if isinstance(host, (str, Target)) else list(host)
        anchors: list[Target] = []
        for origin in origins:
            try:
                anchors.append(origin if isinstance(origin, Target) else scope.host_target(origin))
            except ValueError:
                anchors = []
                break
        if not anchors or not all(self.admits(anchor) for anchor in anchors):
            self.refuse()
            return None
        surface = self.engagement.attack_surface
        note = DiscoveryNote(surface.next_discovery_id(), title, detail, source=source, confidence=confidence,
                             tags=list(tags))
        surface.discovery_notes.append(note)
        self.provenance.anchor(note, anchors)
        return note

    def relationship(self, source: str, target: str, relationship_type: str, notes: str = "", *,
                     host: Target | None) -> Relationship | None:
        """Add a relationship collected from `host` (an AD domain, say); refused when that is outside the bounds.

        With no host (an import names none) it is published only if it names hosts and all of them are in scope.
        """
        if host is not None and not self.admits(host):
            self.refuse()
            return None
        item = Relationship(source, target, relationship_type, notes)
        self.engagement.attack_surface.relationships.append(item)
        if host is not None:
            self.provenance.anchor(item, (host,))
        return item

    def append(self, item: Any, name: str, addition: str | Iterable[str], *, separator: str = " ") -> None:
        """Extend a text field (after `separator` when it is not empty) or a list field, recording what was added.

        On an object that existed before the run only recorded additions are kept, and they are redacted like new
        text; any other change to its fields is restored.
        """
        current = getattr(item, name)
        if isinstance(current, str):
            if not isinstance(addition, str):
                raise TypeError(f"{name} is text; append a string.")
            pieces: list[Any] = [(separator if current and addition else "") + addition]
            setattr(item, name, current + pieces[0])
        else:
            if isinstance(addition, str):
                raise TypeError(f"{name} is a list; append an iterable of items.")
            pieces = list(addition)
            setattr(item, name, [*current, *pieces])
        self.provenance.record(item, name, pieces)


def _same_host(host: str, address: str) -> bool:
    try:
        return bool(host) and scope.host_target(host) == scope.host_target(address)
    except ValueError:
        return False


def parse_xml(path: Path) -> ElementTree.Element:
    """Parse a saved export, refusing entity declarations."""
    text = path.read_text(encoding="utf-8")
    if "<!ENTITY" in text:
        raise ValueError(f"{path.name}: XML with entity declarations is not imported.")
    return ElementTree.fromstring(text)


@dataclass(frozen=True)
class Adapter:
    """One registration per (tool, action).

    A run adapter supplies `native` (in-process, console host only), `processes`
    (executor-run), or neither when `parse` does all the work. `parse` runs under
    the publication lock and returns a summary merged into the result. `scrub`
    rewrites raw outputs before they are hashed, so secrets never become evidence.
    """

    tool: str
    action: str
    fields: tuple[Field, ...] = ()
    network: bool = False
    native: Callable[[RunContext], dict[str, Any]] | None = None
    processes: Callable[[dict[str, Any]], tuple[ProcessSpec, ...]] | None = None
    binaries: tuple[Binary, ...] = ()
    images: tuple[str, ...] = ()
    parse: Callable[[PublishContext], dict[str, Any]] | None = None
    scrub: Callable[[Path], None] | None = None
    followups: bool = True
    task: Task | None = None

    @property
    def remote(self) -> bool:
        return self.native is None and self.processes is not None


def origin_parts(value: str) -> tuple[str, str, int]:
    """(scheme, ip, port) of an IP-literal HTTP(S) origin."""
    parsed = urlsplit(value)
    try:
        hostname, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise ValueError("Invalid HTTP origin port.") from exc
    if (parsed.scheme not in {"http", "https"} or not hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in {"", "/"}):
        raise ValueError("Use an IP-based http(s) origin with an optional port, and no path, query or credentials.")
    return parsed.scheme, str(scope.parse_ip(hostname)), port or (443 if parsed.scheme == "https" else 80)


# green: nothing of note; amber: worth reading; red: a confirmed weakness or secret; grey: the run could not be rated.
OUTCOME_LEVELS = ("green", "amber", "red", "grey")
RED_SEVERITIES = frozenset({"critical", "high", "danger"})
AMBER_SEVERITIES = frozenset({"medium", "moderate", "low", "warn", "warning", "unknown"})


def outcome(level: str, headline: str) -> dict[str, str]:
    """The rating every run and import stores under "outcome", read by the report and the Tasks screen."""
    if level not in OUTCOME_LEVELS:
        raise ValueError(f"Outcome level must be one of {', '.join(OUTCOME_LEVELS)}.")
    return {"level": level, "headline": headline}


def severity_level(severities: Iterable[str]) -> str:
    """red for any critical or high, amber for any lesser or unrated one, green for informational or none."""
    names = {str(item).casefold() for item in severities}
    if names & RED_SEVERITIES:
        return "red"
    return "amber" if names & AMBER_SEVERITIES else "green"


# Worst first, for naming the highest severity a source reported.
SEVERITY_ORDER = ("critical", "high", "danger", "medium", "moderate", "warning", "warn", "low", "unknown")


def severity_rating(names: Iterable[str], noun: str, place: str) -> dict[str, str]:
    """A rating from the severities a source reported: green when it reported none or only informational ones."""
    found = [str(item).casefold() for item in names]
    level = severity_level(found)
    if not found:
        return outcome("green", f"No {noun} {place}.")
    if level == "green":
        return outcome("green", f"{counted(len(found), 'informational ' + noun)} {place}.")
    worst = next(name for name in SEVERITY_ORDER if name in found)
    return outcome(level, f"{counted(len(found), noun)} {place}, the highest {worst}.")


_IMPORTED = {"assets_added": "asset", "services_added": "service", "endpoints_added": "endpoint",
             "discovery_notes_added": "discovery note", "relationships_added": "relationship"}


def imported(summary: dict[str, Any], refused: int = 0) -> str:
    """What an import added, as words: "2 endpoints and 1 discovery note added", or "nothing added"."""
    parts = [counted(summary[key], noun) for key, noun in _IMPORTED.items() if summary.get(key)]
    if not parts:
        text = "nothing added"
    else:
        text = (", ".join(parts[:-1]) + " and " + parts[-1] if len(parts) > 1 else parts[0]) + " added"
    return text + (f"; {counted(refused, 'item')} outside scope refused" if refused else "")


def not_rated(label: str) -> Callable[[PublishContext, Path, dict[str, Any]], dict[str, str]]:
    """The rating of an import whose format carries no severity: grey, saying what it added."""
    def rate(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
        return outcome("grey", f"{label} imported: {imported(summary, context.refused)}; the format carries no severity.")
    return rate


def counted(number: int, noun: str) -> str:
    if number == 1:
        return f"{number} {noun}"
    return f"{number} {noun}{'es' if noun.endswith(('s', 'x', 'ch', 'sh')) else 's'}"


def _int(value: Any, label: str) -> int:
    try:
        return int(str(value).strip())
    except ValueError as exc:
        raise ValueError(f"{label} must be an integer.") from exc


PROFILE_RE = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
# No '@', ':' or whitespace, so "user@realm" and "user:secret" forms cannot pass as an account name.
ACCOUNT_RE = re.compile(r"(?=.{1,64}\Z)[A-Za-z0-9._-]+\$?")
REGION_RE = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]")
RUN_ID_RE = re.compile(r"[0-9a-f]{32}")


def normalize_field(item: Field, raw: Any, engagement: Engagement, runs: Any) -> tuple[Any, list[Target]]:
    """Validate one supplied value; returns the stored value and the targets it authorizes against scope."""
    if not isinstance(raw, (str, int)) or any(ord(character) < 32 for character in str(raw)):
        raise ValueError(f"{item.label} must be text without control characters.")
    text = str(raw).strip()
    kind = item.kind
    if kind is FieldKind.IP:
        target = scope.make_target(TargetKind.IP, text)
        return target.value, [target]
    if kind is FieldKind.CIDR:
        target = scope.make_target(TargetKind.CIDR, text)
        size = scope.parse_network(target.value).num_addresses
        if size > (item.maximum or 1):
            raise ValueError(f"{item.label} may cover at most {item.maximum or 1} addresses.")
        return target.value, [target]
    if kind is FieldKind.ORIGIN:
        _, address, _ = origin_parts(text)
        return text, [Target(TargetKind.IP, address)]
    if kind is FieldKind.PORTS:
        try:
            ports = [int(value) for value in text.split(",")]
        except ValueError as exc:
            raise ValueError("Ports must be a comma-separated list of integers.") from exc
        limit = item.maximum or 32
        if not 1 <= len(ports) <= limit or any(not 1 <= port <= 65535 for port in ports):
            raise ValueError(f"Choose 1 to {limit} individual ports between 1 and 65535.")
        return sorted(set(ports)), []
    if kind is FieldKind.PORT:
        port = _int(text, item.label)
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535.")
        return port, []
    if kind is FieldKind.INT:
        number = _int(text, item.label)
        if not item.minimum <= number <= item.maximum:
            raise ValueError(f"{item.label} must be between {item.minimum} and {item.maximum}.")
        return number, []
    if kind is FieldKind.CHOICE:
        if text not in item.choices:
            raise ValueError(f"{item.label} must be one of: {', '.join(item.choices)}.")
        return text, []
    if kind is FieldKind.SERVER_NAME:
        # Only the name the connection to the run's in-scope IP presents; nothing is resolved or reached by it.
        return scope.normalize_domain(text), []
    simple_targets = {FieldKind.DOMAIN: TargetKind.DOMAIN, FieldKind.AD_DOMAIN: TargetKind.AD,
                      FieldKind.K8S_NODE: TargetKind.K8S_NODE, FieldKind.NODE_PATH: TargetKind.PATH,
                      FieldKind.IMAGE: TargetKind.IMAGE, FieldKind.AWS_ACCOUNT: TargetKind.AWS}
    if kind in simple_targets:
        target = scope.make_target(simple_targets[kind], text)
        return target.value, [target]
    if kind is FieldKind.LOCAL_FILE:
        source = Path(text).expanduser().resolve()
        if not source.is_file() or source.stat().st_size > MAX_INPUT:
            raise ValueError("Select a regular local file no larger than 8 MiB.")
        return str(source), []
    if kind is FieldKind.RUN_REF:
        if not RUN_ID_RE.fullmatch(text):
            raise ValueError(f"{item.label} must be a tool run ID.")
        referenced = runs.get(text)
        if referenced["tool"] != item.ref_tool or referenced["status"] != "completed":
            raise ValueError(f"{item.label} must be a completed {item.ref_tool} run.")
        if item.ref_output not in referenced.get("outputs", {}):
            raise ValueError(f"Run {text} has no {item.ref_output} output.")
        return text, []
    if kind is FieldKind.AWS_PROFILE:
        if not PROFILE_RE.fullmatch(text) or text.startswith("-"):
            raise ValueError("Use a profile name, not a credential.")
        return text, []
    if kind is FieldKind.ACCOUNT:
        if not ACCOUNT_RE.fullmatch(text) or text.startswith("-"):
            raise ValueError(f"{item.label} must be a plain account name of 1 to 64 letters, digits, '.', '_' or '-', "
                             "optionally ending in '$'; credentials stay on the node.")
        return text, []
    if kind is FieldKind.REGIONS:
        regions = sorted({value.strip() for value in text.split(",")})
        if not 1 <= len(regions) <= (item.maximum or 4) or not all(REGION_RE.fullmatch(value) for value in regions):
            raise ValueError(f"Choose 1 to {item.maximum or 4} region names such as us-east-1.")
        return regions, []
    if kind is FieldKind.ASSET:
        if not any(asset.id == text for asset in engagement.attack_surface.assets):
            raise ValueError("Select an existing inventory asset.")
        return text, []
    raise ValueError(f"Unsupported field kind {kind.value}.")


def import_adapter(tool: str, function: Callable[..., dict[str, Any]], suffix: str, *,
                   rate: Callable[[PublishContext, Path, dict[str, Any]], dict[str, str]],
                   requires_asset: bool = False, task: Task | None = None, options: tuple[Field, ...] = ()) -> Adapter:
    """An import action: snapshot a saved export, then parse it into the engagement.

    `function(context, path[, asset_id])` publishes through the context's helpers, so imports carry provenance too;
    any further `options` reach it as context.options. `rate(context, path, summary)` rates what the file holds,
    whether or not publication kept it, the way the tool's run adapter rates a run.
    """
    snapshot = "input" + suffix
    fields: tuple[Field, ...] = (Field("path", FieldKind.LOCAL_FILE, "Saved output file", snapshot=snapshot),)
    if requires_asset:
        fields += (Field("asset_id", FieldKind.ASSET, "Inventory asset ID"),)
    fields += options

    def parse(context: PublishContext) -> dict[str, Any]:
        path = context.run_dir / snapshot
        args: list[Any] = [context, path]
        if requires_asset:
            args.append(context.options["asset_id"])
        summary = function(*args)
        return {"input_sha256": context.job["inputs"][snapshot], "bytes": path.stat().st_size,
                "import_summary": summary, "outcome": rate(context, path, summary)}

    return Adapter(tool, "import", fields=fields, parse=parse, task=task)
