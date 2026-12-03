from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class AssetType(str, Enum):
    WEB_APP = "web-app"
    API = "api"
    HOST = "host"
    DATABASE = "database"
    CLOUD_ACCOUNT = "cloud-account"
    KUBERNETES_CLUSTER = "kubernetes-cluster"
    ACTIVE_DIRECTORY = "active-directory"
    NETWORK_DEVICE = "network-device"
    OTHER = "other"


class DiscoveryConfidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class Service:
    name: str
    protocol: str = ""
    port: int | None = None
    product: str = ""
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Endpoint:
    path: str
    method: str = "GET"
    auth_required: bool = True
    role_hint: str = ""
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Persona:
    name: str
    role: str
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Relationship:
    source: str
    target: str
    relationship_type: str
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiscoveryNote:
    id: str
    title: str
    detail: str
    source: str = "manual"
    confidence: DiscoveryConfidence = DiscoveryConfidence.MEDIUM
    tags: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["confidence"] = self.confidence.value
        return data


@dataclass
class Asset:
    id: str
    name: str
    asset_type: AssetType
    address: str = ""
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    services: list[Service] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["asset_type"] = self.asset_type.value
        data["services"] = [item.to_json() for item in self.services]
        data["endpoints"] = [item.to_json() for item in self.endpoints]
        return data


@dataclass
class AttackSurface:
    assets: list[Asset] = field(default_factory=list)
    personas: list[Persona] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    discovery_notes: list[DiscoveryNote] = field(default_factory=list)

    def next_asset_id(self) -> str:
        return f"AST-{len(self.assets) + 1:04d}"

    def next_discovery_id(self) -> str:
        return f"DSC-{len(self.discovery_notes) + 1:04d}"

    def find_asset(self, asset_id: str) -> Asset:
        return next(item for item in self.assets if item.id == asset_id)

    def to_json(self) -> dict[str, Any]:
        return {
            "assets": [item.to_json() for item in self.assets],
            "personas": [item.to_json() for item in self.personas],
            "relationships": [item.to_json() for item in self.relationships],
            "discovery_notes": [item.to_json() for item in self.discovery_notes],
        }


def attack_surface_from_json(raw: dict[str, Any] | None) -> AttackSurface:
    raw = raw or {}
    surface = AttackSurface()
    surface.assets = [
        Asset(
            id=item["id"],
            name=item["name"],
            asset_type=AssetType(item.get("asset_type", AssetType.OTHER.value)),
            address=item.get("address", ""),
            tags=list(item.get("tags", [])),
            notes=item.get("notes", ""),
            services=[
                Service(
                    name=service["name"],
                    protocol=service.get("protocol", ""),
                    port=service.get("port"),
                    product=service.get("product", ""),
                    notes=service.get("notes", ""),
                )
                for service in item.get("services", [])
            ],
            endpoints=[
                Endpoint(
                    path=endpoint["path"],
                    method=endpoint.get("method", "GET"),
                    auth_required=bool(endpoint.get("auth_required", True)),
                    role_hint=endpoint.get("role_hint", ""),
                    notes=endpoint.get("notes", ""),
                )
                for endpoint in item.get("endpoints", [])
            ],
        )
        for item in raw.get("assets", [])
    ]
    surface.personas = [
        Persona(name=item["name"], role=item["role"], notes=item.get("notes", ""))
        for item in raw.get("personas", [])
    ]
    surface.relationships = [
        Relationship(
            source=item["source"],
            target=item["target"],
            relationship_type=item["relationship_type"],
            notes=item.get("notes", ""),
        )
        for item in raw.get("relationships", [])
    ]
    surface.discovery_notes = [
        DiscoveryNote(
            id=item["id"],
            title=item["title"],
            detail=item["detail"],
            source=item.get("source", "manual"),
            confidence=DiscoveryConfidence(item.get("confidence", DiscoveryConfidence.MEDIUM.value)),
            tags=list(item.get("tags", [])),
        )
        for item in raw.get("discovery_notes", [])
    ]
    return surface
