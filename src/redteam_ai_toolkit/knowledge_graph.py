from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from redteam_ai_toolkit.inventory import AttackSurface
from redteam_ai_toolkit.models import Engagement


@dataclass(frozen=True)
class KnowledgeNode:
    id: str
    label: str
    node_type: str
    confidence: str = "high"
    tags: list[str] = field(default_factory=list)
    summary: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeEdge:
    source: str
    target: str
    relationship: str
    confidence: str = "medium"
    evidence: list[str] = field(default_factory=list)
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeGraph:
    nodes: list[KnowledgeNode]
    edges: list[KnowledgeEdge]
    unknowns: list[str]
    priority_questions: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "nodes": [item.to_json() for item in self.nodes],
            "edges": [item.to_json() for item in self.edges],
            "unknowns": self.unknowns,
            "priority_questions": self.priority_questions,
        }

    @property
    def asset_count(self) -> int:
        return len([item for item in self.nodes if item.node_type == "asset"])

    @property
    def service_count(self) -> int:
        return len([item for item in self.nodes if item.node_type == "service"])

    @property
    def discovery_count(self) -> int:
        return len([item for item in self.nodes if item.node_type == "discovery"])


class KnowledgeGraphBuilder:
    """Build a living, lab-safe map from what the engagement already knows."""

    def build(self, engagement: Engagement) -> KnowledgeGraph:
        surface = engagement.attack_surface
        nodes: list[KnowledgeNode] = []
        edges: list[KnowledgeEdge] = []
        unknowns: list[str] = []
        priority_questions: list[str] = []

        nodes.extend(self._asset_nodes(surface, unknowns, priority_questions))
        edges.extend(self._service_edges(surface))
        edges.extend(self._endpoint_edges(surface))
        nodes.extend(self._persona_nodes(surface))
        edges.extend(self._relationship_edges(surface))
        nodes.extend(self._discovery_nodes(surface))
        edges.extend(self._discovery_edges(surface))
        nodes.extend(self._finding_nodes(engagement))
        edges.extend(self._finding_edges(engagement, surface))
        priority_questions.extend(self._global_questions(surface))

        return KnowledgeGraph(
            nodes=nodes,
            edges=edges,
            unknowns=dedupe(unknowns),
            priority_questions=dedupe(priority_questions),
        )

    def _asset_nodes(
        self,
        surface: AttackSurface,
        unknowns: list[str],
        priority_questions: list[str],
    ) -> list[KnowledgeNode]:
        nodes: list[KnowledgeNode] = []
        for asset in surface.assets:
            summary_parts = [asset.asset_type.value]
            if asset.address:
                summary_parts.append(asset.address)
            if asset.services:
                summary_parts.append(f"{len(asset.services)} services")
            if asset.endpoints:
                summary_parts.append(f"{len(asset.endpoints)} endpoints")
            if not asset.services and asset.asset_type.value in {"host", "web-app", "api"}:
                unknowns.append(f"{asset.id}: exposed services are not yet mapped")
                priority_questions.append(f"What expected services should {asset.name} expose?")
            if not asset.endpoints and asset.asset_type.value in {"web-app", "api"}:
                unknowns.append(f"{asset.id}: application routes or API operations are not yet mapped")
                priority_questions.append(f"Which authenticated and unauthenticated routes exist on {asset.name}?")
            nodes.append(
                KnowledgeNode(
                    id=asset.id,
                    label=asset.name,
                    node_type="asset",
                    confidence="high",
                    tags=list(asset.tags),
                    summary=" · ".join(summary_parts),
                )
            )
            for service in asset.services:
                service_id = service_node_id(asset.id, service)
                nodes.append(
                    KnowledgeNode(
                        id=service_id,
                        label=service.name or f"port {service.port}",
                        node_type="service",
                        confidence="medium" if service.product else "low",
                        tags=[str(service.port)] if service.port else [],
                        summary=service_summary(service),
                    )
                )
                if not service.product:
                    unknowns.append(f"{service_id}: product/version is unknown")
            for endpoint in asset.endpoints:
                endpoint_id = endpoint_node_id(asset.id, endpoint.path, endpoint.method)
                nodes.append(
                    KnowledgeNode(
                        id=endpoint_id,
                        label=f"{endpoint.method.upper()} {endpoint.path}",
                        node_type="endpoint",
                        confidence="medium",
                        tags=["auth-required" if endpoint.auth_required else "anonymous"],
                        summary=endpoint.notes or "Endpoint requires behavior validation.",
                    )
                )
        return nodes

    def _service_edges(self, surface: AttackSurface) -> list[KnowledgeEdge]:
        edges: list[KnowledgeEdge] = []
        for asset in surface.assets:
            for service in asset.services:
                edges.append(
                    KnowledgeEdge(
                        source=asset.id,
                        target=service_node_id(asset.id, service),
                        relationship="exposes-service",
                        confidence="high",
                        notes=service_summary(service),
                    )
                )
        return edges

    def _endpoint_edges(self, surface: AttackSurface) -> list[KnowledgeEdge]:
        edges: list[KnowledgeEdge] = []
        for asset in surface.assets:
            for endpoint in asset.endpoints:
                edges.append(
                    KnowledgeEdge(
                        source=asset.id,
                        target=endpoint_node_id(asset.id, endpoint.path, endpoint.method),
                        relationship="has-endpoint",
                        confidence="medium",
                        notes=endpoint.notes,
                    )
                )
        return edges

    def _persona_nodes(self, surface: AttackSurface) -> list[KnowledgeNode]:
        return [
            KnowledgeNode(
                id=f"persona:{persona.name}",
                label=persona.name,
                node_type="persona",
                confidence="high",
                tags=[persona.role],
                summary=persona.notes or persona.role,
            )
            for persona in surface.personas
        ]

    def _relationship_edges(self, surface: AttackSurface) -> list[KnowledgeEdge]:
        return [
            KnowledgeEdge(
                source=relationship.source,
                target=relationship.target,
                relationship=relationship.relationship_type,
                confidence="medium",
                notes=relationship.notes,
            )
            for relationship in surface.relationships
        ]

    def _discovery_nodes(self, surface: AttackSurface) -> list[KnowledgeNode]:
        return [
            KnowledgeNode(
                id=note.id,
                label=note.title,
                node_type="discovery",
                confidence=note.confidence.value,
                tags=list(note.tags),
                summary=note.detail,
            )
            for note in surface.discovery_notes
        ]

    def _discovery_edges(self, surface: AttackSurface) -> list[KnowledgeEdge]:
        edges: list[KnowledgeEdge] = []
        target = surface.assets[0].id if surface.assets else ""
        for note in surface.discovery_notes:
            if target:
                edges.append(
                    KnowledgeEdge(
                        source=note.id,
                        target=target,
                        relationship="observed-on",
                        confidence=note.confidence.value,
                        evidence=[note.source],
                    )
                )
        return edges

    def _finding_nodes(self, engagement: Engagement) -> list[KnowledgeNode]:
        return [
            KnowledgeNode(
                id=finding.id,
                label=finding.title,
                node_type="finding",
                confidence=finding.status.value if hasattr(finding.status, "value") else str(finding.status),
                tags=[finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)],
                summary=finding.summary,
            )
            for finding in engagement.findings
        ]

    def _finding_edges(self, engagement: Engagement, surface: AttackSurface) -> list[KnowledgeEdge]:
        edges: list[KnowledgeEdge] = []
        target = surface.assets[0].id if surface.assets else ""
        for finding in engagement.findings:
            for evidence_id in finding.evidence_ids:
                edges.append(
                    KnowledgeEdge(
                        source=finding.id,
                        target=evidence_id,
                        relationship="supported-by",
                        confidence="high",
                    )
                )
            if target:
                edges.append(
                    KnowledgeEdge(
                        source=finding.id,
                        target=target,
                        relationship="affects",
                        confidence="medium",
                    )
                )
        return edges

    def _global_questions(self, surface: AttackSurface) -> list[str]:
        questions: list[str] = []
        if surface.assets and not surface.personas:
            questions.append("Which lab personas or roles are available for authorization testing?")
        if len(surface.assets) > 1 and not surface.relationships:
            questions.append("Which trust relationships or data flows connect the discovered systems?")
        if not surface.discovery_notes:
            questions.append("What observations should be captured as discovery notes during the next pass?")
        return questions


def service_node_id(asset_id: str, service: Any) -> str:
    port = service.port if service.port is not None else "unknown"
    protocol = service.protocol or "tcp"
    return f"{asset_id}:service:{protocol}:{port}"


def endpoint_node_id(asset_id: str, path: str, method: str) -> str:
    safe_path = path.strip("/") or "root"
    return f"{asset_id}:endpoint:{method.upper()}:{safe_path}"


def service_summary(service: Any) -> str:
    parts = [service.protocol or "tcp"]
    if service.port is not None:
        parts.append(str(service.port))
    if service.product:
        parts.append(service.product)
    if service.notes:
        parts.append(service.notes)
    return " · ".join(parts)


def dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result
