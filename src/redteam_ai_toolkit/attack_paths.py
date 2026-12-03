from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.inventory import Asset, AssetType
from redteam_ai_toolkit.knowledge_graph import KnowledgeGraph, KnowledgeGraphBuilder
from redteam_ai_toolkit.models import Engagement


class AttackPathStatus(str, Enum):
    HYPOTHESIS = "hypothesis"
    NEEDS_EVIDENCE = "needs-evidence"
    READY_FOR_TEST_CASES = "ready-for-test-cases"


@dataclass(frozen=True)
class AttackPathStep:
    title: str
    rationale: str
    validation_action: str
    expected_evidence: list[str] = field(default_factory=list)
    safety_notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AttackPath:
    id: str
    title: str
    objective: str
    target_asset_id: str
    status: AttackPathStatus
    graph_node_ids: list[str]
    steps: list[AttackPathStep]
    unknowns: list[str] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["steps"] = [item.to_json() for item in self.steps]
        return data


class AttackPathPlanner:
    """Create lab-safe, evidence-first attack-path hypotheses from the knowledge graph."""

    def plan(self, engagement: Engagement, objective: str = "") -> list[AttackPath]:
        graph = KnowledgeGraphBuilder().build(engagement)
        objective = objective or "Identify plausible vulnerability chains for the current lab inventory."
        paths: list[AttackPath] = []

        for asset in engagement.attack_surface.assets:
            paths.extend(self._paths_for_asset(engagement, graph, asset, objective))

        if not paths:
            paths.append(self._discovery_bootstrap_path(graph, objective))

        return [
            self._with_id(index, path)
            for index, path in enumerate(paths, start=1)
        ]

    def _paths_for_asset(
        self,
        engagement: Engagement,
        graph: KnowledgeGraph,
        asset: Asset,
        objective: str,
    ) -> list[AttackPath]:
        paths: list[AttackPath] = []
        if asset.asset_type in {AssetType.WEB_APP, AssetType.API}:
            paths.append(self._web_authorization_path(engagement, graph, asset, objective))
            if asset.endpoints:
                paths.append(self._input_validation_path(graph, asset, objective))
        if asset.services:
            paths.append(self._service_exposure_path(graph, asset, objective))
        if not asset.services and not asset.endpoints:
            paths.append(self._asset_mapping_path(graph, asset, objective))
        return paths

    def _web_authorization_path(
        self,
        engagement: Engagement,
        graph: KnowledgeGraph,
        asset: Asset,
        objective: str,
    ) -> AttackPath:
        personas = engagement.attack_surface.personas
        persona_note = (
            "Compare at least two configured personas."
            if personas
            else "Define or import at least two lab personas before role comparison."
        )
        return AttackPath(
            id="",
            title=f"Authorization boundary review for {asset.name}",
            objective=objective,
            target_asset_id=asset.id,
            status=AttackPathStatus.NEEDS_EVIDENCE if not personas else AttackPathStatus.READY_FOR_TEST_CASES,
            graph_node_ids=[asset.id] + [f"persona:{item.name}" for item in personas],
            steps=[
                AttackPathStep(
                    title="Map protected workflows",
                    rationale="Authorization bugs usually hide where object ownership, role, tenant, or workflow state changes.",
                    validation_action="Inventory normal user-visible workflows and note the expected owner, role, and state checks.",
                    expected_evidence=["Route/API list", "Role matrix", "Expected access rules"],
                    safety_notes=["Use lab accounts and lab data only."],
                ),
                AttackPathStep(
                    title="Compare behavior across personas",
                    rationale=persona_note,
                    validation_action="Replay the same approved workflow with lower and higher privilege personas and compare response differences.",
                    expected_evidence=["Request/response pairs", "Screenshots or logs showing expected versus observed behavior"],
                    safety_notes=["Do not bypass authentication or collect secrets; validate using assigned lab identities."],
                ),
                AttackPathStep(
                    title="Convert confirmed divergence into test cases",
                    rationale="A reproducible authorization divergence is useful only when it can be retested after hardening.",
                    validation_action="Generate saved test cases for the smallest role/object/state difference.",
                    expected_evidence=["Minimal reproduction notes", "Retest checklist"],
                    safety_notes=["Pause for admin review before any command execution."],
                ),
            ],
            unknowns=[item for item in graph.unknowns if item.startswith(asset.id)][:4],
            stop_conditions=[
                "Target asset is no longer in the allowlist.",
                "The test would require credential theft, persistence, evasion, or destructive changes.",
                "The UI admin freezes or stops the engagement.",
            ],
        )

    def _input_validation_path(self, graph: KnowledgeGraph, asset: Asset, objective: str) -> AttackPath:
        endpoint_ids = [
            node.id
            for node in graph.nodes
            if node.node_type == "endpoint" and node.id.startswith(f"{asset.id}:")
        ]
        return AttackPath(
            id="",
            title=f"Input and state validation review for {asset.name}",
            objective=objective,
            target_asset_id=asset.id,
            status=AttackPathStatus.READY_FOR_TEST_CASES,
            graph_node_ids=[asset.id] + endpoint_ids,
            steps=[
                AttackPathStep(
                    title="Baseline known-good requests",
                    rationale="A baseline keeps exploratory testing grounded and makes deviations explainable.",
                    validation_action="Capture approved known-good requests for each interesting endpoint or workflow.",
                    expected_evidence=["Baseline request", "Baseline response", "Relevant application log line"],
                    safety_notes=["Keep requests low-rate and use reversible lab data."],
                ),
                AttackPathStep(
                    title="Vary one boundary at a time",
                    rationale="Single-variable changes make it clear whether input, object reference, role, or state caused the behavior.",
                    validation_action="Change one field, object reference, role, or state transition at a time and compare responses.",
                    expected_evidence=["Mutated request", "Observed response", "Difference from baseline"],
                    safety_notes=["Avoid payloads intended for command execution, persistence, evasion, or destructive effects."],
                ),
            ],
            unknowns=[item for item in graph.unknowns if item.startswith(asset.id)][:4],
            stop_conditions=[
                "Testing would alter non-lab data.",
                "Unexpected high-impact behavior appears; pause for admin decision.",
            ],
        )

    def _service_exposure_path(self, graph: KnowledgeGraph, asset: Asset, objective: str) -> AttackPath:
        service_ids = [
            node.id
            for node in graph.nodes
            if node.node_type == "service" and node.id.startswith(f"{asset.id}:")
        ]
        return AttackPath(
            id="",
            title=f"Exposed service review for {asset.name}",
            objective=objective,
            target_asset_id=asset.id,
            status=AttackPathStatus.NEEDS_EVIDENCE,
            graph_node_ids=[asset.id] + service_ids,
            steps=[
                AttackPathStep(
                    title="Confirm expected exposure",
                    rationale="Unexpected services are often the first useful hardening signal.",
                    validation_action="Compare observed open services against the lab system's intended role and document mismatches.",
                    expected_evidence=["Service inventory", "Owner expectation or system purpose"],
                    safety_notes=["Use non-invasive enumeration and admin-approved tooling only."],
                ),
                AttackPathStep(
                    title="Collect version and configuration hints",
                    rationale="Product/version metadata helps prioritize patching and configuration review.",
                    validation_action="Record banners, TLS metadata, HTTP headers, or tool output that identify product/version safely.",
                    expected_evidence=["Banner or metadata output", "Screenshot if applicable"],
                    safety_notes=["Do not attempt brute force, credential dumping, or exploit execution."],
                ),
            ],
            unknowns=[item for item in graph.unknowns if item.startswith(asset.id)][:4],
            stop_conditions=[
                "A service is outside the configured allowlist.",
                "Validation would require intrusive exploitation.",
            ],
        )

    def _asset_mapping_path(self, graph: KnowledgeGraph, asset: Asset, objective: str) -> AttackPath:
        return AttackPath(
            id="",
            title=f"Initial mapping path for {asset.name}",
            objective=objective,
            target_asset_id=asset.id,
            status=AttackPathStatus.HYPOTHESIS,
            graph_node_ids=[asset.id],
            steps=[
                AttackPathStep(
                    title="Map visible role and network context",
                    rationale="The agent needs basic context before it can reason about a meaningful path.",
                    validation_action="Identify expected system purpose, owner, reachable services, and visible app surfaces.",
                    expected_evidence=["System purpose note", "Approved service inventory", "Open questions"],
                    safety_notes=["Stay inside the allowlist and request approval before network actions."],
                )
            ],
            unknowns=[item for item in graph.unknowns if item.startswith(asset.id)][:4],
            stop_conditions=["The asset is removed from scope.", "The UI admin freezes or stops the engagement."],
        )

    def _discovery_bootstrap_path(self, graph: KnowledgeGraph, objective: str) -> AttackPath:
        return AttackPath(
            id="",
            title="Bootstrap discovery path",
            objective=objective,
            target_asset_id="",
            status=AttackPathStatus.HYPOTHESIS,
            graph_node_ids=[node.id for node in graph.nodes[:6]],
            steps=[
                AttackPathStep(
                    title="Define scoped lab targets",
                    rationale="Attack paths need at least one in-scope asset before the agent can reason concretely.",
                    validation_action="Add allowed IP addresses with /target or seed a lab example scenario.",
                    expected_evidence=["Allowed target list", "Environment profile"],
                    safety_notes=["Do not scan or touch systems outside the allowlist."],
                ),
                AttackPathStep(
                    title="Create initial inventory",
                    rationale="The knowledge graph builds on discovered services, endpoints, personas, and relationships.",
                    validation_action="Profile approved lab targets or import approved scan output.",
                    expected_evidence=["Asset records", "Discovery notes", "Open questions"],
                    safety_notes=["Require admin approval for tool execution."],
                ),
            ],
            unknowns=graph.unknowns[:6],
            stop_conditions=["No allowlisted targets exist.", "The UI admin freezes or stops the engagement."],
        )

    def _with_id(self, index: int, path: AttackPath) -> AttackPath:
        return AttackPath(
            id=f"ATP-{index:04d}",
            title=path.title,
            objective=path.objective,
            target_asset_id=path.target_asset_id,
            status=path.status,
            graph_node_ids=path.graph_node_ids,
            steps=path.steps,
            unknowns=path.unknowns,
            stop_conditions=path.stop_conditions,
        )
