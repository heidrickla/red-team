from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.inventory import (
    Asset,
    AssetType,
    DiscoveryConfidence,
    DiscoveryNote,
    Endpoint,
    Persona,
)
from redteam_ai_toolkit.models import Engagement


class ScenarioCategory(str, Enum):
    AUTHORIZATION = "authorization"
    TENANT_ISOLATION = "tenant-isolation"
    INPUT_VALIDATION = "input-validation"
    FILE_HANDLING = "file-handling"
    BUSINESS_LOGIC = "business-logic"
    SESSION_STATE = "session-state"


@dataclass(frozen=True)
class Scenario:
    name: str
    category: ScenarioCategory
    summary: str
    learning_goal: str
    assets: list[Asset] = field(default_factory=list)
    personas: list[Persona] = field(default_factory=list)
    discovery_notes: list[DiscoveryNote] = field(default_factory=list)
    suggested_objectives: list[str] = field(default_factory=list)
    analyst_prompts: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["assets"] = [item.to_json() for item in self.assets]
        data["personas"] = [item.to_json() for item in self.personas]
        data["discovery_notes"] = [item.to_json() for item in self.discovery_notes]
        return data


class ScenarioRegistry:
    def __init__(self, scenarios: list[Scenario] | None = None) -> None:
        self._scenarios = {scenario.name: scenario for scenario in scenarios or default_scenarios()}

    def list(self, category: ScenarioCategory | None = None) -> list[Scenario]:
        scenarios = sorted(self._scenarios.values(), key=lambda item: (item.category.value, item.name))
        if category is None:
            return scenarios
        return [scenario for scenario in scenarios if scenario.category is category]

    def get(self, name: str) -> Scenario:
        try:
            return self._scenarios[name]
        except KeyError as exc:
            available = ", ".join(sorted(self._scenarios))
            raise KeyError(f"Unknown scenario '{name}'. Available scenarios: {available}") from exc


def seed_scenario(engagement: Engagement, scenario: Scenario) -> dict[str, list[str]]:
    """Copy scenario learning material into the engagement attack-surface model."""

    asset_ids: list[str] = []
    discovery_ids: list[str] = []
    existing_personas = {(item.name, item.role) for item in engagement.attack_surface.personas}

    for persona in scenario.personas:
        if (persona.name, persona.role) not in existing_personas:
            engagement.attack_surface.personas.append(persona)
            existing_personas.add((persona.name, persona.role))

    for asset in scenario.assets:
        cloned = Asset(
            id=engagement.attack_surface.next_asset_id(),
            name=asset.name,
            asset_type=asset.asset_type,
            address=asset.address,
            tags=list(asset.tags),
            notes=asset.notes,
            services=list(asset.services),
            endpoints=list(asset.endpoints),
        )
        engagement.attack_surface.assets.append(cloned)
        asset_ids.append(cloned.id)

    for note in scenario.discovery_notes:
        cloned_note = DiscoveryNote(
            id=engagement.attack_surface.next_discovery_id(),
            title=note.title,
            detail=note.detail,
            source=f"scenario:{scenario.name}",
            confidence=note.confidence,
            tags=list(note.tags),
        )
        engagement.attack_surface.discovery_notes.append(cloned_note)
        discovery_ids.append(cloned_note.id)

    return {"asset_ids": asset_ids, "discovery_ids": discovery_ids}


def default_scenarios() -> list[Scenario]:
    return [
        Scenario(
            name="project-object-ownership",
            category=ScenarioCategory.AUTHORIZATION,
            summary="A lower-privileged user can infer or retrieve metadata for another user's project.",
            learning_goal="Teach the agent to compare object ownership and role context across API calls.",
            assets=[
                Asset(
                    id="",
                    name="Project Portal",
                    asset_type=AssetType.WEB_APP,
                    address="https://project-portal.lab",
                    tags=["authz", "api"],
                    endpoints=[
                        Endpoint(path="/api/projects/{project_id}", method="GET", role_hint="viewer"),
                        Endpoint(path="/api/projects/{project_id}/members", method="GET", role_hint="owner"),
                    ],
                )
            ],
            personas=[
                Persona(name="alice", role="Project Owner"),
                Persona(name="bob", role="Viewer"),
            ],
            discovery_notes=[
                DiscoveryNote(
                    id="",
                    title="Viewer can request another project by numeric ID",
                    detail=(
                        "A viewer account receives project metadata for an object it does not own. "
                        "Follow-up should compare owner, viewer, and unauthenticated behavior."
                    ),
                    confidence=DiscoveryConfidence.MEDIUM,
                    tags=["idor", "object-ownership"],
                )
            ],
            suggested_objectives=[
                "Find object ownership authorization gaps in project APIs.",
                "Compare viewer and owner access to project metadata and membership routes.",
            ],
            analyst_prompts=[
                "Which object identifier changed between the owner and viewer request?",
                "Does the response expose sensitive metadata, or just a harmless existence signal?",
                "Can the issue be reproduced from a clean viewer session?",
            ],
        ),
        Scenario(
            name="tenant-boundary-reporting",
            category=ScenarioCategory.TENANT_ISOLATION,
            summary="A reporting dashboard may mix tenant-scoped filters with globally addressable report IDs.",
            learning_goal="Teach the agent to test tenant boundaries, not just user roles.",
            assets=[
                Asset(
                    id="",
                    name="Reporting Dashboard",
                    asset_type=AssetType.WEB_APP,
                    address="https://reports.lab",
                    tags=["tenant-isolation", "reports"],
                    endpoints=[
                        Endpoint(path="/api/reports", method="GET", role_hint="tenant-user"),
                        Endpoint(path="/api/reports/{report_id}/export", method="POST", role_hint="tenant-admin"),
                    ],
                )
            ],
            personas=[
                Persona(name="tenant-a-admin", role="Tenant A Admin"),
                Persona(name="tenant-b-user", role="Tenant B User"),
            ],
            discovery_notes=[
                DiscoveryNote(
                    id="",
                    title="Report export uses report ID without obvious tenant context",
                    detail=(
                        "The export workflow appears to rely on a report identifier. Follow-up should confirm "
                        "whether tenant context is enforced server-side for cross-tenant IDs."
                    ),
                    confidence=DiscoveryConfidence.LOW,
                    tags=["tenant", "export"],
                )
            ],
            suggested_objectives=[
                "Validate tenant isolation around report listing and export workflows.",
                "Compare report access across Tenant A and Tenant B personas.",
            ],
            analyst_prompts=[
                "Is tenant ID derived from session context or request-controlled input?",
                "Do errors reveal whether another tenant's report exists?",
                "Is exported data different from visible dashboard data?",
            ],
        ),
        Scenario(
            name="file-upload-validation",
            category=ScenarioCategory.FILE_HANDLING,
            summary="A document upload feature needs validation around type, storage, retrieval, and permissions.",
            learning_goal="Teach the agent to examine upload lifecycle controls and evidence needs.",
            assets=[
                Asset(
                    id="",
                    name="Document Center",
                    asset_type=AssetType.WEB_APP,
                    address="https://docs.lab",
                    tags=["upload", "storage"],
                    endpoints=[
                        Endpoint(path="/api/documents", method="POST", role_hint="editor"),
                        Endpoint(path="/api/documents/{document_id}", method="GET", role_hint="viewer"),
                    ],
                )
            ],
            personas=[
                Persona(name="editor", role="Editor"),
                Persona(name="viewer", role="Viewer"),
            ],
            discovery_notes=[
                DiscoveryNote(
                    id="",
                    title="Upload response exposes storage metadata",
                    detail=(
                        "The upload response includes storage-facing metadata. Follow-up should determine whether "
                        "it reveals implementation details, access paths, or cross-user document references."
                    ),
                    confidence=DiscoveryConfidence.MEDIUM,
                    tags=["upload", "metadata"],
                )
            ],
            suggested_objectives=[
                "Explore upload validation and document retrieval permissions.",
                "Check whether viewer accounts can access editor-uploaded documents outside intended sharing rules.",
            ],
            analyst_prompts=[
                "What file metadata is returned to the client?",
                "Are uploaded files retrieved through app authorization or direct storage links?",
                "Can a non-owner infer or retrieve another user's document?",
            ],
        ),
        Scenario(
            name="checkout-state-transition",
            category=ScenarioCategory.BUSINESS_LOGIC,
            summary="A checkout workflow may trust client-visible state transitions too much.",
            learning_goal="Teach the agent to test state and workflow order, not only individual endpoints.",
            assets=[
                Asset(
                    id="",
                    name="Lab Storefront",
                    asset_type=AssetType.WEB_APP,
                    address="https://store.lab",
                    tags=["business-logic", "state"],
                    endpoints=[
                        Endpoint(path="/api/cart", method="POST", role_hint="customer"),
                        Endpoint(path="/api/checkout/quote", method="POST", role_hint="customer"),
                        Endpoint(path="/api/checkout/confirm", method="POST", role_hint="customer"),
                    ],
                )
            ],
            personas=[
                Persona(name="customer", role="Customer"),
                Persona(name="support", role="Support Agent"),
            ],
            discovery_notes=[
                DiscoveryNote(
                    id="",
                    title="Checkout confirmation has separate quote and confirm steps",
                    detail=(
                        "The workflow separates quote generation from confirmation. Follow-up should test whether "
                        "server-side confirmation recalculates state and price using lab data."
                    ),
                    confidence=DiscoveryConfidence.LOW,
                    tags=["workflow", "state"],
                )
            ],
            suggested_objectives=[
                "Explore checkout state transitions and server-side recalculation behavior.",
                "Compare normal and out-of-order workflow steps using lab-only test data.",
            ],
            analyst_prompts=[
                "Which values are server-derived versus client-submitted?",
                "Can confirmation occur without the expected prior state?",
                "Does the server recalculate totals at the final trust boundary?",
            ],
        ),
    ]
