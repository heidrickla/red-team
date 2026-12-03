from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.inventory import Asset, AssetType, AttackSurface
from redteam_ai_toolkit.models import Engagement


class TestCaseCategory(str, Enum):
    AUTHORIZATION = "authorization"
    AUTHENTICATION = "authentication"
    INPUT_VALIDATION = "input-validation"
    BUSINESS_LOGIC = "business-logic"
    SESSION_STATE = "session-state"
    DISCOVERY_FOLLOWUP = "discovery-followup"


class TestCaseStatus(str, Enum):
    __test__ = False

    DRAFT = "draft"
    QUEUED = "queued"
    RUNNING = "running"
    EVIDENCE_NEEDED = "evidence-needed"
    PASSED = "passed"
    FAILED = "failed"
    FINDING_CREATED = "finding-created"


@dataclass
class TestCase:
    __test__ = False

    id: str
    title: str
    category: TestCaseCategory
    objective: str
    target_asset_id: str
    preconditions: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    evidence_targets: list[str] = field(default_factory=list)
    source_discovery_ids: list[str] = field(default_factory=list)
    status: TestCaseStatus = TestCaseStatus.DRAFT

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["status"] = self.status.value if isinstance(self.status, TestCaseStatus) else self.status
        return data


def test_case_from_json(raw: dict[str, Any]) -> TestCase:
    return TestCase(
        id=raw["id"],
        title=raw["title"],
        category=TestCaseCategory(raw["category"]),
        objective=raw["objective"],
        target_asset_id=raw.get("target_asset_id", ""),
        preconditions=list(raw.get("preconditions", [])),
        steps=list(raw.get("steps", [])),
        evidence_targets=list(raw.get("evidence_targets", [])),
        source_discovery_ids=list(raw.get("source_discovery_ids", [])),
        status=TestCaseStatus(raw.get("status", TestCaseStatus.DRAFT.value)),
    )


class TestCaseGenerator:
    """Generate lab discovery tests from the current attack-surface model."""

    def generate(self, engagement: Engagement, objective: str = "") -> list[TestCase]:
        surface = engagement.attack_surface
        test_cases: list[TestCase] = []
        for asset in surface.assets:
            test_cases.extend(self._asset_tests(surface, asset, objective))
        test_cases.extend(self._discovery_followups(surface))
        return [
            self._with_id(index, test_case)
            for index, test_case in enumerate(test_cases, start=1)
        ]

    def _asset_tests(
        self,
        surface: AttackSurface,
        asset: Asset,
        objective: str,
    ) -> list[TestCase]:
        tests: list[TestCase] = []
        personas = surface.personas or []
        persona_names = ", ".join(f"{item.name} ({item.role})" for item in personas)
        if asset.asset_type in {AssetType.WEB_APP, AssetType.API}:
            if personas:
                tests.append(
                    TestCase(
                        id="",
                        title=f"Compare role access across {asset.name}",
                        category=TestCaseCategory.AUTHORIZATION,
                        objective=(
                            "Check whether lower-privileged personas can access or modify objects, "
                            "routes, or API operations intended for another role."
                        ),
                        target_asset_id=asset.id,
                        preconditions=[f"Configured personas: {persona_names}"],
                        steps=[
                            "Authenticate as the lowest-privileged persona.",
                            "Exercise normal read-only workflow for the target feature.",
                            "Repeat the same request or workflow as a higher-privileged persona.",
                            "Compare object IDs, ownership checks, status codes, redirects, and response bodies.",
                        ],
                        evidence_targets=[
                            "Request/response pairs for each persona.",
                            "Expected versus observed authorization behavior.",
                            "Object or tenant ownership context.",
                        ],
                    )
                )
            for endpoint in asset.endpoints:
                tests.append(
                    TestCase(
                        id="",
                        title=f"Probe {endpoint.method.upper()} {endpoint.path}",
                        category=TestCaseCategory.INPUT_VALIDATION,
                        objective=f"Explore validation and state behavior for {endpoint.method.upper()} {endpoint.path}.",
                        target_asset_id=asset.id,
                        preconditions=[
                            "Use lab data only.",
                            f"Authentication required: {endpoint.auth_required}",
                        ],
                        steps=[
                            "Send a known-good request first and save the baseline.",
                            "Vary one parameter, object reference, or state value at a time.",
                            "Compare status code, response body, server-side logs, and visible UI effects.",
                            "Record the smallest reproducible case if behavior diverges from expectations.",
                        ],
                        evidence_targets=[
                            "Baseline request and response.",
                            "Mutated request and response.",
                            "Application log excerpt or screenshot if available.",
                        ],
                    )
                )
        if asset.services:
            tests.append(
                TestCase(
                    id="",
                    title=f"Review exposed services for {asset.name}",
                    category=TestCaseCategory.DISCOVERY_FOLLOWUP,
                    objective="Determine whether discovered services are expected and safely configured.",
                    target_asset_id=asset.id,
                    preconditions=["Service inventory exists for the asset."],
                    steps=[
                        "Confirm each service is expected for this lab system.",
                        "Record product/version metadata where visible.",
                        "Check whether unauthenticated access exposes sensitive metadata.",
                    ],
                    evidence_targets=[
                        "Service list with protocol, port, and product/version.",
                        "Screenshots or command output for unexpected exposure.",
                    ],
                )
            )
        if objective:
            tests.append(
                TestCase(
                    id="",
                    title=f"Objective-driven exploration for {asset.name}",
                    category=TestCaseCategory.BUSINESS_LOGIC,
                    objective=objective,
                    target_asset_id=asset.id,
                    preconditions=["Target is in the lab scope."],
                    steps=[
                        "Map the feature, state transition, or trust boundary related to the objective.",
                        "Identify normal, edge, and forbidden paths.",
                        "Test one role, state, or ownership dimension at a time.",
                    ],
                    evidence_targets=[
                        "Feature map or workflow notes.",
                        "Observed boundary behavior.",
                        "Minimal reproduction steps for any issue.",
                    ],
                )
            )
        return tests

    def _discovery_followups(self, surface: AttackSurface) -> list[TestCase]:
        tests: list[TestCase] = []
        target_asset_id = surface.assets[0].id if surface.assets else ""
        for note in surface.discovery_notes:
            tests.append(
                TestCase(
                    id="",
                    title=f"Follow up discovery: {note.title}",
                    category=TestCaseCategory.DISCOVERY_FOLLOWUP,
                    objective=note.detail,
                    target_asset_id=target_asset_id,
                    preconditions=[f"Discovery confidence: {note.confidence.value}"],
                    steps=[
                        "Reproduce the observation from a clean session.",
                        "Identify the affected role, tenant, object, endpoint, or service.",
                        "Capture evidence that confirms or disproves security impact.",
                    ],
                    evidence_targets=[
                        "Original discovery note.",
                        "Reproduction evidence.",
                        "Impact or non-impact rationale.",
                    ],
                    source_discovery_ids=[note.id],
                )
            )
        return tests

    def _with_id(self, index: int, test_case: TestCase) -> TestCase:
        test_case.id = f"TST-{index:04d}"
        return test_case
