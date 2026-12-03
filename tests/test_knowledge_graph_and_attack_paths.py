from pathlib import Path

from redteam_ai_toolkit.attack_paths import AttackPathPlanner, AttackPathStatus
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryNote, Endpoint, Persona, Service
from redteam_ai_toolkit.knowledge_graph import KnowledgeGraphBuilder
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message


def demo_engagement() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.attack_surface.assets.append(
        Asset(
            id="AST-0001",
            name="Control Center",
            asset_type=AssetType.WEB_APP,
            address="203.0.113.12",
            services=[Service(name="https", protocol="tcp", port=443, product="nginx")],
            endpoints=[Endpoint(path="/api/projects/{id}", method="GET", auth_required=True)],
        )
    )
    engagement.attack_surface.personas.append(Persona(name="viewer", role="Viewer"))
    engagement.attack_surface.personas.append(Persona(name="admin", role="Administrator"))
    engagement.attack_surface.discovery_notes.append(
        DiscoveryNote(
            id="DSC-0001",
            title="Project metadata leak",
            detail="Viewer role may be able to request project metadata by numeric ID.",
            tags=["authorization", "object-ownership"],
        )
    )
    return engagement


def test_knowledge_graph_maps_assets_services_endpoints_and_discoveries() -> None:
    graph = KnowledgeGraphBuilder().build(demo_engagement())

    node_ids = {node.id for node in graph.nodes}
    edge_types = {edge.relationship for edge in graph.edges}

    assert "AST-0001" in node_ids
    assert "AST-0001:service:tcp:443" in node_ids
    assert "AST-0001:endpoint:GET:api/projects/{id}" in node_ids
    assert "DSC-0001" in node_ids
    assert "persona:viewer" in node_ids
    assert "exposes-service" in edge_types
    assert "has-endpoint" in edge_types
    assert "observed-on" in edge_types
    assert graph.asset_count == 1
    assert graph.service_count == 1
    assert graph.discovery_count == 1


def test_knowledge_graph_tracks_unknowns_and_priority_questions() -> None:
    engagement = Engagement(name="Sparse Lab", operator="Avery")
    engagement.attack_surface.assets.append(
        Asset(id="AST-0001", name="Unknown Host", asset_type=AssetType.HOST, address="203.0.113.20")
    )

    graph = KnowledgeGraphBuilder().build(engagement)

    assert any("exposed services are not yet mapped" in item for item in graph.unknowns)
    assert any("expected services" in item for item in graph.priority_questions)


def test_attack_path_planner_builds_safe_validation_paths_from_graph() -> None:
    paths = AttackPathPlanner().plan(demo_engagement(), objective="Validate object ownership boundaries")

    titles = {path.title for path in paths}
    combined_steps = " ".join(
        step.validation_action
        for path in paths
        for step in path.steps
    ).lower()
    combined_stops = " ".join(
        stop
        for path in paths
        for stop in path.stop_conditions
    ).lower()

    assert "Authorization boundary review for Control Center" in titles
    assert "Input and state validation review for Control Center" in titles
    assert "Exposed service review for Control Center" in titles
    assert all(path.id.startswith("ATP-") for path in paths)
    assert any(path.status == AttackPathStatus.READY_FOR_TEST_CASES for path in paths)
    assert "compare" in combined_steps
    assert "persistence" in combined_stops
    assert "destructive" in combined_stops


def test_chat_exposes_graph_and_attack_path_planning(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])
    main(
        [
            "add-inventory-asset",
            str(tmp_path),
            "--name",
            "Control Center",
            "--type",
            "web-app",
            "--address",
            "203.0.113.12",
        ]
    )

    graph_response = handle_chat_message(tmp_path, "/graph")
    path_response = handle_chat_message(tmp_path, "/attack-path Validate authorization")
    engagement = load_engagement(tmp_path)

    assert graph_response.mode == "knowledge-graph"
    assert "assets" in graph_response.summary
    assert path_response.mode == "attack-paths"
    assert path_response.warnings
    assert engagement.audit_log[-2]["action"] == "chat-build-knowledge-graph"
    assert engagement.audit_log[-1]["action"] == "chat-plan-attack-paths"
