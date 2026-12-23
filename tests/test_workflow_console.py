import http.client
import json
import threading
from copy import deepcopy

import pytest

from redteam_ai_toolkit.guided_workflow import current_target, target_choices, workflow_from_json, workflow_signatures, workflow_snapshot
from redteam_ai_toolkit.inventory import Asset, AssetType
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import _generate_guided_report, create_server, engagement_payload
from redteam_ai_toolkit.workflow_actions import save_workflow_card


@pytest.fixture
def workspace(tmp_path):
    save_engagement(tmp_path, Engagement('Workflow QA', 'Avery'))
    return tmp_path


def save(workspace, kind, **fields):
    return save_workflow_card(workspace, {'kind':kind, 'fields':fields})


def test_scope_card_saves_explicit_details_without_confirmation_or_execution(workspace):
    before = load_engagement(workspace)
    save(workspace, 'scope', objective='Inspect service metadata', target='127.0.0.1')
    after = load_engagement(workspace)
    assert after.rules_of_engagement.allowed_assets == ['127.0.0.1']
    assert after.guided_workflow.objective == 'Inspect service metadata'
    assert current_target(after) == '127.0.0.1'
    assert not after.guided_workflow.checkpoints
    assert after.agent_controls == before.agent_controls
    assert not LiveTools(workspace).list()


def test_scope_card_invalid_target_rolls_back_entire_save(workspace):
    before = load_engagement(workspace).to_json()
    with pytest.raises(ValueError):
        save(workspace, 'scope', objective='Must not survive', target='not-an-ip')
    assert load_engagement(workspace).to_json() == before


def test_explicit_target_cannot_override_blocklist(workspace):
    engagement = load_engagement(workspace)
    engagement.agent_controls.blocklist.append('127.0.0.0/8')
    save_engagement(workspace, engagement)
    with pytest.raises(ValueError, match='blocklisted'):
        save(workspace, 'scope', target='127.0.0.1')
    assert load_engagement(workspace).to_json() == engagement.to_json()


def test_context_is_persistent_and_does_not_grant_scope_or_invalidate_reviews(workspace):
    engagement = load_engagement(workspace)
    engagement.rules_of_engagement.allowed_assets = ['127.0.0.1', '127.0.0.2']
    save_engagement(workspace, engagement)
    before = workflow_signatures(engagement)
    assert current_target(engagement) == ''
    assert workflow_snapshot(engagement)['target_ambiguous']
    save(workspace, 'context', target='127.0.0.2')
    saved = load_engagement(workspace)
    assert current_target(saved) == '127.0.0.2'
    assert workflow_signatures(saved) == before
    with pytest.raises(ValueError):
        save(workspace, 'context', target='192.0.2.10')
    assert load_engagement(workspace).rules_of_engagement == engagement.rules_of_engagement


def test_choices_include_only_authorized_known_ips_and_never_enumerate_cidr(workspace):
    engagement = load_engagement(workspace)
    engagement.rules_of_engagement.allowed_assets = ['127.0.0.0/8', '192.0.2.1']
    engagement.attack_surface.assets = [Asset('AST-1', 'Known', AssetType.HOST, '127.0.0.2'), Asset('AST-2', 'Outside', AssetType.HOST, '203.0.113.1')]
    assert target_choices(engagement) == ['127.0.0.2', '192.0.2.1']
    engagement.guided_workflow.selected_target = '127.0.0.2'
    engagement.agent_controls.blocklist.append('127.0.0.2')
    assert current_target(engagement) == ''  # Do not switch to the other target silently.


def test_single_target_context_is_available_without_mutating_get(workspace):
    engagement = load_engagement(workspace)
    engagement.rules_of_engagement.allowed_assets = ['::1']
    before = deepcopy(engagement.to_json())
    assert workflow_snapshot(engagement)['current_target'] == '::1'
    assert engagement.to_json() == before


@pytest.mark.parametrize('kind,fields', [
    ('scope', {'objective':'No'}), ('context',{'target':'127.0.0.1'}),
    ('evidence',{'title':'No','source':'manual','content':'No'}),
    ('finding',{'title':'No','severity':'Info','evidence_ids':[]}),
    ('logging',{'url':'https://logs.test/ingest'}),
    ('report-evidence',{'evidence_id':'EVD-0001','included':True}),
])
@pytest.mark.parametrize('flag', ['frozen','stopped'])
def test_every_save_obeys_freeze_stop(workspace, kind, fields, flag):
    engagement = load_engagement(workspace)
    setattr(engagement.agent_controls,flag,True)
    save_engagement(workspace,engagement)
    with pytest.raises(PermissionError):
        save(workspace, kind, **fields)
    assert load_engagement(workspace).to_json() == engagement.to_json()


def test_workflow_cards_require_configured_admin(workspace):
    engagement = load_engagement(workspace)
    engagement.operator = 'Not Avery'
    save_engagement(workspace,engagement)
    with pytest.raises(PermissionError):
        save(workspace,'scope',objective='Not authorized')


def test_cards_reject_unknown_fields_instead_of_overwriting_controls(workspace):
    before = load_engagement(workspace).to_json()
    with pytest.raises(ValueError):
        save(workspace,'scope',objective='Metadata review',allow_tool_execution=True)
    with pytest.raises(ValueError):
        save(workspace,'execute',target='127.0.0.1')
    assert load_engagement(workspace).to_json() == before


def test_evidence_to_finding_to_report_preserves_links_and_target(workspace):
    save(workspace,'scope',objective='Metadata review',target='127.0.0.1')
    result = save(workspace,'evidence',title='Header note',source='Manual QA',content='Synthetic observation',target='127.0.0.1')
    evidence_id = result['saved_id']
    result = save(workspace,'finding',title='Needs analyst review',severity='Info',evidence_ids=[evidence_id])
    after = load_engagement(workspace)
    assert after.findings[0].evidence_ids == [evidence_id]
    assert after.findings[0].status.value == 'Drafted'
    assert after.guided_workflow.evidence_targets[evidence_id] == '127.0.0.1'
    before = workflow_signatures(after)
    save(workspace,'report-evidence',evidence_id=evidence_id,included=True)
    after = load_engagement(workspace)
    signatures = workflow_signatures(after)
    assert signatures['report'] != before['report']
    assert {k:v for k,v in signatures.items() if k != 'report'} == {k:v for k,v in before.items() if k != 'report'}
    report = generate_markdown_report(after)
    assert '## Selected Evidence' in report and '> Synthetic observation' in report
    assert 'Target: 127.0.0.1' in report and evidence_id in report
    save(workspace,'report-evidence',evidence_id=evidence_id,included=True)
    assert load_engagement(workspace).guided_workflow.report_evidence_ids == [evidence_id]
    save(workspace,'report-evidence',evidence_id=evidence_id,included=False)
    assert '## Selected Evidence' not in generate_markdown_report(load_engagement(workspace))


def test_invalid_evidence_links_do_not_create_findings(workspace):
    with pytest.raises(ValueError):
        save(workspace,'finding',title='Unsupported',severity='High',evidence_ids=['EVD-missing'])
    with pytest.raises(ValueError):
        save(workspace,'report-evidence',evidence_id='EVD-missing',included=True)
    assert not load_engagement(workspace).findings


def test_report_header_redaction_is_optional_and_reopens_report_review(workspace):
    content = (
        "HTTP/1.1 200 OK\r\n"
        "Authorization: Bearer synthetic-value\r\n"
        "\tsynthetic-continuation\r\n"
        "  cOoKiE: synthetic-cookie\r\n"
        "  Content-Type: text/plain\r\n"
        "< Set-Cookie: synthetic-session\r\n"
        "> X-API-KEY: synthetic-key\r\n"
        "\r\n"
        "Response observation"
    )
    evidence_id = save(workspace, "evidence", title="HTTP transcript", source="QA", content=content)["saved_id"]
    save(workspace, "report-evidence", evidence_id=evidence_id, included=True)
    original = load_engagement(workspace)
    assert original.guided_workflow.redact_report_headers is True
    before = workflow_signatures(original)
    _generate_guided_report(workspace)
    preview = engagement_payload(workspace)["report_preview"]
    assert "synthetic-" not in preview
    assert "Authorization: [redacted]" in preview
    assert "cOoKiE: [redacted]" in preview
    assert "< Set-Cookie: [redacted]" in preview
    assert "> X-API-KEY: [redacted]" in preview
    assert "Content-Type: text/plain" in preview and "Response observation" in preview

    with pytest.raises(ValueError, match="true or false"):
        save(workspace, "report-options", redact_report_headers="false")
    assert engagement_payload(workspace)["report_preview"] == preview

    save(workspace, "report-options", redact_report_headers=False)
    after = load_engagement(workspace)
    assert after.guided_workflow.redact_report_headers is False
    assert after.evidence[0].content == content
    signatures = workflow_signatures(after)
    assert signatures["report"] != before["report"]
    assert {key: signatures[key] for key in ("scope", "evidence", "findings")} == {
        key: before[key] for key in ("scope", "evidence", "findings")
    }
    assert engagement_payload(workspace)["report_preview"] == ""
    _generate_guided_report(workspace)
    assert "Authorization: Bearer synthetic-value" in engagement_payload(workspace)["report_preview"]


def test_an_engagement_saved_before_the_redaction_option_loads_with_it_on():
    stored = Engagement("Older", "admin").guided_workflow.to_json()
    del stored["redact_report_headers"]
    assert workflow_from_json(stored).redact_report_headers is True


def test_server_settings_cards_do_not_activate_connections(workspace):
    before = load_engagement(workspace)
    save(workspace,'ollama',url='http://127.0.0.1:11434',name='QA server',model='qa-model')
    save(workspace,'logging',url='https://logs.example.test/ingest')
    after = load_engagement(workspace)
    assert after.ai_settings.provider_type == before.ai_settings.provider_type
    assert after.ai_settings.default_ollama_instance_id == before.ai_settings.default_ollama_instance_id
    assert after.log_server.enabled == before.log_server.enabled
    assert after.log_server.verify_tls == before.log_server.verify_tls
    assert after.log_server.url == 'https://logs.example.test/ingest'


def test_primary_action_comes_from_same_phase_snapshot(workspace):
    snapshot = workflow_snapshot(load_engagement(workspace))
    assert snapshot['primary_action'] == {'label':'Set objective','editor':'scope'}
    assert len(snapshot['stages']) == 5
    save(workspace,'scope',objective='Review',target='127.0.0.1')
    snapshot = workflow_snapshot(load_engagement(workspace))
    assert snapshot['primary_action']['command'] == '/confirm-scope'
    assert snapshot['missing'] == []


def test_real_http_card_save_is_wired_and_cross_origin_denied(workspace):
    server = create_server(workspace,'127.0.0.1',0)
    thread = threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1',server.server_address[1],timeout=5)
    try:
        body = json.dumps({'kind':'scope','fields':{'objective':'HTTP QA','target':'127.0.0.1'}})
        token = server.session_token
        connection.request('POST','/api/workflow-save',body,{'Content-Type':'application/json','Origin':'https://untrusted.test','X-RedTeam-Token':token})
        response = connection.getresponse()
        response.read()
        assert response.status == 400  # Existing console API uses one validation-error status.
        connection.request('POST','/api/workflow-save',body,{'Content-Type':'application/json','X-RedTeam-Token':token})
        response = connection.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload['workflow']['current_target'] == '127.0.0.1'
        assert not payload['tool_runs']
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)
