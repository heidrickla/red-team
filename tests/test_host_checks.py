import json
from datetime import datetime, timedelta, timezone

from redteam_ai_toolkit.host_checks import load_checks, report_lines

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


def evidence(directory, name, data, *, captured=NOW):
    (directory / name).write_text(json.dumps({"captured_at": captured.isoformat(), "data": data}), encoding="utf-8")


def manifest(directory, *tools):
    path = directory / "checks.toml"
    path.write_text("\n".join(f'[[check]]\nasset = "server-a"\ntool = "{tool}"\nreport = "{tool}.json"\n'
                              for tool in tools), encoding="utf-8")
    return path


def test_reports_keep_inventory_separate_from_actionable_findings(tmp_path):
    path = manifest(tmp_path, "osquery", "ubuntu-security", "lynis", "conftest")
    evidence(tmp_path, "osquery.json", [{"name": "example-package", "version": "1.2"}])
    evidence(tmp_path, "ubuntu-security.json", {"summary": {"num_installed_packages": 1,
                                                            "num_standard_security_updates": 1,
                                                            "reboot_required": "yes"}})
    evidence(tmp_path, "lynis.json", "lynis_version=3.0.9\nlynis_tests_done=12\n"
             "warning[]=TEST-1234|Review permissions|internal detail\n")
    evidence(tmp_path, "conftest.json", [{"successes": 1, "failures": [{"msg": "Unexpected [public] route"}]}])

    inventory, patch, hardening, policy = load_checks(path, NOW)
    assert inventory["detail"] == "Recorded 1 installed package versions." and not inventory["findings"]
    assert patch["findings"] == ["1 standard security updates pending.",
                                 "A reboot is required to finish applying updates."]
    assert hardening["findings"] == ["TEST-1234: Review permissions"]
    assert policy["status"] == "findings"
    output = "\n".join(report_lines([inventory, patch, hardening, policy]))
    assert "Unexpected \\[public\\] route" in output
    assert "internal detail" not in output


def test_absent_stale_and_empty_provider_reports_do_not_pass(tmp_path):
    path = manifest(tmp_path, "osquery", "lynis", "conftest", "ubuntu-security")
    evidence(tmp_path, "lynis.json", "lynis_version=3.0.9", captured=NOW - timedelta(days=8))
    evidence(tmp_path, "conftest.json", [{"successes": 0}])
    evidence(tmp_path, "ubuntu-security.json", {"summary": {}}, captured=NOW + timedelta(hours=1))

    assert [item["status"] for item in load_checks(path, NOW)] == ["unavailable", "stale", "invalid", "invalid"]
    path.write_text('[[check]]\nasset = "host"\ntool = "osquery"\nreport = "../outside.json"\n', encoding="utf-8")
    assert load_checks(path, NOW)[0]["status"] == "invalid"
