from redteam_ai_toolkit.policy import CommandSafetyPolicy, ReviewDecision


def test_blocks_credential_dumping_terms() -> None:
    review = CommandSafetyPolicy().review("mimikatz sekurlsa::logonpasswords")

    assert review.decision is ReviewDecision.BLOCK
    assert review.reasons


def test_cautions_noisy_scanning_tools() -> None:
    review = CommandSafetyPolicy().review("nmap -sV 203.0.113.5")

    assert review.decision is ReviewDecision.CAUTION
    assert "scope" in " ".join(review.reasons).lower()


def test_allows_basic_local_commands() -> None:
    review = CommandSafetyPolicy().review("whoami")

    assert review.decision is ReviewDecision.ALLOW


def test_output_format_flags_do_not_trigger_disk_format_block() -> None:
    review = CommandSafetyPolicy().review("trivy fs --format json --output report.json .")

    assert review.decision is ReviewDecision.CAUTION
    assert not any("disk operations" in reason for reason in review.reasons)
