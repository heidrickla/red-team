"""Properties of the built-in and import ratings, checked against this file's own statement of the vocabularies."""
import re

from hypothesis import given, settings
from hypothesis import strategies as st

from redteam_ai_toolkit.adapters.base import imported, severity_level, severity_rating
from redteam_ai_toolkit.adapters.native import _tcp_rating, _tls_rating

# Derandomized and without an example database, so a CI run tries exactly what a local run tried.
PROPERTY = settings(derandomize=True, deadline=None, database=None, max_examples=300)

# The documented severity tiers and their order, worst first; the code under test is checked against these.
RED = ("critical", "high", "danger")
AMBER = ("medium", "moderate", "warning", "warn", "low", "unknown")
WORST_FIRST = ("critical", "high", "danger", "medium", "moderate", "warning", "warn", "low", "unknown")
LEVEL_RANK = {"green": 0, "amber": 1, "red": 2}
INFORMATIONAL = ("informational", "info", "information", "log", "none", "")


def _cased(name: str) -> st.SearchStrategy[str]:
    return st.sampled_from([name, name.upper(), name.title()])


severity_names = st.one_of(
    st.sampled_from(RED + AMBER + INFORMATIONAL).flatmap(_cased),
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", max_size=8),
)


def _tier(name: str) -> str:
    folded = name.casefold()
    return "red" if folded in RED else "amber" if folded in AMBER else "green"


@PROPERTY
@given(st.lists(severity_names, max_size=8), severity_names)
def test_adding_a_name_never_lowers_the_level(names, extra):
    before = severity_rating(names, "item", "in the import")["level"]
    after = severity_rating([*names, extra], "item", "in the import")["level"]
    assert LEVEL_RANK[after] >= LEVEL_RANK[before]
    assert LEVEL_RANK[after] >= LEVEL_RANK[_tier(extra)]


@PROPERTY
@given(st.lists(severity_names, max_size=8))
def test_the_level_is_the_worst_tier_present(names):
    expected = max((_tier(name) for name in names), key=LEVEL_RANK.__getitem__, default="green")
    assert severity_rating(names, "item", "in the import")["level"] == expected
    assert severity_level(names) == expected


@PROPERTY
@given(st.lists(severity_names, min_size=1, max_size=8))
def test_the_headline_names_the_worst_severity_and_counts_every_name(names):
    headline = severity_rating(names, "item", "in the import")["headline"]
    found = [name.casefold() for name in names if _tier(name) != "green"]
    assert headline.startswith(f"{len(names)} ")
    if found:
        worst = min(found, key=WORST_FIRST.index)
        assert headline.endswith(f", the highest {worst}.")
    else:
        assert "the highest" not in headline


@PROPERTY
@given(st.lists(severity_names, max_size=8))
def test_case_does_not_change_the_rating(names):
    assert severity_rating(names, "item", "here") == severity_rating([name.upper() for name in names], "item", "here")


port_states = st.lists(st.sampled_from(["open", "closed", "unknown"]), max_size=12)


@PROPERTY
@given(port_states)
def test_tcp_rating_is_amber_exactly_when_a_port_is_open(states):
    rating = _tcp_rating("192.0.2.10", [{"port": index + 1, "state": state} for index, state in enumerate(states)])
    opened, silent = states.count("open"), states.count("unknown")
    assert (rating["level"] == "amber") == (opened > 0)
    assert (rating["level"] == "grey") == (opened == 0 and silent > 0)
    assert (rating["level"] == "green") == (opened == 0 and silent == 0)
    if opened:
        assert rating["headline"].startswith(f"{opened} open TCP port")
        assert f" of {len(states)} checked on 192.0.2.10." in rating["headline"]


PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", None)
OUTDATED = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


@PROPERTY
@given(st.sampled_from(PROTOCOLS), st.sampled_from([True, False, None, "absent"]),
       st.sampled_from(["", "self-signed certificate"]))
def test_tls_rating_is_green_only_for_a_verified_current_protocol(protocol, verified, error):
    # A result without a verification answer, or with None, is unverified.
    result = {"target": "192.0.2.10", "port": 443, "protocol": protocol, "verification_error": error}
    if verified != "absent":
        result["certificate_verified"] = verified
    rating = _tls_rating(result)
    assert rating["level"] in {"green", "amber"}
    assert (rating["level"] == "green") == (verified is True and protocol not in OUTDATED)
    assert "192.0.2.10:443" in rating["headline"]


ADDED = {"assets_added": "asset", "services_added": "service", "endpoints_added": "endpoint",
         "discovery_notes_added": "discovery note", "relationships_added": "relationship"}
counts = st.integers(min_value=0, max_value=50)


@PROPERTY
@given(st.dictionaries(st.sampled_from([*ADDED, "followup_tests_added"]), counts), counts)
def test_imported_names_every_positive_count(summary, refused):
    text = imported(summary, refused)
    positive = {key: value for key, value in summary.items() if key in ADDED and value > 0}
    assert (text.startswith("nothing added")) == (not positive)
    for key, value in positive.items():
        assert re.search(rf"(^|, | and ){value} {ADDED[key]}(e?s)?( added|,| and )", text), (key, text)
    assert ("outside scope refused" in text) == (refused > 0)
    if refused:
        assert text.endswith(f"; {refused} item{'s' if refused != 1 else ''} outside scope refused")
