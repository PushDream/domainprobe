"""Unit tests for the newly observed domain risk scoring (no network)."""
from datetime import datetime, timedelta, timezone

from modules.risk_score import age_component, extract_registration, score_registration

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def _reg(age_days, term_days=365, changed_days_ago=400, statuses=None, dnssec=True):
    registered = NOW - timedelta(days=age_days)
    return {
        "registered": registered,
        "expires": registered + timedelta(days=term_days),
        "last_changed": NOW - timedelta(days=changed_days_ago),
        "registrar": "Example Registrar",
        "statuses": statuses or [],
        "dnssec_signed": dnssec,
    }


def test_age_component_decays():
    assert age_component(0) == 50.0
    assert age_component(90) < age_component(30)
    assert age_component(3650) < 1.0


def test_brand_new_domain_scores_high():
    score, band, notes = score_registration(_reg(2, changed_days_ago=1, dnssec=False), now=NOW)
    assert score >= 60
    assert band in ("High", "Very high")
    assert any("brand-new" in n for n in notes)


def test_established_domain_scores_low():
    score, band, _ = score_registration(_reg(3650, term_days=3650), now=NOW)
    assert score < 20
    assert band == "Low"


def test_age_alone_never_maxes_score():
    # A 1-day-old domain with a long term, DNSSEC and no holds must not
    # reach the top band on age alone: age is a signal, not a verdict.
    score, band, _ = score_registration(_reg(1, term_days=3650, changed_days_ago=1), now=NOW)
    assert score < 80


def test_hold_status_adds_points():
    base, _, _ = score_registration(_reg(300), now=NOW)
    held, _, notes = score_registration(_reg(300, statuses=["serverhold"]), now=NOW)
    assert held == base + 20
    assert any("Hold status" in n for n in notes)


def test_missing_registration_date_is_explained():
    reg = _reg(10)
    reg["registered"] = None
    score, _, notes = score_registration(reg, now=NOW)
    assert any("not scored" in n for n in notes)


def test_extract_registration_from_rdap():
    rdap = {
        "events": [
            {"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-12-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-12-05T00:00:00Z"},
        ],
        "status": ["active"],
        "secureDNS": {"delegationSigned": True},
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Test Registrar"]]]}],
    }
    reg = extract_registration(rdap)
    assert reg["registered"].year == 2026
    assert reg["registrar"] == "Test Registrar"
    assert reg["dnssec_signed"] is True
