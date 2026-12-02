"""Unit & adversarial tests for US/Sanctioned Edge Geofence Middleware (HTTP 451)."""

from __future__ import annotations

import pytest

from src.compliance.geofence import (
    HTTP_451_STATUS,
    LEGAL_DISCLAIMER,
    RULES_BLOCKED_BY_URI,
    SANCTIONED_OR_RESTRICTED_CODES,
    US_JURISDICTION_CODES,
    GeofenceMiddleware,
    evaluate_request_compliance,
)


@pytest.mark.parametrize("us_code", sorted(US_JURISDICTION_CODES))
@pytest.mark.parametrize(
    "exec_path",
    [
        "/api/v1/execute/swap",
        "/api/v1/swap",
        "/api/v1/mandate/sign",
        "/api/v1/bankr/prompt",
        "/api/v1/aerodrome/quote-execute",
        "/api/v1/aave/rescue",
    ],
)
def test_us_and_territories_hard_blocked_with_http_451(us_code: str, exec_path: str) -> None:
    decision = evaluate_request_compliance(
        path=exec_path,
        method="POST",
        headers={"CF-IPCountry": us_code},
        client_ip="198.51.100.25",
    )
    assert decision.allowed is False
    assert decision.http_status == HTTP_451_STATUS
    assert decision.country_code == us_code
    assert "NON-INVESTMENT ADVICE" in decision.legal_disclaimer
    assert decision.legal_disclaimer == LEGAL_DISCLAIMER
    hdrs = decision.to_http_headers()
    assert RULES_BLOCKED_BY_URI in hdrs["Link"]
    assert 'rel="blocked-by"' in hdrs["Link"]


@pytest.mark.parametrize("sanctioned_code", sorted(SANCTIONED_OR_RESTRICTED_CODES))
def test_sanctioned_jurisdictions_blocked_on_all_routes(sanctioned_code: str) -> None:
    decision = evaluate_request_compliance(
        path="/api/v1/b20/snapshot",
        method="GET",
        headers={"X-Vercel-IP-Country": sanctioned_code},
    )
    assert decision.allowed is False
    assert decision.http_status == HTTP_451_STATUS
    assert decision.reason_code == "SANCTIONED_REGION_HTTP_451"


def test_anti_spoofing_header_injection_us_wins_over_forged_header() -> None:
    """If an attacker injects X-Geo-Country=SG while Cloudflare reports CF-IPCountry=US, US block wins."""
    decision = evaluate_request_compliance(
        path="/api/v1/execute/simulate-mandate",
        method="POST",
        headers={
            "X-Geo-Country": "SG",
            "CF-IPCountry": "US",
        },
    )
    assert decision.allowed is False
    assert decision.http_status == 451
    assert decision.country_code == "US"


def test_us_public_ip_cidr_fallback_triggers_http_451() -> None:
    decision = evaluate_request_compliance(
        path="/api/v1/execute/swap",
        method="POST",
        headers={},
        client_ip="8.8.8.8",
    )
    assert decision.allowed is False
    assert decision.http_status == 451
    assert decision.country_code == "US"


def test_us_person_self_declaration_blocks_even_from_non_us_ip() -> None:
    decision = evaluate_request_compliance(
        path="/api/v1/execute/swap",
        method="POST",
        headers={"CF-IPCountry": "SG"},
        declared_us_person=True,
    )
    assert decision.allowed is False
    assert decision.http_status == 451
    assert decision.reason_code == "US_PERSON_TRADING_PROHIBITED"


def test_us_read_only_snapshot_audit_remains_open_for_judges() -> None:
    decision = evaluate_request_compliance(
        path="/api/v1/b20/snapshot",
        method="GET",
        headers={"CF-IPCountry": "US"},
    )
    assert decision.allowed is True
    assert decision.http_status == 200
    assert decision.mode == "US_READ_ONLY_AUDIT_LOCKED"


def test_missing_non_us_eligibility_attestation_returns_451() -> None:
    mw = GeofenceMiddleware(fail_closed_unknown_geo=True)
    decision = mw.inspect(
        path="/api/v1/execute/swap",
        method="POST",
        headers={"CF-IPCountry": "AE"},
        non_us_attestation_verified=False,
    )
    assert decision.allowed is False
    assert decision.http_status == 451
    assert decision.reason_code == "MISSING_NON_US_ATTESTATION_HTTP_451"


@pytest.mark.parametrize("eligible_code", ["AE", "SG", "CH", "GB", "HK", "JP", "DE"])
def test_eligible_non_us_jurisdictions_permitted_with_attestation(eligible_code: str) -> None:
    decision = evaluate_request_compliance(
        path="/api/v1/execute/swap",
        method="POST",
        headers={"CloudFront-Viewer-Country": eligible_code},
        non_us_attestation_verified=True,
    )
    assert decision.allowed is True
    assert decision.http_status == 200
    assert decision.mode == "ELIGIBLE_NON_US_NON_CUSTODIAL"
