from copy import deepcopy
from pathlib import Path

import pytest

from app.page_identity import apply_page_identity, identity_policy, parse_page_identity


POLICY = identity_policy(Path(__file__).resolve().parents[1])
OBSERVATIONS = {
    "brands": ["microsoft"],
    "login_language": True,
    "password_fields": True,
    "cross_site_password_post": False,
    "insecure_password": False,
}


def verdict(url):
    return {"input": url, "score": 12.5, "status": "Safe", "flags": []}


@pytest.mark.parametrize(
    "url",
    [
        "https://ordinary-business.example/login",
        "https://microsoft.com.evil.example/",
        "https://notmicrosoft.com/",
        "https://login.example/signin",
    ],
)
def test_custom_domain_password_impersonation(url):
    result = verdict(url)
    apply_page_identity(result, OBSERVATIONS, POLICY)
    assert result["status"] == "Dangerous"
    assert result["score"] == 75
    assert result["page_identity"]["brand_domain_mismatch"]
    assert not result.get("confirmed_threat")


@pytest.mark.parametrize(
    "url,brand",
    [
        ("https://login.microsoftonline.com/", "microsoft"),
        ("https://accounts.google.com/", "google"),
        ("https://chatgpt.com/auth/login", "openai"),
        ("https://auth.openai.com/", "openai"),
        ("https://www.paypal.com/signin", "paypal"),
    ],
)
def test_official_brand_does_not_add_risk_or_erase_existing_risk(url, brand):
    result = verdict(url)
    result["score"] = 82
    result["status"] = "Dangerous"
    apply_page_identity(result, {**OBSERVATIONS, "brands": [brand]}, POLICY)
    assert result["score"] == 82
    assert result["status"] == "Dangerous"
    assert not result["page_identity"]["brand_domain_mismatch"]


@pytest.mark.parametrize(
    "changed",
    [
        {"brands": []},
        {"brands": ["google", "microsoft"]},
        {"password_fields": False},
        {"login_language": False},
    ],
)
def test_insufficient_or_ambiguous_evidence_does_not_promote(changed):
    result = verdict("https://independent.example/")
    apply_page_identity(result, {**OBSERVATIONS, **changed}, POLICY)
    assert result["score"] == 12.5


@pytest.mark.parametrize(
    "changed",
    [
        {"brands": ["unknown"]},
        {"brands": ["google", "google"]},
        {"password_fields": 1},
        {"raw_text": "must not be accepted"},
        {"password_fields": False, "cross_site_password_post": True},
    ],
)
def test_identity_schema_rejects_unbounded_or_inconsistent_data(changed):
    with pytest.raises(ValueError):
        parse_page_identity({**deepcopy(OBSERVATIONS), **changed}, POLICY)


@pytest.mark.parametrize("signal", ["cross_site_password_post", "insecure_password"])
def test_impersonation_that_exposes_the_password_crosses_block_score(signal):
    result = verdict("https://demo-site.example/")
    observed = {**OBSERVATIONS, "brands": ["northwind-demo"], signal: True}
    apply_page_identity(result, observed, POLICY)
    assert result["score"] == 95
    assert result["status"] == "Dangerous"


def test_cross_site_post_without_brand_claim_does_not_cross_block_score():
    result = verdict("https://independent.example/")
    observed = {**OBSERVATIONS, "brands": [], "cross_site_password_post": True}
    apply_page_identity(result, observed, POLICY)
    assert result["score"] == 12.5


def test_exact_reputation_retains_priority():
    result = {
        **verdict("https://independent.example/"),
        "reputation_source": "urlhaus",
        "score": 100,
    }
    apply_page_identity(result, OBSERVATIONS, POLICY)
    assert result["score"] == 100
