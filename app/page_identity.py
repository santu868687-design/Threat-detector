"""Versioned, bounded observations about credential-page impersonation."""

import json
from urllib.parse import urlsplit


def identity_policy(root):
    return json.loads(
        (root / "config" / "page_identity.json").read_text(encoding="utf-8")
    )


def parse_page_identity(value, policy):
    fields = {
        "brands",
        "login_language",
        "password_fields",
        "cross_site_password_post",
        "insecure_password",
    }
    if (
        not isinstance(value, dict)
        or value.keys() != fields
        or not isinstance(value["brands"], list)
        or len(value["brands"]) > 3
        or any(type(value[key]) is not bool for key in fields - {"brands"})
        or any(not isinstance(brand, str) for brand in value["brands"])
        or len(set(value["brands"])) != len(value["brands"])
        or not set(value["brands"]) <= {brand["id"] for brand in policy["brands"]}
        or (
            (value["cross_site_password_post"] or value["insecure_password"])
            and not value["password_fields"]
        )
    ):
        raise ValueError("Invalid page identity observations.")
    return value


def apply_page_identity(result, observations, policy):
    if observations is None:
        return
    host = (urlsplit(result["input"]).hostname or "").lower().rstrip(".")
    brands = {brand["id"]: brand for brand in policy["brands"]}
    claims = [brands[key] for key in observations["brands"]]
    official = any(
        host == domain or host.endswith("." + domain)
        for brand in claims
        for domain in brand["domains"]
    )
    # Brand text alone, third-party OAuth buttons and ordinary forms do not
    # satisfy this rule. An official domain is not a global Safe exemption.
    mismatch = (
        len(claims) == 1
        and observations["login_language"]
        and observations["password_fields"]
        and not official
    )
    result["page_identity"] = {
        **observations,
        "version": policy["version"],
        "brand_domain_mismatch": mismatch,
        "official_claimed_domain": official,
    }
    if result.get("reputation_source"):
        return
    # A false brand claim that also sends the password elsewhere, or sends it
    # unencrypted, is strong enough to cross the extension's blocking score.
    exposed = mismatch and (
        observations["cross_site_password_post"] or observations["insecure_password"]
    )
    if mismatch:
        result["flags"].append(
            f"This password page claims {claims[0]['name']} on an unverified domain. "
            "Open the organization's official website independently before signing in."
        )
        result["score"] = max(result["score"], 95.0 if exposed else 75.0)
        result["status"] = "Dangerous"
        result["summary"] = (
            "Credential-page impersonation signals detected. Verify the organization and domain."
        )
        result["score_meaning"] = (
            "Risk index includes a rule for a claimed brand, login language, visible password field and unverified domain."
        )
    if observations["cross_site_password_post"]:
        result["flags"].append("A visible password form posts to a different site.")
    if observations["insecure_password"]:
        result["flags"].append(
            "A visible password form uses an unencrypted page or submission."
        )
