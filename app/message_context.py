"""Compare claims in a message with the hostnames of its links."""

import json
import re
from urllib.parse import urlsplit

from .detection import validate_url

BRANDS = {
    "India Post": (("india post", "indiapost"), ("indiapost.gov.in",)),
    "DHL": (("dhl",), ("dhl.com",)),
    "FedEx": (("fedex",), ("fedex.com",)),
    "State Bank of India": (
        ("state bank of india", "sbi"),
        ("sbi.co.in", "bank.sbi", "sbi.bank.in"),
    ),
    "HDFC Bank": (("hdfc",), ("hdfcbank.com", "hdfc.bank.in")),
}
LINK = re.compile(r'(?<![\w@])(?:https?://|www\.)[^\s<>"\']+', re.I)
ACTIONS = {
    "payment": r"\b(?:pay|payment|fee|charge)\b",
    "credentials": r"\b(?:sign[ -]?in|log[ -]?in|password|otp|passcode|verify your account)\b",
}


def match_url(value):
    url = urlsplit(validate_url(value))
    if "\\" in value or url.username is not None:
        raise ValueError("Ambiguous link destination.")
    host = url.hostname.encode("idna").decode("ascii").lower()
    authority = f"[{host}]" if ":" in host else host
    if url.port is not None and url.port != (443 if url.scheme == "https" else 80):
        authority += f":{url.port}"
    return url._replace(netloc=authority, path=url.path or "/", fragment="").geturl()


def message_evidence(message):
    prose = LINK.sub(" ", message)
    brands = [
        (brand, domains)
        for brand, (aliases, domains) in BRANDS.items()
        if any(
            re.search(r"\b" + re.escape(alias) + r"\b", prose, re.I)
            for alias in aliases
        )
    ]
    brand, domains = brands[0] if len(brands) == 1 else (None, ())
    actions = [
        action for action, pattern in ACTIONS.items() if re.search(pattern, prose, re.I)
    ]
    links = {}
    for match in LINK.finditer(message):
        try:
            value = match_url(match[0].rstrip(".,;:!?)]}"))
            host = urlsplit(value).hostname
        except ValueError:
            continue
        verified = any(
            host == domain or host.endswith("." + domain) for domain in domains
        )
        links[value] = {"url": value, "host": host, "verified": verified}
        if len(links) >= 10:
            break
    return {"brand": brand, "actions": actions, "links": list(links.values())}


def match_message(result, db, user_id):
    try:
        target = match_url(result["input"])
    except ValueError:
        return
    rows = db.execute(
        "SELECT result FROM scans WHERE user_id=? AND kind='message' ORDER BY id DESC LIMIT 30",
        (user_id,),
    )
    for row in rows:
        evidence = json.loads(row["result"]).get("message_verification")
        if not evidence:
            continue
        for link in evidence["links"]:
            if link["url"] == target:
                result["linked_message"] = {
                    "brand": evidence["brand"],
                    "actions": evidence["actions"],
                    **link,
                }
                return
