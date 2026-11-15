"""Features and decision bands for combining independent kinds of URL evidence."""

import ipaddress
import math
import re
from urllib.parse import urlsplit


def url_evidence(value, primary, supplemental):
    parsed = urlsplit(value)
    host = parsed.hostname or ""
    path = parsed.path.lower()
    try:
        ipaddress.ip_address(host)
        literal_ip = 1
    except ValueError:
        literal_ip = 0
    return [
        primary,
        supplemental,
        primary * supplemental,
        int(parsed.scheme == "https" and path in ("", "/") and not parsed.query),
        literal_ip,
        int(parsed.username is not None),
        int("xn--" in host or not host.isascii()),
        int(bool(re.search(r"\.(?:exe|msi|scr|bat|ps1|apk|dll|sh|jar)$", path))),
        int(
            bool(
                re.search(
                    r"(?:^|[/_.-])(?:login|signin|verify|password|credential)(?:$|[/_.-])",
                    path,
                )
            )
        ),
        math.log1p(len(parsed.path)),
        math.log1p(len(parsed.query)),
        host.count("."),
    ]


def fused_output(value, primary, supplemental, policy):
    total = policy["intercept"] + sum(
        weight * evidence
        for weight, evidence in zip(
            policy["weights"], url_evidence(value, primary, supplemental), strict=True
        )
    )
    return 1 / (1 + math.exp(-max(-500, min(500, total))))


def corroborated(primary, policy):
    return primary >= policy["primary_confirmation"]
