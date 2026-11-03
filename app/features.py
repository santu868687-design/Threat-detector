"""URL-only features shared verbatim by training and inference."""

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

FEATURE_SCHEMA_VERSION = "url-lexical-v2"

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "dots",
    "hyphens",
    "digits",
    "digit_ratio",
    "entropy",
    "subdomain_depth",
    "has_ip",
    "has_at",
    "percent_encoding",
    "https",
    "nonstandard_port",
    "punycode",
    "slashes",
    "equals",
    "question_marks",
    "sensitive_terms",
    "host_digits",
    "host_hyphens",
    "tld_length",
    "path_segments",
]


def normalize_url(value):
    value = value.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value
    return value


def model_url_text(value):
    """Remove transport/www formatting shortcuts consistently at train and scan time.

    HTTPS is not evidence that a website is legitimate. Flags report transport
    separately. Path and query remain available to the lexical model.
    """
    try:
        p = urlsplit(normalize_url(value))
        host = (p.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        host = host.encode("idna").decode("ascii")
        if ":" in host:
            host = "[" + host + "]"
        port = ":" + str(p.port) if p.port not in (None, 80, 443) else ""
        userinfo = p.netloc.rsplit("@", 1)[0] + "@" if "@" in p.netloc else ""
        return (
            userinfo
            + host
            + port
            + (p.path.rstrip("/") if p.path in ("", "/") else p.path)
            + ("?" + p.query if p.query else "")
        )
    except (ValueError, UnicodeError):
        return value


def url_features(value):
    value = "https://" + model_url_text(value)
    try:
        p = urlsplit(value)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        p = urlsplit("https://invalid.invalid")
        host, port = "invalid.invalid", None
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    counts = Counter(value)
    n = max(len(value), 1)
    entropy = -sum(c / n * math.log2(c / n) for c in counts.values())
    digits = sum(c.isdigit() for c in value)
    return [
        len(value),
        len(host),
        len(p.path),
        len(p.query),
        value.count("."),
        value.count("-"),
        digits,
        digits / n,
        entropy,
        max(host.count(".") - 1, 0),
        is_ip,
        int("@" in p.netloc),
        value.count("%"),
        int(p.scheme == "https"),
        int(port not in (None, 80, 443)),
        int("xn--" in host),
        value.count("/"),
        value.count("="),
        value.count("?"),
        sum(
            value.lower().count(w)
            for w in (
                "login",
                "verify",
                "secure",
                "account",
                "update",
                "bank",
                "password",
                "wallet",
            )
        ),
        sum(c.isdigit() for c in host),
        host.count("-"),
        len(host.rsplit(".", 1)[-1]),
        len([s for s in p.path.split("/") if s]),
    ]


class URLFeatures(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.asarray([url_features(x) for x in X], dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(FEATURE_NAMES, dtype=object)
