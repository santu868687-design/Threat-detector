"""URL-only features shared verbatim by training and inference."""

import ipaddress
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

FEATURE_SCHEMA_VERSION = "url-context-v4"

# Identity hints are model inputs, never an allowlist or direct score override.
SERVICE_ROOTS = frozenset(
    {
        "google.com",
        "google.co.in",
        "google.co.uk",
        "github.com",
        "wikipedia.org",
        "python.org",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "amazon.in",
        "paypal.com",
        "facebook.com",
        "instagram.com",
        "netflix.com",
        "mozilla.org",
        "openai.com",
        "whatsapp.com",
        "youtube.com",
        "linkedin.com",
        "adobe.com",
        "stackoverflow.com",
    }
)
BRAND_WORDS = frozenset(root.split(".")[0] for root in SERVICE_ROOTS)
CATEGORY_NAMES = ["tld", "file_extension"]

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
    "host_entropy",
    "host_digit_ratio",
    "longest_host_label",
    "known_service_root",
    "known_service_homepage",
    "brand_token_outside_reference_root",
    "lookalike_brand_spelling",
    "embedded_url",
    "domain_ranked",
    "domain_log_rank",
]


@lru_cache(maxsize=65536)
def root_domain(host):
    parts = host.lower().rstrip(".").split(".")
    suffix = ".".join(parts[-2:])
    return (
        ".".join(parts[-3:])
        if suffix in ("co.uk", "com.au", "co.in", "com.br", "co.jp", "org.uk")
        else suffix
    )


@lru_cache(maxsize=65536)
def brand_features(host):
    root = root_domain(host)
    known = int(root in SERVICE_ROOTS)
    tokens = set(re.split(r"[^a-z0-9]+", host.lower()))
    bait = int(bool(tokens & BRAND_WORDS) and not known)
    name = root.split(".")[0]
    normalized = name.translate(
        str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"})
    )
    lookalike = int(name != normalized and normalized in BRAND_WORDS and not known)
    return known, bait, lookalike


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
    except ValueError, UnicodeError:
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
    host_counts = Counter(host)
    host_n = max(len(host), 1)
    host_entropy = -sum(
        c / host_n * math.log2(c / host_n) for c in host_counts.values()
    )
    known, bait, lookalike = brand_features(host)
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
        host_entropy,
        sum(c.isdigit() for c in host) / host_n,
        max((len(s) for s in host.split(".")), default=0),
        known,
        int(known and host == root_domain(host) and not p.path and not p.query),
        bait,
        lookalike,
        int(bool(re.search(r"https?://|https?%3a", p.path + "?" + p.query, re.I))),
    ]


class URLFeatures(BaseEstimator, TransformerMixin):
    def __init__(self, use_reputation=False):
        self.use_reputation = use_reputation

    def fit(self, X, y=None):
        if self.use_reputation:
            from .popularity import load_snapshot

            self.rankings_, self.reference_metadata_ = load_snapshot()
        else:
            self.rankings_ = {}
        return self

    def domain_rank(self, value):
        host = (urlsplit(normalize_url(value)).hostname or "").lower().rstrip(".")
        rankings = getattr(self, "rankings_", {})
        return rankings.get(host) or rankings.get(root_domain(host)) or 0

    def transform(self, X):
        rows = []
        for value in X:
            rank = self.domain_rank(value)
            rows.append(
                url_features(value) + [int(rank > 0), math.log10(rank) if rank else 7.0]
            )
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(FEATURE_NAMES, dtype=object)


class LegacyV3URLFeatures(URLFeatures):
    """Explicit adapter for our trusted 32-column v3 artifacts, never refitted."""

    def transform(self, X):
        return super().transform(X)[:, :32]

    def get_feature_names_out(self, input_features=None):
        return np.asarray(FEATURE_NAMES[:32], dtype=object)


class URLCategories(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        result = []
        for value in X:
            p = urlsplit("https://" + model_url_text(value))
            tld = (p.hostname or "").rsplit(".", 1)[-1].lower()
            last = p.path.rsplit("/", 1)[-1]
            suffix = last.rsplit(".", 1)[-1].lower() if "." in last else "none"
            extension = suffix if re.fullmatch(r"[a-z0-9]{1,8}", suffix) else "other"
            result.append([tld, extension])
        return np.asarray(result, dtype=object)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(CATEGORY_NAMES, dtype=object)
