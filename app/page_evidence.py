"""Validate browser observations and explain cross-site credential forms."""

from .features import url_features

SIGNALS = {"credential_fields", "cross_site_submission"}
PAGE_METRIC_NAMES = (
    "form_count",
    "image_count",
    "link_count",
    "same_host_links",
    "external_host_links",
    "empty_links",
    "missing_title",
    "external_script",
)


def parse_page_signals(value):
    if (
        not isinstance(value, dict)
        or value.keys() != SIGNALS
        or any(type(flag) is not bool for flag in value.values())
        or (value["cross_site_submission"] and not value["credential_fields"])
    ):
        raise ValueError("Invalid browser page signals.")
    return value


def parse_page_metrics(value):
    if (
        not isinstance(value, list)
        or len(value) != len(PAGE_METRIC_NAMES)
        or any(type(count) is not int or not 0 <= count <= 2048 for count in value)
        or sum(value[3:6]) > value[2]
        or any(flag > 1 for flag in value[-2:])
    ):
        raise ValueError("Invalid browser page metrics.")
    return value


def page_model_features(address, metrics):
    forms, images, links, same_host, external_host, empty, _, _ = metrics
    divisor = max(1, links)
    return [
        *address,
        *metrics,
        same_host / divisor,
        external_host / divisor,
        empty / divisor,
        images / divisor,
        forms / divisor,
    ]


def expanded_page_features(url, address, metrics):
    return page_model_features(address, metrics) + url_features(url)


def apply_page_evidence(result, signals):
    if not signals or result.get("reputation_source"):
        return
    result["page_signals"] = signals
    if not signals["cross_site_submission"]:
        return
    result["flags"].append(
        "A visible credential form points to a different site. Verify the destination before entering credentials."
    )
