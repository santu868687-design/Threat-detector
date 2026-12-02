import hashlib
import ipaddress
import json
import math
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from .features import normalize_url, FEATURE_SCHEMA_VERSION, brand_features
from .page_evidence import expanded_page_features
from .page_identity import identity_policy
from .url_risk import corroborated, fused_output, url_evidence


class DetectionUnavailable(Exception):
    pass


class Detector:
    def __init__(self, root, page_model=False):
        self.root = Path(root)
        self.page_model = page_model
        self.lock = threading.RLock()
        self.loaded = {}
        sources = [
            self.root / "app" / name
            for name in (
                "__init__.py",
                "features.py",
                "detection.py",
                "model_types.py",
                "url_risk.py",
                "page_evidence.py",
                "page_identity.py",
            )
        ]
        self.backend_build = hashlib.sha256(
            b"".join(p.read_bytes() for p in sources if p.exists())
        ).hexdigest()[:16]

    def patterns(self):
        try:
            data = json.loads(
                (self.root / "config" / "threat_patterns.json").read_text(
                    encoding="utf-8"
                )
            )
            if (
                not isinstance(data.get("version"), str)
                or not isinstance(data.get("url_terms"), list)
                or not isinstance(data.get("message_patterns"), list)
            ):
                raise ValueError("Invalid policy structure")
            if any(
                not isinstance(term, str) or len(term) > 200
                for term in data["url_terms"]
            ):
                raise ValueError("Invalid URL terms")
            for rule in data["message_patterns"]:
                if (
                    not isinstance(rule.get("pattern"), str)
                    or len(rule["pattern"]) > 1000
                    or not isinstance(rule.get("explanation"), str)
                ):
                    raise ValueError("Invalid message rule")
                re.compile(rule["pattern"], re.I)
            return data
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            re.error,
        ) as error:
            raise DetectionUnavailable(
                "Threat policy is unavailable; check its JSON configuration."
            ) from error

    def pointer(self, kind):
        try:
            data = json.loads(
                (self.root / "models" / f"{kind}-current.json").read_text(
                    encoding="utf-8"
                )
            )
            artifact = data["artifact"]
            if Path(artifact).name != artifact or not artifact.endswith(".joblib"):
                raise ValueError("Invalid artifact path")
            if not (self.root / "models" / artifact).is_file():
                raise ValueError("Model artifact is missing")
            if not isinstance(data["version"], str) or not data["version"]:
                raise ValueError("Missing model version")
            if not re.fullmatch(r"[0-9a-f]{64}", data["sha256"]):
                raise ValueError("Invalid model checksum")
            if (
                not isinstance(data["threshold"], (int, float))
                or not 0 < data["threshold"] < 1
            ):
                raise ValueError("Invalid threshold")
            expected = {
                "message": "message-tfidf-v1",
                "url-page": "url-page-v2",
            }.get(kind, FEATURE_SCHEMA_VERSION)
            if data.get("feature_schema") != expected:
                raise ValueError(
                    "Feature schema changed; restart/update the backend before scanning."
                )
            return data
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise DetectionUnavailable(
                f"{kind.title()} model is unavailable. Run the training command in README."
            ) from error

    def profile(self, patterns=None):
        patterns = patterns if patterns is not None else self.patterns()
        models = {}
        kinds = ["url", "message"]
        if (self.root / "models" / "url-threat-current.json").exists():
            kinds.append("url-threat")
        for kind in kinds:
            try:
                data = self.pointer(kind)
                models[kind] = {
                    "version": data["version"],
                    "sha256": data["sha256"],
                    "model_threshold": data["threshold"],
                }
                if kind != "url-threat":
                    models[kind].update(dangerous_at=70, suspicious_at=30)
            except DetectionUnavailable:
                models[kind] = None
        try:
            release = json.loads(
                (self.root / "config" / "release.json").read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as error:
            raise DetectionUnavailable("Release metadata is unavailable.") from error
        content = {
            **release,
            "backend_build": self.backend_build,
            "policy_version": patterns["version"],
            "models": models,
            "scoring": "Model-derived risk index, not a calibrated probability.",
            "score_policy_version": "risk-index-v2",
            "sync_interval_seconds": 60,
            "page_signals_version": 1,
            "page_identity_version": 1,
            "page_identity_policy": identity_policy(self.root),
        }
        risk_policy_path = self.root / "config" / "url_risk.json"
        if (
            risk_policy_path.is_file()
            and models.get("url")
            and models.get("url-threat")
        ):
            try:
                policy = json.loads(risk_policy_path.read_text(encoding="utf-8"))
                hashes = {
                    kind: models[kind]["sha256"] for kind in ("url", "url-threat")
                }
                if policy["models"] == hashes:
                    if (
                        not 0 < policy["warning"] < policy["dangerous"] < 1
                        or not 0 < policy["primary_confirmation"] < 1
                        or len(policy["weights"])
                        != len(url_evidence("https://example.org", 0, 0))
                        or not all(
                            math.isfinite(x)
                            for x in [policy["intercept"], *policy["weights"]]
                        )
                    ):
                        raise ValueError("Invalid evidence policy.")
                    content["url_risk_policy"] = policy
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise DetectionUnavailable(
                    "URL evidence policy is unavailable."
                ) from error
        if self.page_model and content.get("url_risk_policy"):
            page = self.pointer("url-page")
            if page.get("depends_on") != policy["models"]:
                raise DetectionUnavailable(
                    "Page model requires different URL model versions."
                )
            models["url-page"] = {
                "version": page["version"],
                "sha256": page["sha256"],
                "model_threshold": page["threshold"],
            }
            content["page_metrics_version"] = 1
        content["revision"] = hashlib.sha256(
            json.dumps(
                {"profile": content, "patterns": patterns}, sort_keys=True
            ).encode()
        ).hexdigest()[:20]
        return content

    def model(self, kind):
        pointer = self.pointer(kind)
        with self.lock:
            old = self.loaded.get(kind)
            if old and old[0] == pointer:
                return old[1], pointer
            path = self.root / "models" / pointer["artifact"]
            try:
                if hashlib.sha256(path.read_bytes()).hexdigest() != pointer["sha256"]:
                    raise ValueError("Checksum mismatch")
                model = joblib.load(path)
            except Exception as error:
                raise DetectionUnavailable(
                    "Model artifact failed verification or loading."
                ) from error
            self.loaded[kind] = (pointer, model)
            return model, pointer

    def profile_model(self, kind, profile):
        model, pointer = self.model(kind)
        version = profile["models"].get(kind)
        if not version or any(
            version[key] != pointer[field]
            for key, field in (
                ("version", "version"),
                ("sha256", "sha256"),
                ("model_threshold", "threshold"),
            )
        ):
            raise DetectionUnavailable("Model changed during scan. Please retry.")
        return model, pointer

    def analyze(self, kind, value, page_metrics=None):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Enter a URL or message to scan.")
        value = value.strip()
        if kind not in ("url", "message"):
            raise ValueError("Choose URL or message analysis.")
        if len(value) > (4096 if kind == "url" else 10000):
            raise ValueError(
                "Input is too long (URL: 4096; message: 10000 characters)."
            )
        if kind == "url":
            value = validate_url(value)
        # Freeze a consistent policy/model snapshot through the inference operation.
        with self.lock:
            patterns = self.patterns()
            profile = self.profile(patterns)
            model, pointer = self.profile_model(kind, profile)
            probability = float(model.predict_proba([value])[0, 1])
            if not math.isfinite(probability) or not 0 <= probability <= 1:
                raise DetectionUnavailable("Model returned an invalid output.")
            score = risk_index(probability, pointer["threshold"])
            status = (
                "Dangerous"
                if probability >= pointer["threshold"]
                else "Suspicious"
                if probability >= pointer["threshold"] * 0.6
                else "Safe"
            )
            flags = (
                url_flags(value, patterns)
                if kind == "url"
                else message_flags(value, patterns)
            )
            supplemental_warning = None
            evidence = None
            page_evidence = None
            policy = profile.get("url_risk_policy") if kind == "url" else None
            if (
                kind == "url"
                and (policy or status == "Safe")
                and "url-threat" in profile["models"]
            ):
                auxiliary, auxiliary_pointer = self.profile_model("url-threat", profile)
                output = float(auxiliary.predict_proba([value])[0, 1])
                if not math.isfinite(output) or not 0 <= output <= 1:
                    raise DetectionUnavailable(
                        "Supplemental URL model returned an invalid output."
                    )
                if policy:
                    combined = fused_output(value, probability, output, policy)
                    score = risk_index(combined, policy["dangerous"], policy["warning"])
                    limited = score >= 70 and not corroborated(probability, policy)
                    if limited:
                        score = 69.99
                    status = (
                        "Dangerous"
                        if score >= 70
                        else "Suspicious"
                        if score >= 30
                        else "Safe"
                    )
                    evidence = {
                        "version": policy["version"],
                        "output": round(combined, 6),
                        "supplemental_output": round(output, 6),
                        "limited_to_review": limited,
                    }
                    if page_metrics is not None and "url-page" in profile["models"]:
                        page, page_pointer = self.profile_model("url-page", profile)
                        features = expanded_page_features(
                            value,
                            url_evidence(value, probability, output),
                            page_metrics,
                        )
                        if page.n_features_in_ != len(features):
                            raise DetectionUnavailable(
                                "Browser page model schema mismatch."
                            )
                        page_output = float(page.predict_proba([features])[0, 1])
                        if not math.isfinite(page_output) or not 0 <= page_output <= 1:
                            raise DetectionUnavailable(
                                "Browser page model returned an invalid output."
                            )
                        cutoff = page_pointer["threshold"]
                        page_evidence = {
                            "version": page_pointer["version"],
                            "output": round(page_output, 6),
                            "url_only_score": score,
                        }
                        if page_output < cutoff:
                            score, status = (
                                min(29.99, round(30 * page_output / cutoff, 2)),
                                "Safe",
                            )
                        elif status != "Dangerous":
                            score = min(
                                69.99,
                                round(
                                    30 + 39.99 * (page_output - cutoff) / (1 - cutoff),
                                    2,
                                ),
                            )
                            status = "Suspicious"
                elif output >= auxiliary_pointer["threshold"]:
                    status, score = "Suspicious", 30.0
                    supplemental_warning = {
                        "model_version": auxiliary_pointer["version"],
                        "model_output": round(output, 6),
                        "threshold": auxiliary_pointer["threshold"],
                    }
            contributions = explain_model(model, value)
            components = explain_components(model, value)
        return {
            "kind": kind,
            "input": value,
            "score": score,
            "status": status,
            "model_version": pointer["version"],
            "policy_version": patterns["version"],
            "revision": profile["revision"],
            "thresholds": {"suspicious": 30, "dangerous": 70},
            "model_output": round(probability, 6),
            "score_policy_version": (
                page_evidence["version"]
                if page_evidence
                else evidence["version"]
                if evidence
                else "risk-index-v2"
            ),
            "flags": flags,
            "model_signals": contributions,
            "model_components": components,
            "supplemental_warning": supplemental_warning,
            "url_evidence": evidence,
            "page_evidence": page_evidence,
            "summary": (
                "The supplemental URL classifier flagged this address. Verify the destination before sharing information or downloading files."
                if supplemental_warning
                else summary(kind, status)
            ),
            "limitations": "URL features"
            + (
                " and frozen domain popularity"
                if pointer.get("uses_offline_popularity", False)
                else ""
            )
            + (
                ". Includes browser page counts for phishing analysis. File inspection is outside this score."
                if page_evidence
                else "; no webpage or live reputation checks."
            )
            if kind == "url"
            else "English SMS spam/smishing model; broader scam coverage is not validated.",
            "score_meaning": (
                "The supplemental classifier triggered the 30-point warning floor. The risk index is not a calibrated probability."
                if supplemental_warning
                else "Risk index includes experimental browser page evidence."
                if page_evidence
                else "Risk index based on both URL models and address signals. Higher scores indicate stronger evidence."
                if evidence
                else "Model-derived risk index; not a calibrated probability or safety guarantee."
            ),
        }


def risk_index(output, threshold, warning=None):
    """Monotonic display mapping; raw validation cutoff maps to a risk index of 70.

    Anchors: model output 0 -> 0; 0.6*cutoff -> 30; cutoff -> 70; 1 -> 100.
    Observed warning rules do not add artificial score points.
    """
    warning = threshold * 0.6 if warning is None else warning
    if output < warning:
        value = output / warning * 30
        return round(min(value, 29.99), 2)
    if output < threshold:
        value = 30 + (output - warning) / (threshold - warning) * 40
        return round(min(value, 69.99), 2)
    return round(min(100, 70 + (output - threshold) / (1 - threshold) * 30), 2)


def validate_url(value):
    if re.search(r"[\s\x00-\x1f\x7f]", value):
        raise ValueError("URLs cannot contain whitespace or control characters.")
    value = normalize_url(value)
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
        if parsed.scheme not in ("http", "https") or not host:
            raise ValueError()
        ascii_host = host.encode("idna").decode("ascii")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            labels = ascii_host.rstrip(".").split(".")
            if (
                len(labels) < 2
                or len(ascii_host) > 253
                or any(
                    not re.fullmatch(
                        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", s
                    )
                    for s in labels
                )
            ):
                raise ValueError()
        if port is not None and not 1 <= port <= 65535:
            raise ValueError()
    except ValueError, UnicodeError:
        raise ValueError(
            "Enter a valid HTTP or HTTPS URL with a full hostname."
        ) from None
    return value


def url_flags(value, patterns):
    p = urlsplit(value)
    host = p.hostname or ""
    flags = []
    _, bait, lookalike = brand_features(host)
    if bait:
        flags.append(
            "The hostname contains a service-name token outside its curated reference domain; check the actual destination."
        )
    if lookalike:
        flags.append(
            "The hostname has a digit-substituted spelling resembling a known service name."
        )
    if p.scheme == "http":
        flags.append(
            "The URL uses HTTP. Traffic encryption is not indicated by this URL."
        )
    if "@" in p.netloc:
        flags.append(
            "The URL contains user information before @, which can disguise the actual host."
        )
    try:
        ipaddress.ip_address(host)
        flags.append(
            "The host is an IP address rather than a recognizable domain name."
        )
    except ValueError:
        pass
    if "xn--" in host or not host.isascii():
        flags.append(
            "The hostname uses internationalized characters; check for look-alike spelling."
        )
    if len(value) > 100:
        flags.append("The URL is unusually long and may conceal its destination.")
    if host.count(".") > 3:
        flags.append(
            "The hostname has several subdomains; identify the actual registered domain."
        )
    terms = [t for t in patterns["url_terms"] if t in value.lower()]
    if terms:
        flags.append(
            "Account-related terms appear in the URL: " + ", ".join(terms[:5]) + "."
        )
    if "%" in value:
        flags.append(
            "Percent-encoded characters are present and can obscure the visible URL."
        )
    return flags or [
        "No configured structural warning signs were found; the model still evaluates the full URL."
    ]


def message_flags(value, patterns):
    flags = [
        rule["explanation"]
        for rule in patterns["message_patterns"]
        if re.search(rule["pattern"], value, re.I)
    ]
    if re.search(r"https?://|www\.", value, re.I):
        flags.append(
            "The message includes a link. Scan its URL separately before opening it."
        )
    return flags or [
        "No configured language warning signs were found; the text model still evaluates the message."
    ]


def explain_model(model, value):
    classifier = getattr(model, "named_steps", {}).get("classifier")
    if not hasattr(classifier, "coef_"):
        return []
    try:
        features = model.named_steps["features"]
        vector = features.transform([value])
        names = features.get_feature_names_out()
        values = vector.toarray()[0] if hasattr(vector, "toarray") else vector[0]
        contributions = values * classifier.coef_[0]
        selected = [
            i for i in np.argsort(contributions)[::-1] if contributions[i] > 0.05
        ][:6]
        return [
            {
                "feature": str(names[i]),
                "contribution": round(float(contributions[i]), 3),
                "meaning": "Positive contribution to model log-odds, not independent evidence.",
            }
            for i in selected
        ]
    except AttributeError, ValueError:
        return []


def explain_components(model, value):
    """Exact averaging trace for ensembles; does not invent feature attributions."""
    if not hasattr(model, "models") or not hasattr(model, "weights"):
        return []
    total = sum(model.weights)
    result = []
    names = {
        "LogisticRegression": "Logistic regression",
        "HistGradientBoostingClassifier": "Gradient boosting",
        "CalibratedClassifierCV": "Calibrated linear SVM",
        "ComplementNB": "Complement Naive Bayes",
        "OnlineURLClassifier": "Streaming URL classifier",
    }
    for index, (component, weight) in enumerate(zip(model.models, model.weights)):
        output = float(component.predict_proba([value])[0, 1])
        classifier = getattr(component, "named_steps", {}).get("classifier", component)
        name = type(classifier).__name__
        result.append(
            {
                "name": getattr(model, "component_names_", [])[index]
                if getattr(model, "component_names_", None)
                else names.get(name, name),
                "weight": weight / total,
                "model_output": round(output, 6),
                "weighted_output": round(output * weight / total, 6),
            }
        )
    return result


def summary(kind, status):
    if status == "Dangerous":
        return "High model-detected risk. Avoid entering credentials, making payments, or following instructions until independently verified."
    if status == "Suspicious":
        return "Some risk is detected. Verify the sender and destination through a trusted independent channel."
    return "Low model-detected risk. This result does not establish that the destination or sender is trustworthy."
