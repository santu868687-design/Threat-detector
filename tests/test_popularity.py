"""Popularity is frozen training context, not an inference-time lookup."""

import io
import joblib
import numpy as np
from app.features import URLFeatures, FEATURE_NAMES


def test_fitted_reference_survives_serialization_without_source(monkeypatch):
    import app.popularity as popularity

    monkeypatch.setattr(
        popularity, "load_snapshot", lambda: ({"example.com": 42}, {"sha256": "frozen"})
    )
    extractor = URLFeatures(use_reputation=True).fit([])
    stream = io.BytesIO()
    joblib.dump(extractor, stream)
    stream.seek(0)

    def unavailable():
        raise AssertionError("Inference must not load raw reference or use network")

    monkeypatch.setattr(popularity, "load_snapshot", unavailable)
    restored = joblib.load(stream)
    values = restored.transform(
        [
            "https://sub.example.com/a",
            "https://example.com.evil.test",
            "https://example.com@evil.test",
        ]
    )
    index = FEATURE_NAMES.index("domain_ranked")
    assert values[:, index].tolist() == [1, 0, 0]
    assert restored.reference_metadata_["sha256"] == "frozen"
    assert values.shape[1] == len(FEATURE_NAMES)
    # Ranked domains retain path and warning-relevant features for classification.
    assert not np.array_equal(
        restored.transform(["https://example.com"]),
        restored.transform(["https://example.com/login/verify-account"]),
    )


def test_unfitted_default_needs_no_reference():
    extractor = URLFeatures()
    values = extractor.transform(["https://example.com"])
    assert values[0, FEATURE_NAMES.index("domain_ranked")] == 0
    assert np.isfinite(values).all()


def test_explicit_legacy_adapter_preserves_original_columns_and_pickle():
    from app.features import url_features, LegacyV3URLFeatures
    from app.model_types import ProbabilityEnsemble, adapt_trusted_v3_model

    legacy = URLFeatures.__new__(URLFeatures)  # Original v3 pickle had no parameters.
    holder = ProbabilityEnsemble([legacy], [1])
    adapt_trusted_v3_model(holder)
    assert type(legacy) is LegacyV3URLFeatures
    inputs = ["https://example.com", "https://google.com@evil.test/login"]
    assert np.array_equal(
        legacy.transform(inputs), np.asarray([url_features(x) for x in inputs])
    )
    assert len(legacy.get_feature_names_out()) == 32
    stream = io.BytesIO()
    joblib.dump(holder, stream)
    stream.seek(0)
    restored = joblib.load(stream)
    assert np.array_equal(
        restored.models[0].transform(inputs), legacy.transform(inputs)
    )


def test_tfidf_url_learner_fits_training_only_and_freezes_vocabulary():
    from app.model_types import OnlineURLClassifier

    inputs = [
        f"https://site{i}.example/{'news' if i % 2 else 'verify'}" for i in range(8)
    ]
    model = OnlineURLClassifier(
        text_mode="tfidf", tfidf_fit_limit=4, epochs=1, batch_size=3
    ).fit(inputs, [i % 2 for i in range(8)])
    vocabulary = model.hasher_.vocabulary_.copy()
    outputs = model.predict_proba(["https://never-seen.test/QQQQQQQ"])
    assert outputs.shape == (1, 2) and np.isfinite(outputs).all()
    assert model.hasher_.vocabulary_ == vocabulary
    assert "QQ" not in vocabulary
    assert not model.extractor_.rankings_
    stream = io.BytesIO()
    joblib.dump(model, stream)
    stream.seek(0)
    restored = joblib.load(stream)
    assert np.allclose(restored.predict_proba(inputs), model.predict_proba(inputs))
