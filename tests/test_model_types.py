import joblib
import numpy as np
from sklearn.base import clone

from app.model_types import OnlineURLClassifier


def test_streaming_batch_boundaries_and_trusted_roundtrip(tmp_path):
    # Synthetic examples verify estimator mechanics, not detection accuracy.
    values = [
        "https://example.com",
        "http://192.0.2.1/verify",
        "https://python.org",
        "https://g00gle.com",
        "https://wikipedia.org",
        "https://other.example/login",
    ]
    estimator = OnlineURLClassifier(n_features=1024, epochs=2, batch_size=2)
    model = clone(estimator).fit(values, [0, 1, 0, 1, 0, 1])
    combined = model.predict_proba(values)
    separate = np.vstack([model.predict_proba([value]) for value in values])
    assert combined.shape == (6, 2)
    assert np.isfinite(combined).all()
    np.testing.assert_allclose(combined.sum(axis=1), 1, atol=1e-6)
    np.testing.assert_allclose(combined, separate, atol=1e-5)
    path = tmp_path / "trusted-test.joblib"
    joblib.dump(model, path)
    np.testing.assert_allclose(
        joblib.load(path).predict_proba(values), combined, atol=1e-6
    )
