"""Persistable model wrappers; training and runtime import the same class."""

import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import SGDClassifier
from sklearn.preprocessing import StandardScaler
from scipy import sparse
from .features import URLFeatures, URLCategories, model_url_text


class ProbabilityEnsemble(ClassifierMixin, BaseEstimator):
    """Average independently trained pipeline outputs using fixed validation weights."""

    def __init__(self, models, weights):
        self.models = models
        self.weights = weights
        self.classes_ = np.array([0, 1])

    def predict_proba(self, X):
        outputs = [model.predict_proba(X) for model in self.models]
        return np.average(outputs, axis=0, weights=self.weights)

    def predict(self, X):
        return self.classes_[self.predict_proba(X).argmax(axis=1)]


class OnlineURLClassifier(ClassifierMixin, BaseEstimator):
    """Bounded-memory URL learner using sklearn hashing and incremental logistic SGD."""

    def __init__(
        self,
        n_features=2**20,
        alpha=1e-6,
        epochs=3,
        batch_size=2048,
        random_state=42,
        char_weight=2.0,
        category_weight=0.5,
        numeric_weight=0.35,
        verbose=False,
    ):
        self.n_features = n_features
        self.alpha = alpha
        self.epochs = epochs
        self.batch_size = batch_size
        self.random_state = random_state
        self.char_weight = char_weight
        self.category_weight = category_weight
        self.numeric_weight = numeric_weight
        self.verbose = verbose

    def _numeric(self, X):
        return np.log1p(self.extractor_.transform(X)).astype(np.float32)

    def _matrix(self, X):
        chars = self.hasher_.transform(X) * self.char_weight
        rows = self.categories_.transform(X)
        tokens = [["tld=" + str(row[0]), "extension=" + str(row[1])] for row in rows]
        categories = self.category_hasher_.transform(tokens) * self.category_weight
        numbers = (
            np.clip(self.scaler_.transform(self._numeric(X)), -10, 10).astype(
                np.float32
            )
            * self.numeric_weight
        )
        return sparse.hstack(
            [chars, categories, sparse.csr_matrix(numbers)],
            format="csr",
            dtype=np.float32,
        )

    def fit(self, X, y):
        values = np.asarray(X, dtype=object)
        labels = np.asarray(y, dtype=np.int64)
        self.extractor_ = URLFeatures()
        self.categories_ = URLCategories()
        self.scaler_ = StandardScaler()
        self.hasher_ = HashingVectorizer(
            analyzer="char",
            ngram_range=(2, 5),
            n_features=self.n_features,
            alternate_sign=False,
            norm="l2",
            dtype=np.float32,
            preprocessor=model_url_text,
        )
        self.category_hasher_ = FeatureHasher(
            n_features=4096, input_type="string", alternate_sign=False, dtype=np.float32
        )
        for start in range(0, len(values), self.batch_size):
            self.scaler_.partial_fit(
                self._numeric(values[start : start + self.batch_size])
            )
        self.classifier_ = SGDClassifier(
            loss="log_loss",
            alpha=self.alpha,
            average=True,
            random_state=self.random_state,
        )
        self.classes_ = np.array([0, 1])
        rng = np.random.default_rng(self.random_state)
        for epoch in range(self.epochs):
            order = rng.permutation(len(values))
            for start in range(0, len(order), self.batch_size):
                selected = order[start : start + self.batch_size]
                self.classifier_.partial_fit(
                    self._matrix(values[selected]),
                    labels[selected],
                    classes=self.classes_,
                )
            if self.verbose:
                print(
                    f"Streaming epoch {epoch + 1}/{self.epochs}: {len(values):,} training rows",
                    flush=True,
                )
        return self

    def predict_proba(self, X):
        values = np.asarray(X, dtype=object)
        return np.vstack(
            [
                self.classifier_.predict_proba(
                    self._matrix(values[start : start + self.batch_size])
                )
                for start in range(0, len(values), self.batch_size)
            ]
        )

    def predict(self, X):
        return self.classes_[self.predict_proba(X).argmax(axis=1)]
