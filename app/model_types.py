"""Persistable model wrappers; training and runtime import the same class."""

import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin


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
