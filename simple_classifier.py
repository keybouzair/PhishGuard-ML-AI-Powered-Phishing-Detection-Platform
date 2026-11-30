"""Simple Phishing URL Classifier wrapper backed by canonical feature pipeline."""

from __future__ import annotations

import os
import joblib

from ml.feature_pipeline import build_feature_frame, extract_feature_vector


class PhishingClassifier:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.threshold = 0.5
        self.pipeline_path = "model/phishing_pipeline.joblib"
        self.model_path = "model/simple_model.joblib"
        self.scaler_path = "model/simple_scaler.joblib"
        self._load_or_create_model()

    def _load_or_create_model(self):
        """Load unified pipeline first, then legacy model + scaler."""
        if os.path.exists(self.pipeline_path):
            loaded = joblib.load(self.pipeline_path)
            if isinstance(loaded, dict) and "pipeline" in loaded:
                self.model = loaded["pipeline"]
                self.threshold = float(loaded.get("threshold", 0.5))
            else:
                self.model = loaded
            return

        if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
            self.model = joblib.load(self.model_path)
            self.scaler = joblib.load(self.scaler_path)
            return

        raise FileNotFoundError(
            f"Classifier model files not found ({self.pipeline_path} or {self.model_path}). "
            "Run train.py to generate them."
        )

    def predict(self, features):
        if self.model is None:
            raise RuntimeError("Model not loaded")

        if self.scaler is not None:
            import numpy as np
            arr = np.array(features).reshape(1, -1)
            model_input = self.scaler.transform(arr)
        else:
            model_input = features

        proba_arr = self.model.predict_proba(model_input)[0]
        phishing_score = float(proba_arr[1] if len(proba_arr) > 1 else proba_arr[0])
        prediction = 1 if phishing_score >= self.threshold else 0
        return int(prediction), phishing_score


classifier = PhishingClassifier()


def extract_simple_features(url: str) -> list[float]:
    """Delegate to canonical feature pipeline (single source of truth)."""
    return extract_feature_vector(url)


def predict_url(url: str) -> dict:
    """Predict phishing risk for a single URL."""
    try:
        features_df = build_feature_frame(url)
        prediction, score = classifier.predict(features_df)
        label = "Unsafe" if prediction == 1 else "Safe"
        return {
            "url": url,
            "prediction_label": label,
            "prediction_score": score * 100,
            "is_phishing": prediction == 1,
        }
    except Exception as e:
        return {
            "url": url,
            "prediction_label": "Error",
            "prediction_score": 0,
            "is_phishing": False,
            "error": str(e),
        }
