"""Runtime inference engine with one-time model loading.

Load order:
1) Unified pipeline artifact (phishing_pipeline.joblib)
2) Legacy runtime model (phishingdetection.joblib / simple_model.joblib + optional scaler)
3) Simple classifier fallback

Security: A-07 — All model files are loaded via joblib (never raw pickle.load).
          SHA-256 hashes are verified fail-closed when MODEL_MANIFEST.json exists.
          Pipeline feature count is validated at load time (C-23).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from typing import Any, Optional

import joblib

from ml.feature_pipeline import FEATURE_NAMES, build_feature_frame

logger = logging.getLogger("phishing_app.ml")


class InferenceEngine:
    def __init__(self, model_dir: str = "model"):
        self.model_dir = model_dir
        self.pipeline_model: Optional[Any] = None
        self.threshold: float = 0.5
        self.legacy_model: Optional[Any] = None
        self.legacy_scaler: Optional[Any] = None
        self.simple_predict_url = None
        self.source = "none"
        self._manifest: dict[str, str] = {}
        self._manifest_loaded = False
        self._load_manifest()
        self._load_once()

    # ---------- Manifest & integrity ----------

    def _load_manifest(self) -> None:
        """Load MODEL_MANIFEST.json containing SHA-256 hashes for verification."""
        manifest_path = os.path.join(self.model_dir, "MODEL_MANIFEST.json")
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    self._manifest = data
                    self._manifest_loaded = True
                    logger.info("Model manifest loaded with %d entries", len(self._manifest))
            except Exception as e:
                logger.error("Failed to load model manifest: %s", e)

    def _verify_file_hash(self, path: str) -> bool:
        """Verify SHA-256 hash of model file against MODEL_MANIFEST.json (fail-closed)."""
        basename = os.path.basename(path)
        if not self._manifest_loaded:
            logger.warning(
                "MODEL_MANIFEST.json missing — skipping hash check for %s", basename
            )
            return True

        expected_hash = self._manifest.get(basename)
        if expected_hash is None:
            logger.error(
                "INTEGRITY FAILURE: %s is absent from MODEL_MANIFEST.json — refusing to load",
                basename,
            )
            return False

        sha = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha.update(chunk)
        actual = sha.hexdigest()
        if actual != expected_hash:
            logger.error(
                "INTEGRITY FAILURE: %s expected sha256=%s, got %s — refusing to load",
                basename,
                expected_hash,
                actual,
            )
            return False

        logger.info("Model %s integrity verified (sha256=%s)", basename, actual[:16])
        return True

    # ---------- Load order ----------

    def _load_once(self) -> None:
        if self._load_pipeline_model():
            self.source = "pipeline"
            return

        if self._load_legacy_model():
            self.source = "legacy"
            return

        if self._load_simple_fallback():
            self.source = "simple"
            return

        self.source = "none"

    def _load_pipeline_model(self) -> bool:
        path = os.path.join(self.model_dir, "phishing_pipeline.joblib")
        if not os.path.exists(path):
            return False
        if not self._verify_file_hash(path):
            return False

        try:
            loaded = joblib.load(path)
            if isinstance(loaded, dict) and "pipeline" in loaded:
                model = loaded["pipeline"]
                threshold = float(loaded.get("threshold", 0.5))
            else:
                model = loaded
                threshold = 0.5

            expected = getattr(model, "n_features_in_", None)
            if expected is not None and expected != len(FEATURE_NAMES):
                logger.error(
                    "Pipeline feature mismatch: model expects %d features, pipeline provides %d",
                    expected,
                    len(FEATURE_NAMES),
                )
                return False

            self.pipeline_model = model
            self.threshold = threshold
            logger.info(
                "Loaded unified pipeline from %s (threshold=%.3f)", path, self.threshold
            )
            return True
        except Exception as e:
            logger.error("Failed to load pipeline model %s: %s", path, e)
            return False

    def _load_legacy_model(self) -> bool:
        """Load legacy model using joblib (A-07: never use raw pickle.load)."""
        for name in ("phishingdetection.joblib", "simple_model.joblib"):
            path = os.path.join(self.model_dir, name)
            if not os.path.exists(path):
                continue
            if not self._verify_file_hash(path):
                continue
            try:
                model = joblib.load(path)
                expected = getattr(model, "n_features_in_", None)
                if expected is not None and expected != len(FEATURE_NAMES):
                    logger.warning(
                        "Legacy model %s expects %d features (current pipeline has %d); skipping",
                        name,
                        expected,
                        len(FEATURE_NAMES),
                    )
                    continue

                scaler_path = os.path.join(self.model_dir, "simple_scaler.joblib")
                if name == "simple_model.joblib" and os.path.exists(scaler_path):
                    if self._verify_file_hash(scaler_path):
                        self.legacy_scaler = joblib.load(scaler_path)

                self.legacy_model = model
                logger.info("Loaded legacy model from %s", name)
                return True
            except Exception as e:
                logger.error("Failed to load legacy model %s: %s", name, e)

        pkl_path = os.path.join(self.model_dir, "phishingdetection.pkl")
        if os.path.exists(pkl_path):
            logger.error(
                "A-07: Refusing to load %s via pickle.load() — convert to .joblib format",
                pkl_path,
            )
        return False

    def _load_simple_fallback(self) -> bool:
        try:
            from simple_classifier import predict_url as _simple_predict_url

            self.simple_predict_url = _simple_predict_url
            return True
        except Exception:
            return False

    def is_available(self) -> bool:
        return self.source != "none"

    def _predict_with_model(self, model: Any, url: str, scaler: Optional[Any] = None) -> dict:
        features = build_feature_frame(url)
        model_input = scaler.transform(features.values) if scaler is not None else features

        if hasattr(model, "predict_proba"):
            proba = float(model.predict_proba(model_input)[0][1])
            pred = 1 if proba >= self.threshold else 0
        else:
            pred = int(model.predict(model_input)[0])
            proba = 1.0 if pred == 1 else 0.0

        return {
            "label": pred,
            "is_phishing": pred == 1,
            "probability": proba,
            "score_percent": round(proba * 100, 2),
        }

    def predict_url(self, url: str) -> dict:
        if self.pipeline_model is not None:
            out = self._predict_with_model(self.pipeline_model, url)
            out["source"] = "pipeline"
            return out

        if self.legacy_model is not None:
            out = self._predict_with_model(self.legacy_model, url, scaler=self.legacy_scaler)
            out["source"] = "legacy"
            return out

        if callable(self.simple_predict_url):
            r = self.simple_predict_url(url)
            pred = 1 if r.get("is_phishing") else 0
            score = float(r.get("prediction_score", 0.0))
            return {
                "label": pred,
                "is_phishing": pred == 1,
                "probability": max(0.0, min(1.0, score / 100.0)),
                "score_percent": round(score, 2),
                "source": "simple",
            }

        raise RuntimeError("No inference model is available")
