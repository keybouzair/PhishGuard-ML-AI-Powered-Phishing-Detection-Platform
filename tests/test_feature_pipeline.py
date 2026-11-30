"""Unit tests for the ML feature pipeline and InferenceEngine."""

from __future__ import annotations

import json
import os
import shutil

from ml.feature_pipeline import FEATURE_NAMES, build_feature_frame, extract_feature_vector, extract_host_parts
from ml.inference_engine import InferenceEngine


def test_feature_vector_length_and_frame_columns():
    url = "https://www.github.com/login?next=%2Frepo"
    vec = extract_feature_vector(url)
    assert len(vec) == len(FEATURE_NAMES) == 18

    df = build_feature_frame(url)
    assert list(df.columns) == FEATURE_NAMES
    assert df.shape == (1, 18)


def test_tinyurl_does_not_false_positive_on_microsoft_or_reddit():
    idx = FEATURE_NAMES.index("TinyURL")
    assert extract_feature_vector("https://www.microsoft.com/en-us")[idx] == 0.0
    assert extract_feature_vector("https://www.reddit.com/r/python")[idx] == 0.0
    assert extract_feature_vector("https://bit.ly/3xyzabc")[idx] == 1.0
    assert extract_feature_vector("https://t.co/abc123")[idx] == 1.0


def test_suspicious_tld_checks_host_not_end_of_url():
    idx = FEATURE_NAMES.index("Suspicious_TLD")
    assert extract_feature_vector("http://evil-login.xyz/account/verify.php")[idx] == 1.0
    assert extract_feature_vector("https://www.google.com/search?q=xyz")[idx] == 0.0


def test_host_parts_and_lexical_flags():
    sub, reg, tld = extract_host_parts("login.verify.paypal.co.uk")
    assert sub == "login.verify"
    assert reg == "paypal.co.uk"
    assert tld == "co.uk"

    ip_idx = FEATURE_NAMES.index("Has_IP")
    at_idx = FEATURE_NAMES.index("Has_At_Symbol")
    puny_idx = FEATURE_NAMES.index("Has_Punycode")
    https_idx = FEATURE_NAMES.index("Is_HTTPS")

    vec = extract_feature_vector("http://user@192.168.1.10/login")
    assert vec[ip_idx] == 1.0
    assert vec[at_idx] == 1.0
    assert vec[https_idx] == 0.0

    puny_vec = extract_feature_vector("https://xn--pypal-4ve.com/signin")
    assert puny_vec[puny_idx] == 1.0


def test_inference_engine_loads_trained_pipeline_and_enforces_manifest(tmp_path):
    engine = InferenceEngine(model_dir="model")
    assert engine.is_available()
    assert engine.source == "pipeline"

    res = engine.predict_url("http://192.168.1.50/verify-account/login.php")
    assert res["label"] in (0, 1)
    assert 0.0 <= res["probability"] <= 1.0

    # Tampered model artifact must be refused when MODEL_MANIFEST.json mismatches
    tamper_dir = tmp_path / "model"
    tamper_dir.mkdir()
    shutil.copy("model/phishing_pipeline.joblib", tamper_dir / "phishing_pipeline.joblib")
    with open(tamper_dir / "MODEL_MANIFEST.json", "w", encoding="utf-8") as f:
        json.dump({"phishing_pipeline.joblib": "0" * 64}, f)

    tampered_engine = InferenceEngine(model_dir=str(tamper_dir))
    assert tampered_engine.pipeline_model is None
    assert tampered_engine.source != "pipeline"
