"""Integration and security regression tests for the Flask backend."""

from __future__ import annotations

import base64
import importlib
import json
import os
import sys

import pytest


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test_phishguard.db")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-with-more-than-32-characters-12345")
    monkeypatch.setenv("DATABASE_PATH", db_path)
    monkeypatch.setenv("FLASK_ENV", "testing")
    monkeypatch.setenv("ENABLE_DEEP_SCAN", "false")
    monkeypatch.setenv("PHISHGUARD_CREATE_DEMO_USERS", "0")

    # Reload modules cleanly against isolated temp DB
    for mod_name in ("database", "security", "app"):
        if mod_name in sys.modules:
            del sys.modules[mod_name]

    import database as db
    import app as app_module

    db.init_db()
    db.add_user("alice", "Alice#12345", email="alice@example.com", role="user")
    db.add_user("boss", "Boss#123456", email="boss@example.com", role="admin")

    app_module.app.config["TESTING"] = True
    app_module.app.config["WTF_CSRF_ENABLED"] = False
    with app_module.app.test_client() as test_client:
        yield test_client, app_module, db


def test_health_and_json_404(client):
    test_client, _, _ = client
    resp = test_client.get("/health")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True
    assert body["data"]["status"] == "healthy"

    not_found = test_client.get("/api/does-not-exist")
    assert not_found.status_code == 404
    assert not_found.get_json()["ok"] is False


def test_api_check_validation_and_prediction(client):
    test_client, _, _ = client

    for bad_url in ("javascript:alert(1)", "ftp://evil.com/file", "gopher://127.0.0.1:80"):
        r = test_client.post("/api/check", json={"url": bad_url})
        assert r.status_code == 400

    ok_resp = test_client.post("/api/check", json={"url": "http://192.168.1.5/verify-login.php"})
    assert ok_resp.status_code == 200
    payload = ok_resp.get_json()
    assert payload["ok"] is True
    assert payload["data"]["prediction_label"] in ("Safe", "Unsafe")
    assert payload["data"]["model_source"] == "pipeline"


def test_google_login_rejects_forged_jwt(client):
    test_client, _, _ = client
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"email": "gamingkeybo@gmail.com", "sub": "forged-uid"}).encode()
    ).decode().rstrip("=")
    forged_jwt = f"{header}.{payload}.fakesig"

    resp = test_client.post("/google_login", json={"id_token": forged_jwt})
    assert resp.status_code in (401, 503)


def test_ssrf_blocks_private_and_loopback_ips():
    from core.url_safety import is_safe_target

    assert is_safe_target("http://127.0.0.1:5001/admin") is False
    assert is_safe_target("http://169.254.169.254/latest/meta-data/") is False
    assert is_safe_target("http://10.0.0.1/") is False
    assert is_safe_target("file:///etc/passwd") is False


def test_blocklist_auth_and_admin_user_validation(client):
    test_client, _, _ = client

    # Unauthenticated blocklist read must be rejected
    assert test_client.get("/api/blocklist").status_code == 401
    assert test_client.get("/get_blocklist").status_code == 401

    # Login as admin
    with test_client.session_transaction() as sess:
        sess["user"] = "boss"
        sess["role"] = "admin"

    # Invalid role -> 400
    bad_role = test_client.post(
        "/api/users/add",
        json={"username": "bob", "password": "Bob#123456", "role": "superadmin"},
    )
    assert bad_role.status_code == 400

    # Weak password -> 400 (must not 500)
    weak_pw = test_client.post(
        "/api/users/add",
        json={"username": "bob", "password": "123", "role": "user"},
    )
    assert weak_pw.status_code == 400

    # Users list uses aggregated query cleanly
    users_resp = test_client.get("/api/users")
    assert users_resp.status_code == 200
    assert len(users_resp.get_json()["users"]) >= 2

    # Negative limit clamped safely
    act_resp = test_client.get("/api/activity?limit=-1")
    assert act_resp.status_code == 200


def test_feedback_deduplication_with_special_url_chars(client):
    test_client, _, _ = client
    payload = {
        "url": "https://example.com/50%_off",
        "predicted_label": 1,
        "user_label": 0,
        "comment": "safe promo",
    }
    first = test_client.post("/feedback", json=payload)
    assert first.status_code == 201

    # Different URL that would falsely match SQL LIKE '%50%_off%'
    second_payload = {**payload, "url": "https://example.com/50000off"}
    second = test_client.post("/feedback", json=second_payload)
    assert second.status_code == 201

    # Exact duplicate returns 409
    dup = test_client.post("/feedback", json=payload)
    assert dup.status_code == 409
