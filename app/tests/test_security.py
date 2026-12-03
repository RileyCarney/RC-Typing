"""Security tests for public-endpoint deployment of rc-typing."""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from rctyping_app.config import settings
from rctyping_app.core.keystore import KeyStore
from rctyping_app.core.security import validate_registry_url
from rctyping_app.main import create_app


@pytest.fixture(autouse=True)
def isolated_security_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    import rctyping_app.db.session as app_db_session

    app_db_session.reset_db()
    monkeypatch.setattr(settings, "data_dir", tmp_path / "data")
    yield
    app_db_session.reset_db()


def test_public_mode_protects_thoughts_settings_and_docs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "owner_token", "super-secret-owner-token")
    monkeypatch.setattr(settings, "expose_docs", None)

    pub_app = create_app()
    with TestClient(pub_app) as client:
        # Docs disabled in public mode
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404

        # Security headers present
        home = client.get("/")
        assert home.status_code == 200
        assert home.headers.get("x-content-type-options") == "nosniff"
        assert home.headers.get("x-frame-options") == "DENY"
        assert "content-security-policy" in home.headers

        # Unauthenticated requests to owner endpoints fail
        assert client.get("/api/thoughts/brain").status_code == 401
        assert client.get("/api/thoughts/export-zip").status_code == 401
        assert client.post("/api/thoughts", json={"content": "secret", "duration_ms": 1000}).status_code == 401
        assert client.get("/api/settings").status_code == 401
        assert client.put("/api/settings", json={"publish_to_registry": False}).status_code == 401

        # Wrong token returns 403
        assert client.get("/api/thoughts/brain", headers={"X-Owner-Token": "wrong"}).status_code == 403

        # Valid owner token succeeds
        headers = {"X-Owner-Token": "super-secret-owner-token"}
        assert client.get("/api/thoughts/brain", headers=headers).status_code == 200
        assert client.get("/api/settings", headers=headers).status_code == 200


def test_public_mode_visitor_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "owner_token", "owner-tok")

    pub_app = create_app()
    with TestClient(pub_app) as client_a, TestClient(pub_app) as client_b:
        s_resp = client_a.post("/api/sessions", json={"category": "prose"})
        assert s_resp.status_code == 200
        session_id = s_resp.json()["session_id"]

        # Visitor B cannot hijack Visitor A's session
        b_start = client_b.post(f"/api/sessions/{session_id}/start")
        assert b_start.status_code == 404

        b_finish = client_b.post(
            f"/api/sessions/{session_id}/finish",
            json={"events": [{"t_ms": 0, "key": "a", "type": "keydown", "is_trusted": True}]},
        )
        assert b_finish.status_code == 400


def test_ssrf_validation_blocks_private_and_metadata_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "public_mode", True)
    monkeypatch.setattr(settings, "owner_token", "owner-tok")

    for bad_url in [
        "http://127.0.0.1:8001",
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/registry",
        "ftp://example.com/file",
        "https://user:pass@example.com",
    ]:
        with pytest.raises(ValueError):
            validate_registry_url(bad_url)

    pub_app = create_app()
    with TestClient(pub_app) as client:
        res = client.put(
            "/api/settings",
            headers={"X-Owner-Token": "owner-tok"},
            json={"registry_url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert res.status_code == 400


def test_mark_session_started_only_once_and_partial_passage_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "public_mode", True)
    app = create_app()
    with TestClient(app) as client:
        s_resp = client.post("/api/sessions", json={"category": "prose"})
        assert s_resp.status_code == 200
        session_id = s_resp.json()["session_id"]
        passage_text = s_resp.json()["passage"]["text"]

        # First /start sets typing_started
        assert client.post(f"/api/sessions/{session_id}/start").status_code == 200

        import rctyping_app.db.session as app_db_session
        from rctyping_app.db.models import SessionModel

        with app_db_session.get_app_session() as db:
            sess = db.query(SessionModel).filter(SessionModel.id == session_id).first()
            assert sess is not None
            old_ts = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=30)
            sess.started_at = old_ts
            db.commit()

        # Second /start must NOT reset started_at
        assert client.post(f"/api/sessions/{session_id}/start").status_code == 200
        with app_db_session.get_app_session() as db:
            sess = db.query(SessionModel).filter(SessionModel.id == session_id).first()
            assert sess is not None
            assert sess.started_at.replace(tzinfo=None) == old_ts.replace(tzinfo=None)

        # Submitting only 12 chars of a longer passage is flagged as incomplete_passage
        short_events = [
            {"t_ms": i * 100, "key": ch, "type": "keydown", "is_trusted": True}
            for i, ch in enumerate(passage_text[:12])
        ]
        f_resp = client.post(f"/api/sessions/{session_id}/finish", json={"events": short_events})
        assert f_resp.status_code == 200
        assert f_resp.json()["certificate"]["payload"]["integrity"] == "flagged"

        # Second finish on the same session must fail
        f_resp2 = client.post(f"/api/sessions/{session_id}/finish", json={"events": short_events})
        assert f_resp2.status_code == 400


def test_brain_key_encrypted_when_passphrase_set(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    ks = KeyStore(keys_dir=keys_dir, passphrase="strong-passphrase")
    raw_file = (keys_dir / "brain.key").read_text(encoding="utf-8")
    assert raw_file.startswith("enc:v1:")

    token = ks.encrypt_text("hello secret thought")
    ks2 = KeyStore(keys_dir=keys_dir, passphrase="strong-passphrase")
    assert ks2.decrypt_text(token) == "hello secret thought"

    with pytest.raises((ValueError, TypeError)):
        KeyStore(keys_dir=keys_dir, passphrase=None)
