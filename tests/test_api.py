"""
End-to-end tests against the real FastAPI app via TestClient -- exercises
actual HTTP request/response handling, not just the underlying functions
directly. Runs against isolated temp files per test (via monkeypatching
the module-level path constants before the app's lifespan creates its
state), so tests never touch each other's data or any real file outside
tmp_path.
"""
import pytest
from fastapi.testclient import TestClient

import api.app as app_module
from audit.events import AuditEvent, EventType


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(app_module, "RECEIPTS_PATH", tmp_path / "receipts.jsonl")
    monkeypatch.setattr(app_module, "CHAIN_PATH", tmp_path / "chain.jsonl")
    monkeypatch.setattr(app_module, "DLQ_PATH", tmp_path / "dead_letters.jsonl")

    with TestClient(app_module.app) as c:
        yield c


def test_health_endpoint_reports_healthy(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["healthy"] is True
    assert body["checks"]["log_file_accessible"] is True


def test_metrics_endpoint_returns_prometheus_text(client):
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "audit_anchors_total" in response.text
    assert response.headers["content-type"].startswith("text/plain")


def test_verify_by_index_for_unanchored_event_returns_not_verified(client):
    logger = app_module.app.state.audit_logger
    logger.append(AuditEvent(event_type=EventType.CACHE_MISS))

    response = client.get("/verify/0")
    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is False  # not yet anchored


def test_verify_by_index_for_anchored_genuine_event_returns_verified(client):
    logger = app_module.app.state.audit_logger
    logger.append(AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={"action": "blocked"}))

    anchor_response = client.post("/anchor")
    assert anchor_response.status_code == 200

    verify_response = client.get("/verify/0")
    body = verify_response.json()
    assert body["verified"] is True
    assert body["event_type"] == "prompt_injection_detected"


def test_verify_by_index_out_of_range_returns_404(client):
    response = client.get("/verify/999")
    assert response.status_code == 404


def test_verify_by_event_id_locates_correct_event(client):
    logger = app_module.app.state.audit_logger
    event = logger.append(AuditEvent(event_type=EventType.CACHE_HIT))
    logger.append(AuditEvent(event_type=EventType.CACHE_MISS))  # a second, different event

    response = client.get(f"/verify/by-event-id/{event.event_id}")
    assert response.status_code == 200
    assert response.json()["event_id"] == event.event_id


def test_verify_by_unknown_event_id_returns_404(client):
    response = client.get("/verify/by-event-id/does-not-exist")
    assert response.status_code == 404


def test_anchor_with_nothing_pending_returns_204(client):
    response = client.post("/anchor")
    assert response.status_code == 204


def test_anchor_with_pending_events_returns_batch_record(client):
    logger = app_module.app.state.audit_logger
    logger.append(AuditEvent(event_type=EventType.CACHE_MISS))

    response = client.post("/anchor")
    assert response.status_code == 200
    body = response.json()
    assert body["range_start"] == 0
    assert body["range_end"] == 1


def test_tampering_after_anchoring_is_reflected_in_verify_endpoint(client):
    log_path = app_module.LOG_PATH
    logger = app_module.app.state.audit_logger
    logger.append(AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={"action": "blocked"}))
    client.post("/anchor")

    assert client.get("/verify/0").json()["verified"] is True

    tampered = AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={})
    log_path.write_text(tampered.to_json_line() + "\n")

    assert client.get("/verify/0").json()["verified"] is False
