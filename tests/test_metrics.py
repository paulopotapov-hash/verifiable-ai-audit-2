from unittest.mock import MagicMock

from audit.anchors.base import AnchorReceipt
from audit.batcher import AuditBatcher
from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger
from audit.observability import metrics


def _event(**overrides) -> AuditEvent:
    defaults = {"event_type": EventType.CACHE_MISS}
    defaults.update(overrides)
    return AuditEvent(**defaults)


def _reset_registry():
    # prometheus_client Counters/Histograms/Gauges accumulate for the
    # lifetime of the process by design (that's how Prometheus scraping
    # works) -- for isolated tests we read current values and assert on
    # the DELTA caused by the action under test, rather than fighting the
    # library to reset global state between tests.
    pass


def _get_counter_value(counter) -> float:
    return counter.collect()[0].samples[0].value


def test_render_metrics_produces_valid_prometheus_text():
    body, content_type = metrics.render_metrics()
    text = body.decode("utf-8")
    assert "audit_anchors_total" in text
    assert "audit_anchor_latency_seconds" in text
    assert content_type.startswith("text/plain")


def test_successful_anchor_increments_anchors_total(tmp_path):
    before = _get_counter_value(metrics.anchors_total)

    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-0"))
    provider = MagicMock()
    provider.anchor.return_value = AnchorReceipt(
        root_hash="x", anchored_at=1.0, provider="mock", reference="tx1", batch_id="b1"
    )
    batcher = AuditBatcher(logger, provider, tmp_path / "receipts.jsonl")
    batcher.anchor_pending_entries()

    after = _get_counter_value(metrics.anchors_total)
    assert after == before + 1


def test_failed_anchor_increments_failures_total(tmp_path):
    before = _get_counter_value(metrics.anchor_failures_total)

    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-0"))
    always_fails = MagicMock()
    always_fails.anchor.side_effect = ConnectionError("down")
    batcher = AuditBatcher(logger, always_fails, tmp_path / "receipts.jsonl")

    try:
        batcher.anchor_pending_entries(max_retries=1, backoff_seconds=0.001)
    except RuntimeError:
        pass

    after = _get_counter_value(metrics.anchor_failures_total)
    assert after == before + 1


def test_failed_verification_increments_verification_failures_total(tmp_path):
    before = _get_counter_value(metrics.verification_failures_total)

    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    logger.append(_event(event_id="req-0"))
    provider = MagicMock()
    provider.anchor.return_value = AnchorReceipt(
        root_hash="x", anchored_at=1.0, provider="mock", reference="tx1", batch_id="b1"
    )
    provider.verify.return_value = True
    batcher = AuditBatcher(logger, provider, tmp_path / "receipts.jsonl")
    batcher.anchor_pending_entries()

    # Tamper after anchoring.
    tampered = _event(event_id="req-0-tampered")
    log_path.write_text(tampered.to_json_line() + "\n")

    result = batcher.verify_entry(0)
    assert result is False

    after = _get_counter_value(metrics.verification_failures_total)
    assert after == before + 1
