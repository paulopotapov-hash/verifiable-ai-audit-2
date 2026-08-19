from unittest.mock import MagicMock

import pytest

from audit.anchors.base import AnchorReceipt
from audit.batcher import AuditBatcher
from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger
from audit.reliability.circuit_breaker import CircuitBreaker, CircuitOpenError
from audit.reliability.dead_letter import DeadLetterQueue


def _event(**overrides) -> AuditEvent:
    defaults = {"event_type": EventType.CACHE_MISS}
    defaults.update(overrides)
    return AuditEvent(**defaults)


def test_exhausted_retries_are_recorded_to_dead_letter_queue(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-0"))

    always_fails = MagicMock()
    always_fails.anchor.side_effect = ConnectionError("RPC down")

    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    batcher = AuditBatcher(logger, always_fails, tmp_path / "receipts.jsonl", dead_letter_queue=dlq)

    with pytest.raises(RuntimeError):
        batcher.anchor_pending_entries(max_retries=2, backoff_seconds=0.001)

    assert dlq.size() == 1
    entry = dlq.read_all()[0]
    assert entry["range_start"] == 0
    assert entry["range_end"] == 1
    assert "RPC down" in entry["reason"] or "attempts" in entry["reason"]


def test_successful_anchor_does_not_touch_dead_letter_queue(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-0"))

    provider = MagicMock()
    provider.anchor.return_value = AnchorReceipt(
        root_hash="x", anchored_at=1.0, provider="mock", reference="tx1", batch_id="b1"
    )
    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    batcher = AuditBatcher(logger, provider, tmp_path / "receipts.jsonl", dead_letter_queue=dlq)

    record = batcher.anchor_pending_entries()

    assert record["state"] == "confirmed"
    assert dlq.size() == 0


def test_circuit_breaker_opens_after_repeated_failures_across_calls(tmp_path):
    """
    The circuit breaker's whole point is tracking failures ACROSS
    separate calls, not just within one retry loop -- this test anchors
    that by making two separate anchor_pending_entries() calls (each
    appending a new event first) and confirming the breaker accumulates
    state between them.
    """
    logger = AuditLogger(tmp_path / "audit.jsonl")
    always_fails = MagicMock()
    always_fails.anchor.side_effect = ConnectionError("RPC down")

    breaker = CircuitBreaker(failure_threshold=2, reset_timeout_seconds=999)  # won't reset mid-test
    batcher = AuditBatcher(logger, always_fails, tmp_path / "receipts.jsonl", circuit_breaker=breaker)

    logger.append(_event(event_id="req-0"))
    with pytest.raises(RuntimeError):
        batcher.anchor_pending_entries(max_retries=1, backoff_seconds=0.001)

    logger.append(_event(event_id="req-1"))
    with pytest.raises(RuntimeError):
        batcher.anchor_pending_entries(max_retries=1, backoff_seconds=0.001)

    # After 2 consecutive failures (one per call, threshold=2), the
    # breaker should now be open -- a third attempt should fail via
    # CircuitOpenError specifically (distinct from RuntimeError, so a
    # caller can tell "retries exhausted for this batch" apart from "the
    # breaker is rejecting everything right now, don't even retry"),
    # WITHOUT ever calling the provider again.
    always_fails.anchor.reset_mock()
    logger.append(_event(event_id="req-2"))
    with pytest.raises(CircuitOpenError):
        batcher.anchor_pending_entries(max_retries=3, backoff_seconds=0.001)

    always_fails.anchor.assert_not_called()  # breaker rejected before even trying


def test_open_circuit_breaker_batch_is_still_recorded_to_dlq(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    always_fails = MagicMock()
    always_fails.anchor.side_effect = ConnectionError("RPC down")

    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_seconds=999)
    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    batcher = AuditBatcher(
        logger, always_fails, tmp_path / "receipts.jsonl", circuit_breaker=breaker, dead_letter_queue=dlq
    )

    logger.append(_event(event_id="req-0"))
    with pytest.raises(RuntimeError):
        batcher.anchor_pending_entries(max_retries=1, backoff_seconds=0.001)  # opens the breaker

    logger.append(_event(event_id="req-1"))
    with pytest.raises(CircuitOpenError):
        batcher.anchor_pending_entries(max_retries=3, backoff_seconds=0.001)  # rejected by open breaker

    assert dlq.size() == 2  # both failures recorded, regardless of which mechanism caused them


def test_concurrent_calls_do_not_double_anchor_the_same_range(tmp_path):
    """
    Simulates two "processes" (here, two AuditBatcher instances pointed
    at the same files, standing in for two OS processes) racing to
    anchor the same pending range. The file lock should serialize them:
    only one should actually call the provider for that range; the
    second should see it already covered (via the range-based bookkeeping)
    once it acquires the lock after the first finishes.
    """
    log_path = tmp_path / "audit.jsonl"
    receipts_path = tmp_path / "receipts.jsonl"
    logger_a = AuditLogger(log_path)
    logger_a.append(_event(event_id="req-0"))

    provider = MagicMock()
    provider.anchor.return_value = AnchorReceipt(
        root_hash="x", anchored_at=1.0, provider="mock", reference="tx1", batch_id="b1"
    )

    batcher_a = AuditBatcher(AuditLogger(log_path), provider, receipts_path)
    batcher_b = AuditBatcher(AuditLogger(log_path), provider, receipts_path)

    # Sequential here (true OS-level concurrency isn't practical to force
    # deterministically in a unit test), but both go through the same
    # lock file and the same range-tracking logic that would serialize
    # genuinely concurrent processes.
    first = batcher_a.anchor_pending_entries()
    second = batcher_b.anchor_pending_entries()

    assert first is not None
    assert second is None  # nothing new for batcher_b to anchor
    assert provider.anchor.call_count == 1
