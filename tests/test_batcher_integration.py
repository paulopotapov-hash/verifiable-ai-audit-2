"""
End-to-end tests for AuditBatcher, using LocalHashChainAnchor so this
suite runs anywhere with no network access or funded wallet.
"""
from unittest.mock import MagicMock

from audit.anchors.base import AnchorReceipt
from audit.anchors.local_chain import LocalHashChainAnchor
from audit.batcher import AuditBatcher
from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger


def _event(**overrides) -> AuditEvent:
    defaults = {"event_type": EventType.CACHE_MISS}
    defaults.update(overrides)
    return AuditEvent(**defaults)


def _make_batcher(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    batcher = AuditBatcher(logger, anchor, tmp_path / "receipts.jsonl")
    return logger, batcher


def test_anchor_pending_entries_returns_none_when_log_is_empty(tmp_path):
    _, batcher = _make_batcher(tmp_path)
    assert batcher.anchor_pending_entries() is None


def test_anchor_pending_entries_batches_all_new_log_entries(tmp_path):
    logger, batcher = _make_batcher(tmp_path)
    for i in range(3):
        logger.append(_event(event_id=f"req-{i}"))

    record = batcher.anchor_pending_entries()

    assert record["range_start"] == 0
    assert record["range_end"] == 3
    assert record["merkle_root"]


def test_second_call_only_batches_newly_added_entries(tmp_path):
    logger, batcher = _make_batcher(tmp_path)
    logger.append(_event(event_id="req-0"))
    batcher.anchor_pending_entries()

    logger.append(_event(event_id="req-1"))
    second_record = batcher.anchor_pending_entries()

    assert second_record["range_start"] == 1
    assert second_record["range_end"] == 2


def test_calling_anchor_pending_entries_again_with_no_new_events_is_a_noop(tmp_path):
    logger, batcher = _make_batcher(tmp_path)
    logger.append(_event(event_id="req-0"))
    first = batcher.anchor_pending_entries()

    assert batcher.anchor_pending_entries() is None  # nothing new -- not a re-anchor, not an error
    assert len(batcher._read_batch_records()) == 1  # confirms no duplicate record was written
    assert first is not None


def test_verify_entry_succeeds_for_untampered_log(tmp_path):
    logger, batcher = _make_batcher(tmp_path)
    for i in range(4):
        logger.append(_event(event_id=f"req-{i}"))
    batcher.anchor_pending_entries()

    for i in range(4):
        assert batcher.verify_entry(i) is True


def test_verify_entry_fails_for_entry_not_yet_anchored(tmp_path):
    logger, batcher = _make_batcher(tmp_path)
    logger.append(_event(event_id="req-0"))
    assert batcher.verify_entry(0) is False


def test_tampering_with_a_logged_entry_after_anchoring_is_detected(tmp_path):
    """
    The headline scenario: a guardrail decision gets logged, the batch
    gets anchored, then someone edits the raw log file afterward. Because
    verify_entry rebuilds the batch's tree from CURRENT log content,
    tampering with entry 1 fails verification for the WHOLE batch (0, 1,
    2) -- not just entry 1. Documented trade-off, see
    docs/ARCHITECTURE.md "Batch size trade-off".
    """
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    batcher = AuditBatcher(logger, anchor, tmp_path / "receipts.jsonl")

    logger.append(_event(event_id="req-0"))
    logger.append(_event(
        event_id="req-1", event_type=EventType.PROMPT_INJECTION_DETECTED,
        metadata={"action": "blocked"},
    ))
    logger.append(_event(event_id="req-2", event_type=EventType.CACHE_HIT))
    batcher.anchor_pending_entries()

    assert batcher.verify_entry(0) is True
    assert batcher.verify_entry(1) is True
    assert batcher.verify_entry(2) is True

    lines = log_path.read_text().splitlines()
    tampered = _event(event_id="req-1", event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={})
    lines[1] = tampered.to_json_line()
    log_path.write_text("\n".join(lines) + "\n")

    assert batcher.verify_entry(0) is False
    assert batcher.verify_entry(1) is False
    assert batcher.verify_entry(2) is False


def test_verify_entry_returns_false_for_index_beyond_any_batch(tmp_path):
    logger, batcher = _make_batcher(tmp_path)
    logger.append(_event(event_id="req-0"))
    batcher.anchor_pending_entries()
    assert batcher.verify_entry(50) is False


# ---- Phase 6: reliability (retry, idempotency) ----

def test_anchor_is_retried_on_transient_failure_then_succeeds(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-0"))

    flaky_provider = MagicMock()
    flaky_provider.anchor.side_effect = [
        ConnectionError("RPC timeout"),
        ConnectionError("RPC timeout"),
        AnchorReceipt(root_hash="x", anchored_at=1.0, provider="mock", reference="ok-on-3rd-try"),
    ]
    batcher = AuditBatcher(logger, flaky_provider, tmp_path / "receipts.jsonl")

    record = batcher.anchor_pending_entries(max_retries=3, backoff_seconds=0.001)

    assert record["receipt"]["reference"] == "ok-on-3rd-try"
    assert flaky_provider.anchor.call_count == 3


def test_anchor_raises_after_exhausting_retries(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-0"))

    always_fails = MagicMock()
    always_fails.anchor.side_effect = ConnectionError("RPC down")
    batcher = AuditBatcher(logger, always_fails, tmp_path / "receipts.jsonl")

    try:
        batcher.anchor_pending_entries(max_retries=2, backoff_seconds=0.001)
        assert False, "expected RuntimeError"
    except RuntimeError as e:
        assert "after 2 attempts" in str(e)
    assert always_fails.anchor.call_count == 2


def test_already_anchored_record_for_root_finds_existing_match(tmp_path):
    """
    Direct unit test of the idempotency guard itself, rather than trying
    to engineer two genuinely different batches that collide on a
    SHA-256 root (not practically constructible, and not the point --
    the guard exists as defense-in-depth for local-state inconsistencies,
    e.g. a crash between anchoring and recording the receipt, not as the
    primary duplicate-prevention mechanism. The primary mechanism is the
    range-based bookkeeping in `_next_unbatched_range`, exercised by
    `test_calling_anchor_pending_entries_again_with_no_new_events_is_a_noop`
    above.)
    """
    import json

    logger = AuditLogger(tmp_path / "audit.jsonl")
    provider = MagicMock()
    batcher = AuditBatcher(logger, provider, tmp_path / "receipts.jsonl")

    fake_record = {
        "range_start": 0, "range_end": 1,
        "merkle_root": "deadbeef" * 8,
        "receipt": {"root_hash": "deadbeef" * 8, "anchored_at": 1.0, "provider": "mock", "reference": "tx1"},
    }
    with open(batcher.receipts_path, "a") as f:
        f.write(json.dumps(fake_record) + "\n")

    found = batcher._already_anchored_record_for_root("deadbeef" * 8)
    assert found == fake_record

    not_found = batcher._already_anchored_record_for_root("cafebabe" * 8)
    assert not_found is None
