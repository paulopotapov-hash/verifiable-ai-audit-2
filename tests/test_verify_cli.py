from audit.anchors.local_chain import LocalHashChainAnchor
from audit.batcher import AuditBatcher
from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger
from verify import _find_index_by_event_id, verify


def _setup(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    batcher = AuditBatcher(logger, anchor, tmp_path / "receipts.jsonl")
    return logger, anchor, batcher


def test_verify_returns_true_for_genuine_anchored_event(tmp_path, capsys):
    logger, _, batcher = _setup(tmp_path)
    logger.append(AuditEvent(event_type=EventType.CACHE_HIT))
    logger.append(AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={"action": "blocked"}))
    batcher.anchor_pending_entries()

    result = verify(tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", tmp_path / "chain.jsonl", index=1)

    assert result is True
    output = capsys.readouterr().out
    assert "VERIFIED" in output
    assert "VERIFICATION FAILED" not in output


def test_verify_returns_false_and_prints_failure_for_tampered_event(tmp_path, capsys):
    log_path = tmp_path / "audit.jsonl"
    logger, _, batcher = _setup(tmp_path)
    logger.append(AuditEvent(event_type=EventType.CACHE_HIT))
    logger.append(AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={"action": "blocked"}))
    batcher.anchor_pending_entries()

    lines = log_path.read_text().splitlines()
    tampered = AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={})
    lines[1] = tampered.to_json_line()
    log_path.write_text("\n".join(lines) + "\n")

    result = verify(tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", tmp_path / "chain.jsonl", index=1)

    assert result is False
    output = capsys.readouterr().out
    assert "VERIFICATION FAILED" in output


def test_verify_returns_false_for_event_not_yet_anchored(tmp_path, capsys):
    logger, _, _ = _setup(tmp_path)
    logger.append(AuditEvent(event_type=EventType.CACHE_HIT))
    # deliberately never anchor

    result = verify(tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", tmp_path / "chain.jsonl", index=0)

    assert result is False
    assert "not yet anchored" in capsys.readouterr().out


def test_verify_returns_false_for_out_of_range_index(tmp_path, capsys):
    logger, _, batcher = _setup(tmp_path)
    logger.append(AuditEvent(event_type=EventType.CACHE_HIT))
    batcher.anchor_pending_entries()

    result = verify(tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", tmp_path / "chain.jsonl", index=99)

    assert result is False


def test_find_index_by_event_id_locates_correct_event(tmp_path):
    logger, _, _ = _setup(tmp_path)
    logger.append(AuditEvent(event_id="alpha", event_type=EventType.CACHE_HIT))
    logger.append(AuditEvent(event_id="beta", event_type=EventType.CACHE_MISS))

    assert _find_index_by_event_id(logger, "beta") == 1
    assert _find_index_by_event_id(logger, "nonexistent") is None
