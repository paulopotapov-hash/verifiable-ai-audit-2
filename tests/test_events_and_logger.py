import pytest

from audit.events import GENESIS_EVENT_HASH, AuditEvent, EventType
from audit.logger import AuditLogger, ChainBrokenError


def _event(**overrides) -> AuditEvent:
    defaults = {"event_type": EventType.CACHE_MISS}
    defaults.update(overrides)
    return AuditEvent(**defaults)


def test_event_hash_is_deterministic():
    event = _event(metadata={"a": 1})
    assert event.event_hash() == event.event_hash()


def test_event_hash_changes_if_metadata_changes():
    base = _event(metadata={})
    changed = _event(metadata={"guardrail": "pii"})
    assert base.event_hash() != changed.event_hash()


def test_event_hash_is_order_independent_for_metadata_keys():
    a = _event(event_id="x", timestamp="t", metadata={"a": 1, "b": 2})
    b = _event(event_id="x", timestamp="t", metadata={"b": 2, "a": 1})
    assert a.event_hash() == b.event_hash()


def test_round_trip_through_json_line():
    event = _event(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata={"action": "blocked"})
    restored = AuditEvent.from_json_line(event.to_json_line())
    assert restored.event_hash() == event.event_hash()


def test_schema_version_defaults_to_current():
    assert _event().schema_version == "1.0"


# ---- AuditLogger: basic append/read ----

def test_logger_append_and_read_all(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event(event_id="req-1"))
    logger.append(_event(event_id="req-2"))

    entries = logger.read_all()
    assert len(entries) == 2
    assert entries[0].event_id == "req-1"
    assert entries[1].event_id == "req-2"


def test_logger_read_all_on_empty_log_returns_empty_list(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    assert logger.read_all() == []


def test_logger_read_range_is_slice_like(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    for i in range(5):
        logger.append(_event(event_id=f"req-{i}"))
    middle = logger.read_range(1, 3)
    assert [e.event_id for e in middle] == ["req-1", "req-2"]


# ---- Event-level hash chain ----

def test_first_event_chains_to_genesis(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_event())
    entries = logger.read_all()
    assert entries[0].previous_event_hash == GENESIS_EVENT_HASH


def test_second_event_chains_to_first_events_hash(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    chained_first = logger.append(_event())
    logger.append(_event())

    entries = logger.read_all()
    assert entries[1].previous_event_hash == chained_first.event_hash()


def test_verify_chain_integrity_passes_for_untouched_log(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    for i in range(5):
        logger.append(_event(event_id=f"req-{i}"))
    logger.verify_chain_integrity()  # should not raise


def test_verify_chain_integrity_detects_a_modified_event(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    for i in range(3):
        logger.append(_event(event_id=f"req-{i}"))

    lines = log_path.read_text().splitlines()
    entries = logger.read_all()
    tampered = entries[1].model_copy(update={"metadata": {"tampered": True}})
    # Keep the same previous_event_hash (as a naive tamperer might, not
    # realizing the chain also has to be fixed forward) to prove the
    # break is detected even when the tamperer didn't touch that field.
    lines[1] = tampered.to_json_line()
    log_path.write_text("\n".join(lines) + "\n")

    with pytest.raises(ChainBrokenError) as exc_info:
        logger.verify_chain_integrity()
    assert exc_info.value.at_index == 2  # break shows up when checking entry 2's link to the tampered entry 1


def test_verify_chain_integrity_detects_a_deleted_event(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    for i in range(4):
        logger.append(_event(event_id=f"req-{i}"))

    lines = log_path.read_text().splitlines()
    del lines[1]  # remove req-1 entirely
    log_path.write_text("\n".join(lines) + "\n")

    with pytest.raises(ChainBrokenError):
        logger.verify_chain_integrity()


def test_verify_chain_integrity_detects_reordered_events(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    for i in range(3):
        logger.append(_event(event_id=f"req-{i}"))

    lines = log_path.read_text().splitlines()
    lines[0], lines[1] = lines[1], lines[0]  # swap the first two
    log_path.write_text("\n".join(lines) + "\n")

    with pytest.raises(ChainBrokenError):
        logger.verify_chain_integrity()
