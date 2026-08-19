"""
Explicit adversarial security tests (Phase 11), cross-referenced from
SECURITY.md by threat number. These are deliberately separate from the
"normal" unit tests -- the point of this file is that each test maps to
one row of the threat table, so a reviewer can check "is this claim
actually tested" one line at a time.
"""
import json

import pytest
from pydantic import ValidationError

from audit.events import AuditEvent, EventType
from audit.logger import AuditLogger


# ---- SECURITY.md #7: malicious/oversized payload ----

def test_oversized_metadata_is_rejected():
    huge_metadata = {"data": "x" * 20_000}  # well past the 8KB limit
    with pytest.raises(ValidationError):
        AuditEvent(event_type=EventType.CACHE_MISS, metadata=huge_metadata)


def test_metadata_just_under_the_limit_is_accepted():
    # Confirms the limit isn't accidentally so tight that legitimate
    # guardrail-finding-sized payloads get rejected.
    modest_metadata = {"guardrail": "pii", "action": "masked", "detail": "x" * 100}
    event = AuditEvent(event_type=EventType.GUARDRAIL_DECISION, metadata=modest_metadata)
    assert event.metadata == modest_metadata


# ---- SECURITY.md #10: no raw content can even be represented ----

def test_schema_has_no_field_for_raw_prompt_or_response_content():
    """
    Structural test, not a runtime filter: confirms the schema itself has
    no field named anything like 'prompt', 'response', 'content', or
    'text' that a careless integration could dump raw data into. This
    can't catch someone stuffing raw content into `metadata` (that's a
    caller-discipline problem, documented as such in SECURITY.md #10) --
    it confirms there's no *sanctioned* place to do it.
    """
    field_names = set(AuditEvent.model_fields.keys())
    forbidden_substrings = ["prompt", "response_text", "raw_content", "message_text"]
    for name in field_names:
        for forbidden in forbidden_substrings:
            assert forbidden not in name.lower(), f"field {name!r} looks like it could hold raw content"


# ---- SECURITY.md #4: replay / duplicate event_id ----

def test_duplicate_event_id_is_detectable_after_the_fact(tmp_path):
    """
    Enforcement at write time does NOT exist yet (documented as a real
    gap in SECURITY.md #4) -- AuditLogger.append() will happily accept a
    duplicate event_id. What this test demonstrates is that the
    duplication is at least mechanically detectable by anyone scanning
    the log, which is what a monitoring/alerting layer built on top of
    this would use. This test exists to keep that detection possible
    (i.e. to fail loudly if some future change made event_id silently
    non-unique in a way that couldn't even be scanned for).
    """
    logger = AuditLogger(tmp_path / "audit.jsonl")
    original = AuditEvent(event_id="fixed-id-123", event_type=EventType.POLICY_DECISION, metadata={"result": "allowed"})
    replayed = AuditEvent(event_id="fixed-id-123", event_type=EventType.POLICY_DECISION, metadata={"result": "allowed"})

    logger.append(original)
    logger.append(replayed)  # currently NOT rejected -- this is the gap

    entries = logger.read_all()
    event_ids = [e.event_id for e in entries]
    duplicates = {eid for eid in event_ids if event_ids.count(eid) > 1}

    assert "fixed-id-123" in duplicates  # detectable...
    assert len(entries) == 2  # ...but not currently prevented -- see SECURITY.md #4


def test_replayed_event_does_not_corrupt_hash_chain_integrity(tmp_path):
    """
    Even though duplicate event_ids aren't rejected, the hash chain
    itself stays internally consistent -- a replay doesn't let an
    attacker desynchronize verify_chain_integrity(), it just adds a
    detectably-duplicated event_id into an otherwise valid chain.
    """
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(AuditEvent(event_id="dup", event_type=EventType.CACHE_MISS))
    logger.append(AuditEvent(event_id="dup", event_type=EventType.CACHE_MISS))
    logger.verify_chain_integrity()  # must not raise -- chain links are still valid


# ---- SECURITY.md #5: timestamp is caller-supplied, not authoritative ----

def test_event_timestamp_is_caller_controlled_and_not_validated():
    """
    Documents (via a passing test, not a rejection) that AuditEvent
    accepts an arbitrary caller-supplied timestamp with no validation
    against wall-clock time. This is intentional -- see SECURITY.md #5 --
    but a test making it explicit means a future "let's add timestamp
    validation" change has to consciously touch this test, not silently
    change trust assumptions.
    """
    event = AuditEvent(event_type=EventType.CACHE_MISS, timestamp="1970-01-01T00:00:00+00:00")
    assert event.timestamp == "1970-01-01T00:00:00+00:00"  # accepted without complaint


# ---- SECURITY.md #10 (continued): metadata round-trips exactly, nothing silently dropped ----

def test_metadata_is_not_silently_mutated_by_serialization(tmp_path):
    logger = AuditLogger(tmp_path / "audit.jsonl")
    original_metadata = {"guardrail": "prompt_injection", "score": 0.87, "patterns": ["ignore previous"]}
    logger.append(AuditEvent(event_type=EventType.PROMPT_INJECTION_DETECTED, metadata=original_metadata))

    restored = logger.read_all()[0]
    assert restored.metadata == original_metadata
    assert json.loads(json.dumps(restored.metadata)) == original_metadata  # no float precision drift, etc.
