"""
Canonical audit event schema (Phase 3) + event-level hash chain (Phase 5
of the original spec).

Two integrity mechanisms exist in this system, at two different layers,
and it's important to be precise about why both exist rather than picking
just one -- see docs/DESIGN_DECISIONS.md for the full trade-off writeup.
Short version:

  - `previous_event_hash` (this file): a hash chain at the LOG level.
    Cheap (no batching, no external call), detects deletion/reorder/
    insertion of events *within the log itself*, immediately, without
    waiting for a batch to be anchored. But a hash chain alone gives NO
    external tamper evidence -- a single actor with write access to the
    whole log can regenerate a self-consistent chain from scratch. It
    only raises the cost of tampering (you have to rewrite everything
    after the edit), it doesn't make tampering detectable by an outsider.

  - Merkle batching + blockchain anchor (audit/merkle.py, audit/batcher.py):
    the layer that actually achieves EXTERNAL tamper evidence -- once a
    batch's root is anchored, nobody (including the log's own operator)
    can quietly rewrite history from that point without the rewrite being
    detectable by anyone re-verifying against the chain.

Using both: the hash chain catches local corruption/reordering cheaply
and immediately; the periodic external anchor is what makes "cheaply
detectable" become "provably detectable by someone who trusts nothing
about this application."
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, ClassVar

from pydantic import BaseModel, Field, field_validator

SCHEMA_VERSION = "1.0"

GENESIS_EVENT_HASH = "0" * 64


class EventType(str, Enum):
    REQUEST_RECEIVED = "request_received"
    MODEL_SELECTED = "model_selected"
    TOOL_INVOCATION = "tool_invocation"
    TOOL_RESULT = "tool_result"
    AGENT_STEP = "agent_step"
    RAG_RETRIEVAL = "rag_retrieval"
    GUARDRAIL_DECISION = "guardrail_decision"
    PROMPT_INJECTION_DETECTED = "prompt_injection_detected"
    PII_DETECTED = "pii_detected"
    CACHE_HIT = "cache_hit"
    CACHE_MISS = "cache_miss"
    GROUNDING_VERIFICATION = "grounding_verification"
    POLICY_DECISION = "policy_decision"
    ERROR = "error"
    FINAL_RESPONSE = "final_response"


class AuditEvent(BaseModel):
    """
    A single, canonical, versioned audit event.

    Deliberately absent from this schema, as a structural (not just
    policy) guarantee: any field for raw prompt/response content, PII,
    or secrets. If someone needs to prove two prompts were identical,
    they hash the prompt *before* it reaches this system and pass in
    `input_hash` -- this schema never sees or stores the original text.
    See docs/ARCHITECTURE.md Section 6 for the full data-flow table.
    """

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = SCHEMA_VERSION
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    tenant_id: str | None = None
    trace_id: str | None = None
    parent_event_id: str | None = None
    sequence_number: int | None = None

    event_type: EventType
    actor: str | None = None
    model: str | None = None
    provider: str | None = None

    input_hash: str | None = None
    output_hash: str | None = None

    metadata: dict[str, Any] = Field(default_factory=dict)

    # SECURITY.md #7: unbounded metadata is a resource-exhaustion vector
    # (an attacker/careless caller stuffing megabytes into a field meant
    # for small structured decisions). 8KB is generous for what this
    # schema is actually for -- guardrail findings, policy reasons, tool
    # names -- and deliberately not configurable per-instance, so it
    # can't be silently raised by a caller trying to work around it.
    _MAX_METADATA_BYTES: ClassVar[int] = 8192

    @field_validator("metadata")
    @classmethod
    def _bound_metadata_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        size = len(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        if size > cls._MAX_METADATA_BYTES:
            raise ValueError(
                f"metadata is {size} bytes, exceeding the {cls._MAX_METADATA_BYTES}-byte limit. "
                f"This schema is for structured decisions/findings, not bulk content -- if you need "
                f"to reference something larger, hash it and store the hash, or store it off-schema "
                f"and reference it by id."
            )
        return value

    # Populated by AuditLogger.append(), not by the caller -- see
    # AuditLogger._chain_next(). Left optional here so an AuditEvent can
    # be constructed and hashed independently of any particular log file
    # (useful for tests and for re-verification, where you're recomputing
    # a hash from stored data, not writing a new entry).
    previous_event_hash: str | None = None

    def canonical_bytes(self) -> bytes:
        """
        Deterministic serialization used for hashing. `model_dump(mode="json")`
        with `sort_keys=True` on the final dump ensures two logically
        identical events always hash the same regardless of field
        insertion order -- if this weren't true, two honest writers could
        legitimately disagree about the hash of the same event, which
        would break every proof and every chain link built on top of it.
        """
        payload = self.model_dump(mode="json")
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def event_hash(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def to_json_line(self) -> str:
        return self.canonical_bytes().decode("utf-8")

    @staticmethod
    def from_json_line(line: str) -> "AuditEvent":
        return AuditEvent.model_validate_json(line)
