"""
Minimal HTTP surface for independent verification, health, and metrics.

Deliberately thin: every route here delegates immediately to logic that
already exists and is already unit-tested (`AuditBatcher.verify_entry`,
`check_health`, `render_metrics`). This file's only job is HTTP framing --
if there's a bug in verification logic itself, it should be caught by
`tests/test_batcher_integration.py` or `tests/test_verify_cli.py`, not
discovered here for the first time.

State (log/receipts/chain file paths, the anchor provider) is wired up
once at startup via environment variables, mirroring how
`EthereumTestnetAnchor` itself is configured -- see `docs/API.md`.
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Response

from audit.anchors.local_chain import LocalHashChainAnchor
from audit.batcher import AuditBatcher
from audit.logger import AuditLogger
from audit.observability import metrics
from audit.observability.logging_setup import get_json_logger
from audit.reliability.circuit_breaker import CircuitBreaker
from audit.reliability.dead_letter import DeadLetterQueue
from audit.reliability.health import check_health

logger = get_json_logger("verifiable_ai_audit.api")

LOG_PATH = Path(os.environ.get("AUDIT_LOG_PATH", "audit.jsonl"))
RECEIPTS_PATH = Path(os.environ.get("AUDIT_RECEIPTS_PATH", "receipts.jsonl"))
CHAIN_PATH = Path(os.environ.get("AUDIT_CHAIN_PATH", "chain.jsonl"))
DLQ_PATH = Path(os.environ.get("AUDIT_DLQ_PATH", "dead_letters.jsonl"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.audit_logger = AuditLogger(LOG_PATH)
    app.state.anchor_provider = LocalHashChainAnchor(CHAIN_PATH)
    app.state.circuit_breaker = CircuitBreaker()
    app.state.dead_letter_queue = DeadLetterQueue(DLQ_PATH)
    app.state.batcher = AuditBatcher(
        app.state.audit_logger,
        app.state.anchor_provider,
        RECEIPTS_PATH,
        circuit_breaker=app.state.circuit_breaker,
        dead_letter_queue=app.state.dead_letter_queue,
    )
    logger.info("api_started", extra={"log_path": str(LOG_PATH)})
    yield
    logger.info("api_shutdown")


app = FastAPI(title="Verifiable AI Audit Infrastructure", lifespan=lifespan)


@app.get("/health")
def health():
    status = check_health(
        LOG_PATH, RECEIPTS_PATH,
        anchor_provider=app.state.anchor_provider,
        circuit_breaker=app.state.circuit_breaker,
        dead_letter_queue=app.state.dead_letter_queue,
    )
    return {"healthy": status.healthy, "checks": status.checks, "details": status.details}


@app.get("/metrics")
def metrics_endpoint():
    body, content_type = metrics.render_metrics()
    return Response(content=body, media_type=content_type)


@app.get("/verify/{index}")
def verify_by_index(index: int):
    entries = app.state.audit_logger.read_all()
    if not (0 <= index < len(entries)):
        raise HTTPException(status_code=404, detail=f"No event at index {index}")

    event = entries[index]
    verified = app.state.batcher.verify_entry(index)
    logger.info(
        "verification_requested",
        extra={"event_id": event.event_id, "index": index, "verified": verified, "trace_id": event.trace_id},
    )
    return {
        "event_id": event.event_id,
        "index": index,
        "event_type": event.event_type.value,
        "event_hash": event.event_hash(),
        "verified": verified,
    }


@app.get("/verify/by-event-id/{event_id}")
def verify_by_event_id(event_id: str):
    entries = app.state.audit_logger.read_all()
    index = next((i for i, e in enumerate(entries) if e.event_id == event_id), None)
    if index is None:
        raise HTTPException(status_code=404, detail=f"No event with event_id {event_id!r}")
    return verify_by_index(index)


@app.post("/anchor")
def trigger_anchor():
    """
    Anchors any pending events right now, rather than waiting for a
    scheduled job. Returns 204 with no body if there was nothing pending
    -- distinct from a 200 with a batch record, so a caller can tell
    "ran, nothing to do" apart from "ran, anchored a batch" without
    parsing the body.
    """
    record = app.state.batcher.anchor_pending_entries()
    if record is None:
        return Response(status_code=204)
    return record
