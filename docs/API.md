# API

Minimal HTTP surface (`api/app.py`) over logic that's already unit-tested
independently — every route delegates immediately, no business logic
lives in this file. Run locally:

```bash
uvicorn api.app:app --reload
```

Configuration via environment variables (all optional, default to files
in the working directory):

| Variable | Default | Purpose |
|---|---|---|
| `AUDIT_LOG_PATH` | `audit.jsonl` | Event log |
| `AUDIT_RECEIPTS_PATH` | `receipts.jsonl` | Batch/anchor receipts |
| `AUDIT_CHAIN_PATH` | `chain.jsonl` | Local hash-chain anchor state |
| `AUDIT_DLQ_PATH` | `dead_letters.jsonl` | Dead-letter queue |

This service uses `LocalHashChainAnchor` — swapping in
`EthereumTestnetAnchor` means editing `api/app.py`'s `lifespan()` to
construct that provider instead (with its own env vars, see main
README), not a new endpoint.

## Endpoints

### `GET /health`
```json
{
  "healthy": true,
  "checks": {"log_file_accessible": true, "receipts_file_accessible": true, "anchor_provider_configured": true, "circuit_breaker_not_open": true},
  "details": {"circuit_breaker_state": "closed", "dead_letter_queue_size": "0"}
}
```

### `GET /metrics`
Prometheus exposition format (`text/plain`). See `docs/OBSERVABILITY.md`
for what each metric means and how to point a real Prometheus at this.

### `GET /verify/{index}`
Verifies the event at the given zero-based log index.
```json
{
  "event_id": "7e73bb30-...",
  "index": 1,
  "event_type": "prompt_injection_detected",
  "event_hash": "0xad27...",
  "verified": true
}
```
`404` if `index` is out of range.

### `GET /verify/by-event-id/{event_id}`
Same response shape as above, looked up by `event_id` instead of index.
`404` if no event with that id exists.

### `POST /anchor`
Anchors any pending (not-yet-batched) events immediately, instead of
waiting for a scheduled job to do it. Returns `204` (no body) if nothing
was pending, or `200` with the batch record if something was anchored.

## What this API deliberately does NOT do

- No authentication. A real deployment needs it on every route here,
  especially `POST /anchor` — this is flagged in `SECURITY.md` #3
  (event forgery / unauthenticated ingestion) and applies equally to
  triggering anchoring.
- No pagination on anything that reads the full log (`verify_by_index`
  reads `logger.read_all()`) — fine for a demo-sized log, a real
  deployment with a database-backed store would need this.
- No write endpoint for submitting new events — this API is
  verification/observability only. Event ingestion is assumed to happen
  from trusted in-process code (an LLM middleware, an agent framework)
  calling `AuditLogger.append()` directly, not over HTTP.
