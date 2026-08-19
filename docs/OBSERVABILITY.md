# Observability

## Metrics (`audit/observability/metrics.py`)

Exposed at `GET /metrics` in Prometheus text format.

| Metric | Type | What it tells you |
|---|---|---|
| `audit_anchors_total` | Counter | Successful batch anchors, cumulative |
| `audit_anchor_failures_total` | Counter | Anchor attempts that exhausted retries or were rejected by an open circuit breaker |
| `audit_anchor_latency_seconds` | Histogram | Time per anchor attempt, including retries — a rising p99 here is your first sign the anchor provider is degrading before it fully fails |
| `audit_verification_latency_seconds` | Histogram | Time per `verify_entry()` call |
| `audit_verification_failures_total` | Counter | Verifications that came back `False` — **this is the metric to alert on**. A nonzero rate means tampering was detected (or, less alarmingly, someone queried an index that was never anchored — see `docs/API.md`) |
| `audit_batch_size_events` | Histogram | Events per anchored batch — informs the batch-size trade-off decision in `docs/DESIGN_DECISIONS.md` with real numbers instead of guesses |
| `audit_dead_letter_queue_size` | Gauge | Current DLQ size — should be near-zero in steady state; a climbing value means anchoring is failing faster than it's being manually resolved |
| `audit_pending_events` | Gauge | Not yet wired to an automatic updater — intended for a caller to `.set()` after checking `len(logger.read_all()) - already_batched`, exposed for whoever schedules `anchor_pending_entries()` to report queue depth |

### Honest limitation

None of this has been scraped by a real, running Prometheus server in
this development environment — there is no Prometheus instance here to
point at it. What's verified (`tests/test_metrics.py`) is that
`render_metrics()` produces correctly formatted Prometheus exposition
text with the right values after real operations — that's the actual
contract a Prometheus server depends on, and the part of this that's
this project's responsibility to get right.

## Structured logs (`audit/observability/logging_setup.py`)

Every log line is a single JSON object on stdout — `timestamp`, `level`,
`message`, `logger`, plus whatever was passed via `extra={...}`
(`trace_id`, `event_id`, `verified`, etc.). Get one with:

```python
from audit.observability.logging_setup import get_json_logger
logger = get_json_logger(__name__)
logger.info("verification_requested", extra={"trace_id": trace_id, "verified": True})
```

The `api/app.py` service already uses this for its own request logging —
see the `/verify/*` routes.

## What's deliberately not here

Distributed tracing (OpenTelemetry spans), log shipping/aggregation
configuration, and a real dashboard are all out of scope for this
repo's size — see `docs/ARCHITECTURE.md` §7 for why these were deferred
rather than half-built.
