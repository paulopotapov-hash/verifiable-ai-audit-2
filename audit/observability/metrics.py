"""
Prometheus-compatible metrics.

Uses `prometheus_client` to define real Counter/Histogram/Gauge objects
and expose them in the standard Prometheus text exposition format
(`render_metrics()`). This module never starts its own HTTP server or
scrape endpoint on its own -- that's `api/app.py`'s job (a `/metrics`
route). Kept separate so the metrics themselves are usable and testable
independent of whether an HTTP server is even running, consistent with
the rest of this project's habit of separating "the logic" from "the
network-facing wrapper around the logic."

Honest limitation: this has not been scraped by a real, running
Prometheus server in this development environment -- no Prometheus
instance is running here. What's tested is that `render_metrics()`
produces correctly formatted Prometheus exposition text with the right
values, which is the actual contract a real Prometheus server depends on.
"""
from __future__ import annotations

import time
from contextlib import contextmanager

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest

registry = CollectorRegistry()

anchors_total = Counter(
    "audit_anchors_total", "Total number of successfully anchored batches", registry=registry
)
anchor_failures_total = Counter(
    "audit_anchor_failures_total", "Total number of anchor attempts that ultimately failed", registry=registry
)
anchor_latency_seconds = Histogram(
    "audit_anchor_latency_seconds", "Time spent anchoring a batch, including retries", registry=registry
)
verification_latency_seconds = Histogram(
    "audit_verification_latency_seconds", "Time spent verifying a single event", registry=registry
)
verification_failures_total = Counter(
    "audit_verification_failures_total", "Total number of failed (tamper-detected) verifications", registry=registry
)
batch_size = Histogram(
    "audit_batch_size_events", "Number of events in each anchored batch", registry=registry,
    buckets=(1, 5, 10, 50, 100, 500, 1000, float("inf")),
)
dead_letter_queue_size = Gauge(
    "audit_dead_letter_queue_size", "Current number of entries in the dead-letter queue", registry=registry
)
pending_events = Gauge(
    "audit_pending_events", "Number of logged events not yet covered by any anchored batch", registry=registry
)


@contextmanager
def time_anchor():
    start = time.perf_counter()
    try:
        yield
    finally:
        anchor_latency_seconds.observe(time.perf_counter() - start)


@contextmanager
def time_verification():
    start = time.perf_counter()
    try:
        yield
    finally:
        verification_latency_seconds.observe(time.perf_counter() - start)


def render_metrics() -> tuple[bytes, str]:
    """Returns (body, content_type) -- exactly the shape an HTTP /metrics route needs to return."""
    return generate_latest(registry), CONTENT_TYPE_LATEST
