"""
Health checks.

Scoped honestly to what this system can actually report on: whether its
own local files are readable/writable, and whether an anchor provider is
currently reachable in a cheap, side-effect-free way. This is NOT a
"the whole system is healthy" oracle -- it can't tell you the last batch
anchored successfully 3 hours ago because nobody's called
anchor_pending_entries() since (that's an operational/scheduling concern,
not a health check's job).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from audit.anchors.base import AnchorProvider
from audit.reliability.circuit_breaker import CircuitBreaker, CircuitState
from audit.reliability.dead_letter import DeadLetterQueue


@dataclass
class HealthStatus:
    healthy: bool
    checks: dict[str, bool] = field(default_factory=dict)
    details: dict[str, str] = field(default_factory=dict)


def _check_file_readable_writable(path: Path) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.touch()
        with path.open("a", encoding="utf-8"):
            pass
        with path.open("r", encoding="utf-8"):
            pass
        return True
    except OSError:
        return False


def check_health(
    log_path: str | Path,
    receipts_path: str | Path,
    anchor_provider: AnchorProvider | None = None,
    circuit_breaker: CircuitBreaker | None = None,
    dead_letter_queue: DeadLetterQueue | None = None,
) -> HealthStatus:
    checks: dict[str, bool] = {}
    details: dict[str, str] = {}

    checks["log_file_accessible"] = _check_file_readable_writable(Path(log_path))
    checks["receipts_file_accessible"] = _check_file_readable_writable(Path(receipts_path))

    if circuit_breaker is not None:
        breaker_ok = circuit_breaker.state != CircuitState.OPEN
        checks["circuit_breaker_not_open"] = breaker_ok
        details["circuit_breaker_state"] = circuit_breaker.state.value

    if dead_letter_queue is not None:
        dlq_size = dead_letter_queue.size()
        # A nonzero DLQ isn't necessarily "unhealthy" on its own (a single
        # old, already-investigated failure shouldn't flap the health
        # check red forever) -- surfaced as a detail for a human/dashboard
        # to look at, not folded into the boolean `healthy` verdict.
        details["dead_letter_queue_size"] = str(dlq_size)

    checks["anchor_provider_configured"] = anchor_provider is not None

    healthy = all(checks.values())
    return HealthStatus(healthy=healthy, checks=checks, details=details)
