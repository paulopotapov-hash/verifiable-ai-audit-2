"""
Circuit breaker for anchor calls.

Why this sits alongside retry-with-backoff (already in AuditBatcher),
not instead of it: retry handles a single transient failure (one flaky
RPC call). A circuit breaker handles a *sustained* outage -- if the RPC
endpoint has been down for the last 20 consecutive attempts, retrying
attempt 21 immediately is just wasted latency and load on a dead
dependency. The breaker "opens" after a failure threshold, short-circuits
further calls immediately (fast failure instead of hanging), then
periodically allows one trial call through (half-open) to check if the
dependency recovered.

Three states, standard pattern (same shape as Netflix Hystrix / most
circuit breaker implementations):

    CLOSED ---(N consecutive failures)--> OPEN
    OPEN ---(reset_timeout elapses)--> HALF_OPEN
    HALF_OPEN ---(trial call succeeds)--> CLOSED
    HALF_OPEN ---(trial call fails)--> OPEN
"""
from __future__ import annotations

import time
from enum import Enum
from typing import Callable, TypeVar

T = TypeVar("T")


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(Exception):
    """Raised when a call is rejected because the breaker is OPEN."""


class CircuitBreaker:
    def __init__(self, failure_threshold: int = 5, reset_timeout_seconds: float = 30.0):
        self.failure_threshold = failure_threshold
        self.reset_timeout_seconds = reset_timeout_seconds
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> CircuitState:
        # Lazily transitions OPEN -> HALF_OPEN based on elapsed time --
        # there's no background timer, the transition just becomes visible
        # the next time anyone checks (via `call()` or reading `.state`).
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            if time.time() - self._opened_at >= self.reset_timeout_seconds:
                self._state = CircuitState.HALF_OPEN
        return self._state

    def call(self, fn: Callable[[], T]) -> T:
        current = self.state
        if current == CircuitState.OPEN:
            raise CircuitOpenError(
                f"Circuit is open ({self._consecutive_failures} consecutive failures); "
                f"rejecting call without attempting it."
            )

        try:
            result = fn()
        except Exception:
            self._consecutive_failures += 1
            if current == CircuitState.HALF_OPEN or self._consecutive_failures >= self.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = time.time()
            raise
        else:
            self._consecutive_failures = 0
            self._state = CircuitState.CLOSED
            self._opened_at = None
            return result
