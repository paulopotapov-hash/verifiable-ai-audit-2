import time

import pytest

from audit.reliability.circuit_breaker import CircuitBreaker, CircuitOpenError, CircuitState


def test_starts_closed():
    breaker = CircuitBreaker()
    assert breaker.state == CircuitState.CLOSED


def test_successful_call_passes_through_and_stays_closed():
    breaker = CircuitBreaker()
    result = breaker.call(lambda: "ok")
    assert result == "ok"
    assert breaker.state == CircuitState.CLOSED


def test_opens_after_reaching_failure_threshold():
    breaker = CircuitBreaker(failure_threshold=3)

    def always_fails():
        raise ConnectionError("down")

    for _ in range(3):
        with pytest.raises(ConnectionError):
            breaker.call(always_fails)

    assert breaker.state == CircuitState.OPEN


def test_open_circuit_rejects_calls_without_attempting_them():
    breaker = CircuitBreaker(failure_threshold=1)
    calls = []

    def always_fails():
        calls.append(1)
        raise ConnectionError("down")

    with pytest.raises(ConnectionError):
        breaker.call(always_fails)
    assert breaker.state == CircuitState.OPEN

    with pytest.raises(CircuitOpenError):
        breaker.call(always_fails)

    assert len(calls) == 1  # the second call never actually ran always_fails


def test_transitions_to_half_open_after_timeout():
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_seconds=0.05)
    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("down")))

    assert breaker.state == CircuitState.OPEN
    time.sleep(0.06)
    assert breaker.state == CircuitState.HALF_OPEN


def test_successful_half_open_trial_closes_the_circuit():
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_seconds=0.05)
    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("down")))
    time.sleep(0.06)
    assert breaker.state == CircuitState.HALF_OPEN

    result = breaker.call(lambda: "recovered")
    assert result == "recovered"
    assert breaker.state == CircuitState.CLOSED


def test_failed_half_open_trial_reopens_the_circuit():
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_seconds=0.05)
    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("down")))
    time.sleep(0.06)
    assert breaker.state == CircuitState.HALF_OPEN

    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("still down")))
    assert breaker.state == CircuitState.OPEN


def test_success_resets_consecutive_failure_count():
    breaker = CircuitBreaker(failure_threshold=3)
    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("blip")))
    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("blip")))

    breaker.call(lambda: "ok")  # success in between -- resets the counter

    with pytest.raises(ConnectionError):
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("blip")))
    # Only 1 consecutive failure since the reset -- should still be closed.
    assert breaker.state == CircuitState.CLOSED
