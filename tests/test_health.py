from unittest.mock import MagicMock

from audit.reliability.circuit_breaker import CircuitBreaker
from audit.reliability.dead_letter import DeadLetterQueue
from audit.reliability.health import check_health


def test_healthy_when_files_accessible_and_no_provider_given(tmp_path):
    status = check_health(tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl")
    assert status.checks["log_file_accessible"] is True
    assert status.checks["receipts_file_accessible"] is True
    assert status.checks["anchor_provider_configured"] is False
    assert status.healthy is False  # no provider configured -- that's a real gap to surface


def test_healthy_when_provider_is_configured(tmp_path):
    provider = MagicMock()
    status = check_health(tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", anchor_provider=provider)
    assert status.checks["anchor_provider_configured"] is True
    assert status.healthy is True


def test_open_circuit_breaker_marks_unhealthy(tmp_path):
    provider = MagicMock()
    breaker = CircuitBreaker(failure_threshold=1)
    try:
        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError()))
    except ConnectionError:
        pass

    status = check_health(
        tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", anchor_provider=provider, circuit_breaker=breaker
    )
    assert status.checks["circuit_breaker_not_open"] is False
    assert status.healthy is False
    assert status.details["circuit_breaker_state"] == "open"


def test_dead_letter_queue_size_reported_as_detail_not_failure(tmp_path):
    provider = MagicMock()
    dlq = DeadLetterQueue(tmp_path / "dead_letters.jsonl")
    dlq.record(range_start=0, range_end=1, merkle_root="x", reason="test failure")

    status = check_health(
        tmp_path / "audit.jsonl", tmp_path / "receipts.jsonl", anchor_provider=provider, dead_letter_queue=dlq
    )
    assert status.details["dead_letter_queue_size"] == "1"
    assert status.healthy is True  # a nonzero DLQ alone doesn't flip the boolean verdict
