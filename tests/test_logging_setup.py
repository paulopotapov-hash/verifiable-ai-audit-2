import io
import json
import logging

from audit.observability.logging_setup import JSONFormatter, get_json_logger


def _capture_log_output(logger_name: str, log_fn):
    stream = io.StringIO()
    logger = logging.getLogger(logger_name)
    logger.handlers.clear()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JSONFormatter())
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    log_fn(logger)

    return stream.getvalue().strip()


def test_log_output_is_valid_json():
    output = _capture_log_output("test.json1", lambda log: log.info("batch anchored"))
    parsed = json.loads(output)
    assert parsed["message"] == "batch anchored"
    assert parsed["level"] == "INFO"


def test_extra_fields_are_included_in_output():
    output = _capture_log_output(
        "test.json2",
        lambda log: log.info("policy decision", extra={"trace_id": "abc-123", "policy": "model_allowlist"}),
    )
    parsed = json.loads(output)
    assert parsed["trace_id"] == "abc-123"
    assert parsed["policy"] == "model_allowlist"


def test_timestamp_field_is_present_and_iso_like():
    output = _capture_log_output("test.json3", lambda log: log.info("x"))
    parsed = json.loads(output)
    assert "timestamp" in parsed
    assert parsed["timestamp"].endswith("Z")


def test_get_json_logger_does_not_duplicate_handlers_on_repeated_calls():
    logger_a = get_json_logger("test.dedup")
    logger_b = get_json_logger("test.dedup")
    assert logger_a is logger_b
    stream_handlers = [h for h in logger_a.handlers if isinstance(h, logging.StreamHandler)]
    assert len(stream_handlers) == 1
