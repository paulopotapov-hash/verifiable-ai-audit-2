"""
Structured JSON logging.

The reason for a dedicated formatter rather than just `logging.info(...)`
with a string: every log line here is meant to be machine-parseable
(grep'd, shipped to a log aggregator, correlated by `trace_id`) — a
human-readable string interpolated with values defeats that. Every
record includes `trace_id` when available specifically so a log
aggregator can pivot from "this trace looks broken" to "show me every
log line for this trace" without string parsing.
"""
from __future__ import annotations

import json
import logging
import sys
import time


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name,
        }
        # `extra={...}` fields passed to the logging call (trace_id,
        # batch_id, event_type, etc.) ride along on the record as plain
        # attributes -- pull out anything that isn't a standard LogRecord
        # field so structured context actually reaches the JSON output.
        standard_fields = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys())
        for key, value in record.__dict__.items():
            if key not in standard_fields and key not in payload:
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str, sort_keys=True)


def get_json_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if not any(isinstance(h, logging.StreamHandler) for h in logger.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)
        logger.propagate = False
    return logger
