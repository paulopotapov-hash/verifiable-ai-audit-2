"""
Dead-letter queue for batches that exhausted anchoring retries (or were
rejected by an open circuit breaker).

Without this, a persistently failing anchor attempt has exactly two bad
outcomes: silently drop the batch (data loss -- the events still exist
in the log but nobody ever gets notified they're stuck unanchored), or
crash the whole batching process repeatedly (denial of service for
everything else the process does). A DLQ is the standard third option:
record the failure with enough context for a human or a retry job to
pick it up later, and move on.
"""
from __future__ import annotations

import json
import time
from pathlib import Path


class DeadLetterQueue:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch()

    def record(self, range_start: int, range_end: int, merkle_root: str, reason: str) -> None:
        entry = {
            "range_start": range_start,
            "range_end": range_end,
            "merkle_root": merkle_root,
            "reason": reason,
            "failed_at": time.time(),
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

    def read_all(self) -> list[dict]:
        if not self.path.exists():
            return []
        entries = []
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def size(self) -> int:
        return len(self.read_all())
