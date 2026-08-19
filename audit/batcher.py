"""
Ties the audit log, event-level hash chain, Merkle tree, and an
AnchorProvider together -- now with the reliability mechanisms from
Phase 12: a circuit breaker across the retry loop, a dead-letter queue
for batches that exhaust every attempt, and a file lock so two processes
calling anchor_pending_entries() concurrently can't both compute
overlapping ranges and double-anchor.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict
from pathlib import Path

from filelock import FileLock

from audit.anchors.base import AnchorProvider, AnchorReceipt
from audit.logger import AuditLogger
from audit.merkle import MerkleProof, MerkleTree, verify_proof
from audit.observability import metrics
from audit.reliability.circuit_breaker import CircuitBreaker, CircuitOpenError
from audit.reliability.dead_letter import DeadLetterQueue


class AuditBatcher:
    def __init__(
        self,
        logger: AuditLogger,
        anchor_provider: AnchorProvider,
        receipts_path: str | Path,
        circuit_breaker: CircuitBreaker | None = None,
        dead_letter_queue: DeadLetterQueue | None = None,
    ):
        self.logger = logger
        self.anchor_provider = anchor_provider
        self.receipts_path = Path(receipts_path)
        self.receipts_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.receipts_path.exists():
            self.receipts_path.touch()

        # Both optional and None by default: a caller who doesn't pass
        # them gets the exact behavior this class had before Phase 12
        # (retry only, exception propagates, nothing recorded to a DLQ).
        # Reliability mechanisms are opt-in additions, not a silent
        # change to existing behavior for anyone already using this class.
        self.circuit_breaker = circuit_breaker
        self.dead_letter_queue = dead_letter_queue

        # Concurrency-safe batching (Phase 12): the critical section is
        # "read next range, decide what to anchor, anchor it, record the
        # result" -- if two processes interleave inside that, they can
        # both compute the same [start, end) range and both anchor it
        # (wastefully, though not incorrectly, since the idempotency
        # check below still prevents a *contradictory* double-record).
        # A lock file makes that section atomic across processes.
        self._lock = FileLock(str(self.receipts_path) + ".lock")

    def _next_unbatched_range(self) -> tuple[int, int]:
        already_batched = 0
        for record in self._read_batch_records():
            already_batched = max(already_batched, record["range_end"])
        total = len(self.logger.read_all())
        return already_batched, total

    def _read_batch_records(self) -> list[dict]:
        records = []
        with self.receipts_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def _already_anchored_record_for_root(self, root_hash: str) -> dict | None:
        """
        Idempotency guard (Phase 6). See prior version's docstring --
        unchanged by the Phase 12 additions.
        """
        return next((r for r in self._read_batch_records() if r["merkle_root"] == root_hash), None)

    def anchor_pending_entries(self, max_retries: int = 3, backoff_seconds: float = 1.0) -> dict | None:
        """
        Batches every log entry not yet covered by a previous batch,
        anchors the batch's Merkle root, and records the batch's range,
        receipt, and outcome state. Returns None if there's nothing new
        to anchor.

        Reliability behavior (Phase 12):
          - The whole operation is protected by a file lock, so two
            concurrent callers can't compute overlapping ranges.
          - Each anchor attempt goes through the circuit breaker (if one
            was provided) -- a sustained string of failures opens the
            breaker and makes subsequent attempts (even from later,
            separate calls to this method) fail fast instead of retrying
            into a dependency that's already known to be down.
          - If every retry is exhausted (or the breaker is open), the
            batch is recorded to the dead-letter queue (if one was
            provided) with enough context to retry it manually later,
            and THEN the exception is re-raised -- the DLQ entry exists
            precisely so a raised exception doesn't mean the batch is
            silently lost.
        """
        with self._lock:
            start, end = self._next_unbatched_range()
            if end <= start:
                return None

            entries = self.logger.read_range(start, end)
            leaf_hashes = [e.event_hash() for e in entries]
            tree = MerkleTree(leaf_hashes)

            existing = self._already_anchored_record_for_root(tree.root)
            if existing is not None:
                return existing

            batch_id = hashlib.sha256(f"{start}:{end}".encode("utf-8")).hexdigest()

            try:
                with metrics.time_anchor():
                    receipt = self._anchor_with_retry(tree.root, batch_id, max_retries, backoff_seconds)
            except (RuntimeError, CircuitOpenError) as e:
                metrics.anchor_failures_total.inc()
                if self.dead_letter_queue is not None:
                    self.dead_letter_queue.record(
                        range_start=start, range_end=end, merkle_root=tree.root, reason=str(e)
                    )
                    metrics.dead_letter_queue_size.set(self.dead_letter_queue.size())
                raise

            metrics.anchors_total.inc()
            metrics.batch_size.observe(end - start)

            record = {
                "range_start": start,
                "range_end": end,
                "merkle_root": tree.root,
                "receipt": asdict(receipt),
                "state": "confirmed",
            }
            with self.receipts_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
            return record

    def _anchor_with_retry(
        self, root_hash: str, batch_id: str, max_retries: int, backoff_seconds: float
    ) -> AnchorReceipt:
        call = (lambda: self.anchor_provider.anchor(root_hash, batch_id)) if self.circuit_breaker is None \
            else (lambda: self.circuit_breaker.call(lambda: self.anchor_provider.anchor(root_hash, batch_id)))

        last_error: Exception | None = None
        for attempt in range(max_retries):
            try:
                return call()
            except CircuitOpenError:
                # The breaker itself has decided further attempts right
                # now are pointless -- don't burn the rest of the retry
                # budget sleeping and trying anyway.
                raise
            except Exception as e:  # noqa: BLE001 -- network/RPC failures come in many shapes
                last_error = e
                if attempt < max_retries - 1:
                    time.sleep(backoff_seconds * (2**attempt))
        raise RuntimeError(f"Failed to anchor root {root_hash} after {max_retries} attempts.") from last_error

    def verify_entry(self, entry_index: int) -> bool:
        """
        End-to-end verification for one specific log entry. Unchanged
        logic from before Phase 12 -- see docs/ARCHITECTURE.md "Batch
        size trade-off" for the documented limitation this still has.
        """
        with metrics.time_verification():
            record = next(
                (r for r in self._read_batch_records() if r["range_start"] <= entry_index < r["range_end"]), None
            )
            if record is None:
                return False

            entries = self.logger.read_range(record["range_start"], record["range_end"])
            leaf_hashes = [e.event_hash() for e in entries]
            tree = MerkleTree(leaf_hashes)

            local_index = entry_index - record["range_start"]
            proof: MerkleProof = tree.proof_for_index(local_index)

            if not verify_proof(proof, record["merkle_root"]):
                metrics.verification_failures_total.inc()
                return False

            receipt = AnchorReceipt(**record["receipt"])
            result = self.anchor_provider.verify(receipt)
            if not result:
                metrics.verification_failures_total.inc()
            return result
