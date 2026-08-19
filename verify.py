"""
Independent verification CLI.

Deliberately takes only file paths and an identifier as input -- no
import of AuditBatcher's internals beyond what's needed, so it's
readable as "here is everything a skeptical third party needs, and
nothing more." Someone auditing this project should be able to read this
file top to bottom and see exactly what "verified" means, without having
to trust prose claims about it.

Usage:
    python verify.py --log audit.jsonl --receipts receipts.jsonl --index 1
    python verify.py --log audit.jsonl --receipts receipts.jsonl --event-id abc-123
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from audit.anchors.local_chain import LocalHashChainAnchor
from audit.batcher import AuditBatcher
from audit.logger import AuditLogger
from audit.merkle import MerkleTree, verify_proof


def _find_index_by_event_id(logger: AuditLogger, event_id: str) -> int | None:
    for i, event in enumerate(logger.read_all()):
        if event.event_id == event_id:
            return i
    return None


def verify(log_path: Path, receipts_path: Path, chain_path: Path, index: int) -> bool:
    logger = AuditLogger(log_path)
    anchor = LocalHashChainAnchor(chain_path)
    batcher = AuditBatcher(logger, anchor, receipts_path)

    entries = logger.read_all()
    if not (0 <= index < len(entries)):
        print(f"Event index {index} does not exist in this log (log has {len(entries)} events).")
        return False

    event = entries[index]
    event_hash = event.event_hash()

    record = next(
        (r for r in batcher._read_batch_records() if r["range_start"] <= index < r["range_end"]), None
    )

    print(f"Event:\n  {event.event_id}  (index {index}, type={event.event_type.value})\n")
    print(f"Event hash:\n  0x{event_hash}\n")

    if record is None:
        print("Result:\n  ✗ No anchored batch covers this event yet.\n\nVERIFICATION FAILED (not yet anchored)")
        return False

    print(f"Merkle root:\n  0x{record['merkle_root']}\n")
    print(f"Anchor provider:\n  {record['receipt']['provider']}")
    print(f"Anchor reference:\n  {record['receipt']['reference']}\n")

    # Re-derive the proof independently rather than trusting anything cached.
    batch_entries = logger.read_range(record["range_start"], record["range_end"])
    leaf_hashes = [e.event_hash() for e in batch_entries]
    tree = MerkleTree(leaf_hashes)
    proof = tree.proof_for_index(index - record["range_start"])

    proof_ok = verify_proof(proof, record["merkle_root"])
    from audit.anchors.base import AnchorReceipt

    anchor_ok = batcher.anchor_provider.verify(AnchorReceipt(**record["receipt"]))

    print("✓ Event hash matches log content"
          if event_hash == proof.leaf_hash else "✗ Event hash does NOT match log content")
    print(f"{'✓' if proof_ok else '✗'} Merkle proof verified against anchored root")
    print(f"{'✓' if anchor_ok else '✗'} Anchor independently re-confirmed")

    all_ok = (event_hash == proof.leaf_hash) and proof_ok and anchor_ok
    print(f"\n{'VERIFIED' if all_ok else 'VERIFICATION FAILED'}")
    return all_ok


def main() -> None:
    parser = argparse.ArgumentParser(description="Independently verify an audit event's integrity.")
    parser.add_argument("--log", type=Path, required=True, help="Path to the audit log JSONL file.")
    parser.add_argument("--receipts", type=Path, required=True, help="Path to the batch receipts JSONL file.")
    parser.add_argument("--chain", type=Path, required=True, help="Path to the local hash-chain anchor file.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--index", type=int, help="Zero-based index of the event in the log.")
    group.add_argument("--event-id", type=str, help="event_id of the event to verify.")
    args = parser.parse_args()

    if args.event_id is not None:
        logger = AuditLogger(args.log)
        index = _find_index_by_event_id(logger, args.event_id)
        if index is None:
            print(f"No event with event_id={args.event_id!r} found in the log.")
            sys.exit(1)
    else:
        index = args.index

    result = verify(args.log, args.receipts, args.chain, index)
    sys.exit(0 if result else 1)


if __name__ == "__main__":
    main()
