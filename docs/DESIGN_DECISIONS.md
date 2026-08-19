# Design decisions

## Independent hashing vs. hash chain vs. Merkle tree vs. append-only log — and why this system uses three of the four

| Approach | Detects deletion? | Detects reorder? | Detects modification? | External tamper evidence (survives a compromised operator)? | Cost |
|---|---|---|---|---|---|
| **Independent per-event hashing** (hash each event alone, no links) | ❌ | ❌ | ✅ (if you have the original hash to compare against) | ❌ | Free |
| **Append-only log** (just a file you only ever append to) | Only if something else enforces append-only-ness (filesystem permissions, WORM storage) — the file itself doesn't prove it | ❌ | ❌ | ❌ | Free |
| **Hash chain** (this system: `previous_event_hash`) | ✅ | ✅ | ✅ | ❌ — a compromised operator with full write access can regenerate a self-consistent chain from scratch | Free, immediate |
| **Merkle tree + external anchor** (this system: batching + blockchain) | ✅ | ✅ | ✅ | ✅ — this is the only row where an outsider, trusting nothing about the operator, can detect tampering | Cost per batch (gas, or opportunity cost of the local chain's weaker guarantee) |

**Chosen architecture: hash chain + Merkle batching, together, at two different layers — not a choice between them.**

The hash chain (`audit/logger.py`, `AuditEvent.previous_event_hash`) runs continuously and free, and catches the overwhelming majority of realistic bugs and mistakes immediately: a crashed write that corrupted a line, an accidental deletion, a concurrency bug that reordered writes. `AuditLogger.verify_chain_integrity()` can run on every read, or on a schedule, at zero marginal cost.

The Merkle batching + external anchor (`audit/merkle.py`, `audit/batcher.py`, `audit/anchors/`) runs periodically (per batch) and is what actually matters against the threat the whole project exists for (see `ARCHITECTURE.md` Threat T1): an operator, or someone who has compromised the operator, deliberately rewriting history *and* being smart enough to regenerate a self-consistent hash chain while doing it. A hash chain alone does not survive that attacker — regenerating a chain from scratch is trivial if you control the whole file. An externally anchored Merkle root does survive it, because "external" means the attacker doesn't control it.

**In short:** the hash chain protects against accidents and unsophisticated tampering, cheaply and continuously. The external anchor protects against a sophisticated, motivated attacker (including a dishonest operator), at the cost of batching and periodic external transactions. Neither layer is redundant with the other — they defend against different attacker models.

## Batch size trade-off

Larger batches = fewer anchor transactions = lower cost, but a single tampered event invalidates verification of the *entire* batch (see `verify_entry`'s docstring and the corresponding test in `test_batcher_integration.py`) — because the current implementation rebuilds the Merkle tree from current log content on every verification, rather than preserving a separate proof snapshot per event at anchoring time.

Smaller batches = more transactions = higher cost, but narrow the "blast radius" of what a single detected tamper event implicates.

No universally correct answer — this should be a configuration parameter (batch by count, e.g. every N events, or by time window, e.g. hourly) exposed to whoever operates this system, not a hardcoded constant. Not yet implemented as configurable; `AuditBatcher.anchor_pending_entries()` currently batches "everything pending" on every call, leaving batch-size control to the caller's calling frequency.
