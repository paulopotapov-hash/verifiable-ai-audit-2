"""
Local hash-chain anchor.

Be precise about what this is and isn't, because it's easy to oversell:
this is NOT a blockchain in the distributed/consensus sense. It's a
single-writer, append-only hash chain -- each new entry incorporates the
hash of the previous one, so changing any past entry breaks every
chain-hash after it. That property (tamper-evidence within one log) is
genuinely useful and is the same core idea behind git commit history,
Certificate Transparency logs, and blockchains themselves -- but it does
NOT give you what a real distributed ledger gives you: proof that a
*third party* observed and agreed on the value at that time. Anyone with
write access to `chain.jsonl` and enough patience could regenerate the
whole chain consistently after the fact.

This exists as the default provider for two honest reasons: it costs
nothing and needs no funded wallet or network access, so tests and local
demos work out of the box; and it's the right fallback to document
clearly as "this is what you get without external anchoring" rather than
silently pretending it's equivalent to `EthereumTestnetAnchor`. For an
actual tamper-evidence guarantee against a compromised or dishonest log
operator, use `EthereumTestnetAnchor` (or any other independent,
external anchor) -- see README "Threat model".
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from audit.anchors.base import AnchorProvider, AnchorReceipt

GENESIS_HASH = "0" * 64


class ChainIntegrityError(Exception):
    """Raised when the local chain file has been tampered with or corrupted."""


class LocalHashChainAnchor(AnchorProvider):
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch()

    def _read_entries(self) -> list[dict]:
        entries = []
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def _prev_chain_hash(self) -> str:
        entries = self._read_entries()
        return entries[-1]["chain_hash"] if entries else GENESIS_HASH

    @staticmethod
    def _compute_chain_hash(prev_chain_hash: str, root_hash: str, batch_id: str, anchored_at: float, index: int) -> str:
        payload = json.dumps(
            {"prev": prev_chain_hash, "root": root_hash, "batch_id": batch_id, "at": anchored_at, "index": index},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def anchor(self, root_hash: str, batch_id: str) -> AnchorReceipt:
        prev = self._prev_chain_hash()
        index = len(self._read_entries())
        anchored_at = time.time()
        chain_hash = self._compute_chain_hash(prev, root_hash, batch_id, anchored_at, index)

        entry = {
            "index": index,
            "root_hash": root_hash,
            "batch_id": batch_id,
            "prev_chain_hash": prev,
            "anchored_at": anchored_at,
            "chain_hash": chain_hash,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

        return AnchorReceipt(
            root_hash=root_hash, anchored_at=anchored_at, provider="local_hash_chain", reference=str(index),
            batch_id=batch_id,
        )

    def verify(self, receipt: AnchorReceipt) -> bool:
        """
        Recomputes the ENTIRE chain from genesis up to and including this
        receipt's index, checking every link -- not just the one entry.
        A tampered entry anywhere before this index breaks the chain hash
        of everything after it, which is exactly the property that makes
        this tamper-evident: you can't quietly edit entry 3 without also
        having to recompute (and thus visibly alter) every chain_hash
        from entry 3 onward.
        """
        try:
            index = int(receipt.reference)
        except ValueError:
            return False

        entries = self._read_entries()
        if index >= len(entries):
            return False

        prev = GENESIS_HASH
        for i, entry in enumerate(entries[: index + 1]):
            expected = self._compute_chain_hash(
                prev, entry["root_hash"], entry.get("batch_id", ""), entry["anchored_at"], entry["index"]
            )
            if expected != entry["chain_hash"] or entry["index"] != i:
                return False
            prev = entry["chain_hash"]

        target = entries[index]
        return target["root_hash"] == receipt.root_hash and target["anchored_at"] == receipt.anchored_at
