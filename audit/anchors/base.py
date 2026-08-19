"""
Anchor provider abstraction.

"Anchoring" means: take a Merkle root (32 bytes representing a batch of
audit log entries) and record it somewhere that (a) is append-only from
the log operator's perspective and (b) has a timestamp nobody controlling
only the log file can retroactively fake.

Two implementations ship here (see `local_chain.py` and
`ethereum_testnet.py`), behind this one interface, for the same reason
LLM Middleware's `LLMClient` and `EmbeddingProvider` are behind
interfaces: the *architecture* of "anchor a hash, get back a verifiable
receipt" doesn't change based on where you anchor it. Swapping providers
is a one-line change at the call site.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class AnchorReceipt:
    root_hash: str
    anchored_at: float  # unix timestamp assigned by the anchor, not the caller
    provider: str
    reference: str  # provider-specific pointer: tx hash, or local chain entry id
    batch_id: str | None = None  # caller-assigned identifier for the batch, if the provider supports it


class AnchorProvider(ABC):
    @abstractmethod
    def anchor(self, root_hash: str, batch_id: str) -> AnchorReceipt:
        """
        Records root_hash under the caller-assigned batch_id. Must be
        safe to call once per (root_hash, batch_id) pair -- see each
        implementation's own idempotency handling.
        """
        ...

    @abstractmethod
    def verify(self, receipt: AnchorReceipt) -> bool:
        """
        Independently re-checks that `receipt.root_hash` is genuinely
        recorded at `receipt.reference`, rather than trusting the receipt
        object at face value. This is what closes the loop: a receipt is
        just a claim until something re-derives it from the anchor itself.
        """
        ...
