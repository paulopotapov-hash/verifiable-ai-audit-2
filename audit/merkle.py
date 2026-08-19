"""
Merkle tree over a batch of audit log entries.

Why a Merkle tree and not just "hash of the whole batch concatenated":
a single combined hash would prove the *whole batch* is unmodified, but
to prove that *one specific entry* was part of an anchored batch, you'd
have to reveal the entire batch to whoever is verifying. A Merkle tree
lets you prove inclusion of a single entry with a small proof (O(log n)
hashes) without revealing anything else in the batch -- the standard
technique behind Certificate Transparency logs and how blockchains
themselves batch transactions into blocks.

This is a plain binary Merkle tree (leaves hashed once, pairs hashed
up to a single root; odd node at a level is duplicated, matching Bitcoin's
convention). No claim of novelty here -- reusing a well-understood,
widely-audited construction is the correct call for something whose
entire job is being trustworthy.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass


def _hash_pair(left: str, right: str) -> str:
    return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


@dataclass
class MerkleProof:
    leaf_hash: str
    leaf_index: int
    siblings: list[str]  # hex hashes, bottom to top
    directions: list[str]  # "left" or "right" -- which side each sibling is on


class MerkleTree:
    def __init__(self, leaf_hashes: list[str]):
        if not leaf_hashes:
            raise ValueError("Cannot build a Merkle tree from zero leaves.")
        self._levels: list[list[str]] = [list(leaf_hashes)]
        self._build()

    def _build(self) -> None:
        level = self._levels[0]
        while len(level) > 1:
            next_level = []
            for i in range(0, len(level), 2):
                left = level[i]
                # Duplicate the last node if this level has an odd count --
                # standard convention (same as Bitcoin) so every level
                # always pairs cleanly.
                right = level[i + 1] if i + 1 < len(level) else level[i]
                next_level.append(_hash_pair(left, right))
            self._levels.append(next_level)
            level = next_level

    @property
    def root(self) -> str:
        return self._levels[-1][0]

    def proof_for_index(self, index: int) -> MerkleProof:
        leaves = self._levels[0]
        if not (0 <= index < len(leaves)):
            raise IndexError(f"Leaf index {index} out of range (0..{len(leaves) - 1}).")

        siblings: list[str] = []
        directions: list[str] = []
        idx = index
        for level in self._levels[:-1]:
            is_right_node = idx % 2 == 1
            sibling_idx = idx - 1 if is_right_node else idx + 1
            if sibling_idx >= len(level):
                sibling_idx = idx  # odd-length level: sibling is a duplicate of self
            siblings.append(level[sibling_idx])
            directions.append("left" if is_right_node else "right")
            idx //= 2

        return MerkleProof(leaf_hash=leaves[index], leaf_index=index, siblings=siblings, directions=directions)


def verify_proof(proof: MerkleProof, expected_root: str) -> bool:
    """
    Recomputes the root from a leaf hash and its proof, independent of any
    MerkleTree instance -- this is what a verifier who only has the
    anchored root (not the full original batch) actually runs.
    """
    current = proof.leaf_hash
    for sibling, direction in zip(proof.siblings, proof.directions):
        current = _hash_pair(sibling, current) if direction == "left" else _hash_pair(current, sibling)
    return current == expected_root
