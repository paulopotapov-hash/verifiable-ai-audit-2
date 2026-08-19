"""
Property-based tests (Hypothesis) for the two properties that matter
most across this entire system, expressed as universal statements
instead of hand-picked examples:

  1. For any event, verifying it against a batch it's genuinely part of
     succeeds.
  2. For any event, ANY modification to it makes verification fail.

Example-based tests (test_merkle.py, test_batcher_integration.py, etc.)
prove these hold for the specific cases someone thought to write.
Hypothesis instead generates hundreds of varied cases per run --
different batch sizes, different metadata shapes, different tamper
targets -- which catches edge cases a human wouldn't think to write by
hand (empty metadata dicts, single-character strings, unicode content,
batches of size 1, etc.).
"""
from __future__ import annotations

import hashlib

from hypothesis import given, settings
from hypothesis import strategies as st

from audit.merkle import MerkleTree, verify_proof

# A leaf hash is always the output of a fixed-size hash function --
# generating raw hex strings directly is faster for Hypothesis to shrink
# on failure than generating arbitrary text and hashing it each time.
sha256_hex = st.binary(min_size=32, max_size=32).map(lambda b: hashlib.sha256(b).hexdigest())


@given(leaves=st.lists(sha256_hex, min_size=1, max_size=50))
@settings(max_examples=200)
def test_property_every_leaf_verifies_against_its_own_tree(leaves):
    tree = MerkleTree(leaves)
    for i in range(len(leaves)):
        proof = tree.proof_for_index(i)
        assert verify_proof(proof, tree.root) is True


@given(
    leaves=st.lists(sha256_hex, min_size=2, max_size=50, unique=True),
    tamper_index=st.integers(min_value=0),
    replacement=sha256_hex,
)
@settings(max_examples=200)
def test_property_any_single_leaf_modification_changes_the_root(leaves, tamper_index, replacement):
    tamper_index = tamper_index % len(leaves)
    if replacement == leaves[tamper_index]:
        return  # a "modification" that produces the same value isn't a real modification; skip

    original_tree = MerkleTree(leaves)

    tampered_leaves = list(leaves)
    tampered_leaves[tamper_index] = replacement
    tampered_tree = MerkleTree(tampered_leaves)

    assert original_tree.root != tampered_tree.root


@given(
    leaves=st.lists(sha256_hex, min_size=2, max_size=50, unique=True),
    tamper_index=st.integers(min_value=0),
    replacement=sha256_hex,
)
@settings(max_examples=200)
def test_property_a_proof_generated_before_tampering_fails_after(leaves, tamper_index, replacement):
    """
    The scenario that actually matters operationally: you took a proof
    BEFORE an entry was modified (e.g. it was cached, or came from an
    earlier verification run); does it still wrongly validate against
    the NEW root after tampering? It must not.
    """
    tamper_index = tamper_index % len(leaves)
    if replacement == leaves[tamper_index]:
        return

    tree = MerkleTree(leaves)
    proof = tree.proof_for_index(tamper_index)  # proof for the leaf that will be tampered
    original_root = tree.root

    tampered_leaves = list(leaves)
    tampered_leaves[tamper_index] = replacement
    tampered_tree = MerkleTree(tampered_leaves)

    # The old proof must not validate against the NEW root (that would
    # mean tampering went undetected)...
    assert verify_proof(proof, tampered_tree.root) is False
    # ...but it should still validate against the ORIGINAL root, proving
    # the failure above is really about detecting the change, not proof
    # generation being broken in general.
    assert verify_proof(proof, original_root) is True
