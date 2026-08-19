import hashlib

import pytest

from audit.merkle import MerkleTree, verify_proof


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def test_single_leaf_tree_root_is_the_leaf_itself():
    leaf = _h("only entry")
    tree = MerkleTree([leaf])
    assert tree.root == leaf


def test_root_is_deterministic_for_same_leaves():
    leaves = [_h(f"entry-{i}") for i in range(5)]
    tree_a = MerkleTree(leaves)
    tree_b = MerkleTree(leaves)
    assert tree_a.root == tree_b.root


def test_root_changes_if_any_leaf_changes():
    leaves = [_h(f"entry-{i}") for i in range(5)]
    tree_a = MerkleTree(leaves)

    tampered = list(leaves)
    tampered[2] = _h("entry-2-TAMPERED")
    tree_b = MerkleTree(tampered)

    assert tree_a.root != tree_b.root


def test_odd_number_of_leaves_builds_without_error():
    leaves = [_h(f"entry-{i}") for i in range(7)]
    tree = MerkleTree(leaves)
    assert tree.root  # just confirming it built successfully


def test_empty_tree_raises():
    with pytest.raises(ValueError):
        MerkleTree([])


@pytest.mark.parametrize("n_leaves", [1, 2, 3, 4, 5, 8, 13])
def test_every_leaf_has_a_valid_inclusion_proof(n_leaves):
    leaves = [_h(f"entry-{i}") for i in range(n_leaves)]
    tree = MerkleTree(leaves)

    for i in range(n_leaves):
        proof = tree.proof_for_index(i)
        assert verify_proof(proof, tree.root) is True


def test_proof_fails_against_wrong_root():
    leaves = [_h(f"entry-{i}") for i in range(5)]
    tree = MerkleTree(leaves)
    other_tree = MerkleTree([_h(f"different-{i}") for i in range(5)])

    proof = tree.proof_for_index(2)
    assert verify_proof(proof, other_tree.root) is False


def test_proof_fails_if_leaf_hash_is_tampered():
    leaves = [_h(f"entry-{i}") for i in range(5)]
    tree = MerkleTree(leaves)

    proof = tree.proof_for_index(2)
    # Simulate someone claiming a different entry was in the batch --
    # the proof's own leaf_hash no longer matches what was actually
    # committed at that position.
    tampered_proof = type(proof)(
        leaf_hash=_h("forged-entry"),
        leaf_index=proof.leaf_index,
        siblings=proof.siblings,
        directions=proof.directions,
    )
    assert verify_proof(tampered_proof, tree.root) is False


def test_out_of_range_index_raises():
    leaves = [_h(f"entry-{i}") for i in range(3)]
    tree = MerkleTree(leaves)
    with pytest.raises(IndexError):
        tree.proof_for_index(99)
