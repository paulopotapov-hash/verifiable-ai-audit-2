import json

from audit.anchors.local_chain import LocalHashChainAnchor


def test_anchor_returns_receipt_with_expected_fields(tmp_path):
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    receipt = anchor.anchor("a" * 64, "batch-1")
    assert receipt.root_hash == "a" * 64
    assert receipt.provider == "local_hash_chain"
    assert receipt.reference == "0"  # first entry


def test_verify_succeeds_for_freshly_anchored_root(tmp_path):
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    receipt = anchor.anchor("b" * 64, "batch-2")
    assert anchor.verify(receipt) is True


def test_chain_hash_links_to_previous_entry(tmp_path):
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    anchor.anchor("a" * 64, "batch-1")
    anchor.anchor("b" * 64, "batch-2")

    entries = anchor._read_entries()
    assert entries[1]["prev_chain_hash"] == entries[0]["chain_hash"]


def test_tampering_with_an_earlier_entry_breaks_verification_of_later_receipt(tmp_path):
    """
    This is the core property the whole system depends on: if someone
    (including the log's own operator) edits an earlier anchored batch
    after the fact, verification of anything anchored AFTER that point
    must fail -- otherwise "tamper-evident" would be a lie.
    """
    chain_path = tmp_path / "chain.jsonl"
    anchor = LocalHashChainAnchor(chain_path)
    anchor.anchor("a" * 64, "batch-1")
    receipt_2 = anchor.anchor("b" * 64, "batch-2")
    receipt_3 = anchor.anchor("c" * 64, "batch-3")

    # Tamper with entry 0's root_hash directly in the file, simulating
    # an attacker (or the operator) rewriting history.
    lines = chain_path.read_text().splitlines()
    entry_0 = json.loads(lines[0])
    entry_0["root_hash"] = "f" * 64  # changed, but chain_hash left as-is (the naive attack)
    lines[0] = json.dumps(entry_0, sort_keys=True)
    chain_path.write_text("\n".join(lines) + "\n")

    assert anchor.verify(receipt_2) is False
    assert anchor.verify(receipt_3) is False


def test_verify_fails_for_root_hash_mismatch(tmp_path):
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    receipt = anchor.anchor("a" * 64, "batch-1")

    forged_receipt = type(receipt)(
        root_hash="f" * 64, anchored_at=receipt.anchored_at, provider=receipt.provider, reference=receipt.reference
    )
    assert anchor.verify(forged_receipt) is False


def test_verify_fails_for_reference_beyond_chain_length(tmp_path):
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    receipt = anchor.anchor("a" * 64, "batch-1")

    bogus_receipt = type(receipt)(
        root_hash=receipt.root_hash, anchored_at=receipt.anchored_at, provider=receipt.provider, reference="999"
    )
    assert anchor.verify(bogus_receipt) is False


def test_multiple_anchors_each_independently_verifiable(tmp_path):
    anchor = LocalHashChainAnchor(tmp_path / "chain.jsonl")
    receipts = [anchor.anchor(chr(97 + i) * 64, f"batch-{i}") for i in range(5)]
    assert all(anchor.verify(r) for r in receipts)
