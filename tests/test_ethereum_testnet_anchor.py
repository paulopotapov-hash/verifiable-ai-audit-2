"""
Tests EthereumTestnetAnchor without any real network access or funded
wallet, by injecting a mocked Web3 instance. What's actually being
verified here: the transaction-building logic (correct contract call,
correct nonce/chainId lookup, correct calldata) and the verify() logic
(reads from the contract's public mapping, applies the timestamp
tolerance). Whether Sepolia itself accepts and mines the transaction is
explicitly out of scope for a unit test -- that's an integration concern
for a real deployment, not something a portfolio project's CI should
depend on.
"""
from unittest.mock import MagicMock

import pytest

from audit.anchors.base import AnchorReceipt
from audit.anchors.ethereum_testnet import ConfigurationError, EthereumTestnetAnchor

VALID_ROOT = "ab" * 32  # 64 hex chars = 32 bytes


def _make_mock_w3(already_anchored: bool = False):
    w3 = MagicMock()
    w3.eth.get_transaction_count.return_value = 7
    w3.eth.chain_id = 11155111  # Sepolia

    built_tx = {"to": "0xContract", "data": "0xabc", "nonce": 7, "chainId": 11155111}
    contract = MagicMock()
    contract.functions.anchor.return_value.build_transaction.return_value = built_tx
    contract.functions.isAnchored.return_value.call.return_value = already_anchored
    contract.functions.anchoredAt.return_value.call.return_value = 1_650_000_000 if already_anchored else 0
    w3.eth.contract.return_value = contract

    signed = MagicMock()
    signed.raw_transaction = b"\x01\x02"
    w3.eth.account.sign_transaction.return_value = signed
    w3.eth.account.from_key.return_value = MagicMock(address="0xCaller")

    w3.eth.send_raw_transaction.return_value = MagicMock(hex=lambda: "0xdeadbeef")
    w3.eth.wait_for_transaction_receipt.return_value = {"blockNumber": 123}
    w3.eth.get_block.return_value = {"timestamp": 1_700_000_000}

    return w3, contract


def test_missing_configuration_raises_before_touching_network():
    with pytest.raises(ConfigurationError):
        EthereumTestnetAnchor(w3=MagicMock(), contract_address=None, private_key=None)


def test_anchor_builds_transaction_with_correct_batch_id_and_root_bytes():
    w3, contract = _make_mock_w3()
    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)

    anchor.anchor(VALID_ROOT, "batch-1")

    call_args = contract.functions.anchor.call_args[0]
    batch_id_arg, root_arg = call_args[0], call_args[1]
    assert root_arg == bytes.fromhex(VALID_ROOT)
    assert len(root_arg) == 32
    assert len(batch_id_arg) == 32  # short batch ids get hashed down to bytes32, see _to_bytes32


def test_anchor_returns_receipt_from_chain_derived_timestamp_not_local_clock():
    w3, _ = _make_mock_w3()
    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)

    receipt = anchor.anchor(VALID_ROOT, "batch-1")

    # 1_700_000_000 came from w3.eth.get_block(...)["timestamp"], not from
    # time.time() -- this is the property that matters: the anchor's
    # notion of "when" is the network's, not the caller's.
    assert receipt.anchored_at == 1_700_000_000.0
    assert receipt.provider == "ethereum_testnet"
    assert receipt.reference == "0xdeadbeef"


def test_verify_reads_from_contract_mapping_not_the_receipt():
    w3, contract = _make_mock_w3()
    contract.functions.anchoredAt.return_value.call.return_value = 1_700_000_000

    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)
    receipt = AnchorReceipt(
        root_hash=VALID_ROOT, anchored_at=1_700_000_000.0, provider="ethereum_testnet", reference="0xdeadbeef"
    )

    assert anchor.verify(receipt) is True
    contract.functions.anchoredAt.assert_called_once_with(bytes.fromhex(VALID_ROOT))


def test_verify_fails_when_contract_has_no_record_for_root():
    w3, contract = _make_mock_w3()
    contract.functions.anchoredAt.return_value.call.return_value = 0  # never anchored

    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)
    receipt = AnchorReceipt(
        root_hash=VALID_ROOT, anchored_at=1_700_000_000.0, provider="ethereum_testnet", reference="0xdeadbeef"
    )

    assert anchor.verify(receipt) is False


def test_verify_fails_when_timestamp_diverges_beyond_tolerance():
    w3, contract = _make_mock_w3()
    contract.functions.anchoredAt.return_value.call.return_value = 1_700_000_000

    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)
    receipt = AnchorReceipt(
        root_hash=VALID_ROOT,
        anchored_at=1_700_000_500.0,  # 500s off -- beyond the 60s tolerance
        provider="ethereum_testnet",
        reference="0xdeadbeef",
    )

    assert anchor.verify(receipt) is False


# ---- Phase 6: duplicate-anchor prevention ----

def test_anchor_skips_transaction_when_already_anchored_on_chain():
    w3, contract = _make_mock_w3(already_anchored=True)
    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)

    receipt = anchor.anchor(VALID_ROOT, "batch-1")

    assert receipt.reference == "already_anchored"
    assert receipt.anchored_at == 1_650_000_000.0
    w3.eth.send_raw_transaction.assert_not_called()  # no wasted transaction/gas
    contract.functions.anchor.assert_not_called()


def test_anchor_proceeds_normally_when_not_yet_anchored():
    w3, contract = _make_mock_w3(already_anchored=False)
    anchor = EthereumTestnetAnchor(w3=w3, contract_address="0xContract", private_key="0x" + "1" * 64)

    receipt = anchor.anchor(VALID_ROOT, "batch-1")

    assert receipt.reference == "0xdeadbeef"
    w3.eth.send_raw_transaction.assert_called_once()
