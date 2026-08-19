"""
Real, executable tests for AuditAnchor.sol -- deployed and run on a local
in-process EVM (`eth-tester` via web3.py's EthereumTesterProvider), not
mocked. This is a meaningfully different (and stronger) guarantee than
tests/test_ethereum_testnet_anchor.py: those test the Python adapter's
logic against a *simulated* web3 object; these compile real Solidity
source and execute the actual bytecode against a real (if local,
ephemeral) Ethereum Virtual Machine. If there's a bug in the contract's
logic itself -- not in how Python calls it -- this is what would catch it.

Requires contracts/compiled/AuditAnchor.json (ABI + bytecode), produced
by compiling contracts/AuditAnchor.sol. Regenerate it if the contract
source changes -- see scripts/compile_contract.md for how, since this
sandboxed environment has no native solc binary available (network
access to binaries.soliditylang.org is blocked) and instead uses the
JS/WASM solc build via Node -- documented rather than silently baked in,
since anyone continuing this project needs to know that constraint too.
"""
import json
from pathlib import Path

import pytest
from web3 import Web3
from web3.providers.eth_tester import EthereumTesterProvider

COMPILED_PATH = Path(__file__).parent.parent / "contracts" / "compiled" / "AuditAnchor.json"


@pytest.fixture
def deployed_contract():
    with COMPILED_PATH.open() as f:
        compiled = json.load(f)

    w3 = Web3(EthereumTesterProvider())
    w3.eth.default_account = w3.eth.accounts[0]

    factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
    tx_hash = factory.constructor(w3.eth.accounts[0]).transact()
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    contract = w3.eth.contract(address=receipt.contractAddress, abi=compiled["abi"])
    return w3, contract


def test_owner_is_set_to_constructor_argument(deployed_contract):
    w3, contract = deployed_contract
    assert contract.functions.owner().call() == w3.eth.accounts[0]


def test_anchor_records_root_and_batch_id(deployed_contract):
    w3, contract = deployed_contract
    root = b"\xab" * 32
    batch_id = b"\x01" * 32

    tx = contract.functions.anchor(batch_id, root).transact()
    w3.eth.wait_for_transaction_receipt(tx)

    assert contract.functions.isAnchored(root).call() is True
    assert contract.functions.rootForBatch(batch_id).call() == root


def test_anchor_emits_root_anchored_event(deployed_contract):
    w3, contract = deployed_contract
    root = b"\xcd" * 32
    batch_id = b"\x02" * 32

    tx = contract.functions.anchor(batch_id, root).transact()
    receipt = w3.eth.wait_for_transaction_receipt(tx)

    events = contract.events.RootAnchored().process_receipt(receipt)
    assert len(events) == 1
    assert events[0]["args"]["rootHash"] == root
    assert events[0]["args"]["batchId"] == batch_id


def test_anchoring_same_root_twice_reverts(deployed_contract):
    w3, contract = deployed_contract
    root = b"\xee" * 32

    tx = contract.functions.anchor(b"\x01" * 32, root).transact()
    w3.eth.wait_for_transaction_receipt(tx)
    with pytest.raises(Exception, match="root already anchored"):
        contract.functions.anchor(b"\x02" * 32, root).transact()


def test_anchoring_same_batch_id_twice_reverts(deployed_contract):
    w3, contract = deployed_contract
    batch_id = b"\x01" * 32

    contract.functions.anchor(batch_id, b"\xaa" * 32).transact()
    with pytest.raises(Exception, match="batch id already used"):
        contract.functions.anchor(batch_id, b"\xbb" * 32).transact()


def test_anchor_from_non_owner_account_reverts(deployed_contract):
    w3, contract = deployed_contract
    with pytest.raises(Exception, match="caller is not the owner"):
        contract.functions.anchor(b"\x01" * 32, b"\xaa" * 32).transact({"from": w3.eth.accounts[1]})


def test_owner_can_transfer_ownership(deployed_contract):
    w3, contract = deployed_contract
    new_owner = w3.eth.accounts[1]

    contract.functions.transferOwnership(new_owner).transact()

    assert contract.functions.owner().call() == new_owner


def test_after_ownership_transfer_old_owner_can_no_longer_anchor(deployed_contract):
    w3, contract = deployed_contract
    contract.functions.transferOwnership(w3.eth.accounts[1]).transact()

    with pytest.raises(Exception, match="caller is not the owner"):
        contract.functions.anchor(b"\x01" * 32, b"\xaa" * 32).transact({"from": w3.eth.accounts[0]})


def test_new_owner_can_anchor_after_transfer(deployed_contract):
    w3, contract = deployed_contract
    new_owner = w3.eth.accounts[1]
    contract.functions.transferOwnership(new_owner).transact()

    tx = contract.functions.anchor(b"\x01" * 32, b"\xaa" * 32).transact({"from": new_owner})
    w3.eth.wait_for_transaction_receipt(tx)
    assert contract.functions.isAnchored(b"\xaa" * 32).call() is True


def test_non_owner_cannot_transfer_ownership(deployed_contract):
    w3, contract = deployed_contract
    with pytest.raises(Exception, match="caller is not the owner"):
        contract.functions.transferOwnership(w3.eth.accounts[2]).transact({"from": w3.eth.accounts[1]})


def test_unanchored_root_returns_false(deployed_contract):
    _, contract = deployed_contract
    assert contract.functions.isAnchored(b"\x99" * 32).call() is False


def test_unused_batch_id_returns_zero_root(deployed_contract):
    _, contract = deployed_contract
    assert contract.functions.rootForBatch(b"\x99" * 32).call() == b"\x00" * 32
