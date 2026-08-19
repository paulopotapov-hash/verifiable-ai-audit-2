"""
Ethereum-testnet anchor via web3.py, calling the `AuditAnchor` contract
(see contracts/AuditAnchor.sol).

Configuration is entirely via environment variables -- never hardcode an
RPC URL or private key:
    AUDIT_RPC_URL          e.g. a Sepolia endpoint (Alchemy/Infura free tier)
    AUDIT_PRIVATE_KEY      funded with Sepolia testnet ETH ONLY (free from
                            a faucet) -- never use a key holding real funds.
                            Must correspond to the contract's `owner` --
                            see AuditAnchor.sol's access control.
    AUDIT_CONTRACT_ADDRESS address of a deployed AuditAnchor contract

This class cannot be exercised against a live network without real
network access and a funded testnet wallet, which is exactly why the
transaction-building logic is separated from network I/O
(`_build_transaction`) -- see tests/test_ethereum_testnet_anchor.py for
adapter-logic tests with a mocked web3 instance. Separately,
tests/test_audit_anchor_contract.py exercises the REAL compiled contract
against a local in-process EVM (eth-tester) -- that's what actually
proves the Solidity logic (access control, duplicate prevention) is
correct, independent of how the Python side calls it.
"""
from __future__ import annotations

import os

from audit.anchors.base import AnchorProvider, AnchorReceipt

CONTRACT_ABI = [
    {
        "inputs": [
            {"internalType": "bytes32", "name": "batchId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "rootHash", "type": "bytes32"},
        ],
        "name": "anchor",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "rootHash", "type": "bytes32"}],
        "name": "isAnchored",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}],
        "name": "anchoredAt",
        "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "batchId", "type": "bytes32"}],
        "name": "rootForBatch",
        "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}],
        "stateMutability": "view",
        "type": "function",
    },
]


class ConfigurationError(Exception):
    """Raised when required environment variables are missing."""


def _to_bytes32(hex_or_id: str) -> bytes:
    """
    Accepts either a 64-char hex string (a real hash) or an arbitrary
    shorter string (e.g. a human-assigned batch label) -- shorter values
    are hashed down to 32 bytes so this never breaks on non-hash batch
    ids, while real 32-byte hex hashes pass through as their literal bytes.
    """
    try:
        if len(hex_or_id) == 64:
            return bytes.fromhex(hex_or_id)
    except ValueError:
        pass
    import hashlib

    return hashlib.sha256(hex_or_id.encode("utf-8")).digest()


class EthereumTestnetAnchor(AnchorProvider):
    def __init__(self, w3=None, contract_address: str | None = None, private_key: str | None = None):
        """
        `w3` is injectable (an already-constructed Web3 instance) precisely
        so tests can pass a mock (or a real eth-tester instance) instead of
        connecting to a real RPC. In production use, leave it None and
        it's built from AUDIT_RPC_URL.
        """
        self.contract_address = contract_address or os.environ.get("AUDIT_CONTRACT_ADDRESS")
        self.private_key = private_key or os.environ.get("AUDIT_PRIVATE_KEY")
        if not self.contract_address or not self.private_key:
            raise ConfigurationError(
                "EthereumTestnetAnchor requires AUDIT_CONTRACT_ADDRESS and AUDIT_PRIVATE_KEY "
                "(or explicit contract_address/private_key arguments)."
            )

        if w3 is not None:
            self._w3 = w3
        else:
            from web3 import Web3  # imported lazily -- optional dependency for anyone using only the local anchor

            rpc_url = os.environ.get("AUDIT_RPC_URL")
            if not rpc_url:
                raise ConfigurationError("EthereumTestnetAnchor requires AUDIT_RPC_URL.")
            self._w3 = Web3(Web3.HTTPProvider(rpc_url))

        self._contract = self._w3.eth.contract(address=self.contract_address, abi=CONTRACT_ABI)
        self._account = self._w3.eth.account.from_key(self.private_key)

    def _build_transaction(self, batch_id_bytes: bytes, root_hash_bytes: bytes) -> dict:
        return self._contract.functions.anchor(batch_id_bytes, root_hash_bytes).build_transaction(
            {
                "from": self._account.address,
                "nonce": self._w3.eth.get_transaction_count(self._account.address),
                "chainId": self._w3.eth.chain_id,
            }
        )

    def anchor(self, root_hash: str, batch_id: str) -> AnchorReceipt:
        root_bytes = bytes.fromhex(root_hash)
        batch_id_bytes = _to_bytes32(batch_id)

        # Idempotency at the chain level, not just the local batcher: if a
        # previous run already got this root on-chain (e.g. it submitted
        # the tx but crashed before the receipt was recorded locally),
        # don't submit a second transaction.
        already = self._contract.functions.isAnchored(root_bytes).call()
        if already:
            anchored_timestamp = self._contract.functions.anchoredAt(root_bytes).call()
            return AnchorReceipt(
                root_hash=root_hash, anchored_at=float(anchored_timestamp), provider="ethereum_testnet",
                reference="already_anchored", batch_id=batch_id,
            )

        tx = self._build_transaction(batch_id_bytes, root_bytes)
        signed = self._w3.eth.account.sign_transaction(tx, private_key=self.private_key)
        tx_hash = self._w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = self._w3.eth.wait_for_transaction_receipt(tx_hash)

        block = self._w3.eth.get_block(receipt["blockNumber"])
        return AnchorReceipt(
            root_hash=root_hash,
            anchored_at=float(block["timestamp"]),
            provider="ethereum_testnet",
            reference=tx_hash.hex(),
            batch_id=batch_id,
        )

    def verify(self, receipt: AnchorReceipt) -> bool:
        """
        Re-reads directly from the contract's public mapping -- not from
        the transaction receipt -- which is the actual trust anchor: even
        if `receipt.reference` (the tx hash) were fabricated, this checks
        what the chain itself currently says about `receipt.root_hash`.
        """
        root_bytes = bytes.fromhex(receipt.root_hash)
        anchored_timestamp = self._contract.functions.anchoredAt(root_bytes).call()
        if anchored_timestamp == 0:
            return False
        return abs(anchored_timestamp - receipt.anchored_at) < 60
