"""
Deploys AuditAnchor.sol to whatever network AUDIT_RPC_URL points at
(Sepolia testnet, or a local dev chain for a dry run).

Usage:
    export AUDIT_RPC_URL="https://sepolia.infura.io/v3/YOUR_PROJECT_ID"
    export AUDIT_DEPLOYER_PRIVATE_KEY="0x..."   # funded with testnet ETH only
    python scripts/deploy_contract.py

Prints the deployed contract address -- set that as AUDIT_CONTRACT_ADDRESS
for EthereumTestnetAnchor afterward, and set AUDIT_PRIVATE_KEY to the same
key used here (it becomes the contract's `owner`, the only address
allowed to call `anchor()` -- see AuditAnchor.sol).

Compiling the contract: this repo doesn't vendor a native solc binary
(this environment has no outbound access to binaries.soliditylang.org --
see docs/DESIGN_DECISIONS.md). contracts/compiled/AuditAnchor.json is a
pre-compiled artifact (ABI + bytecode) produced via the JS/WASM solc
build (`npm install solc`, see the compile step referenced in that
directory). If you change AuditAnchor.sol, recompile before deploying --
this script deploys whatever bytecode is currently in that file, not the
current .sol source, and will NOT warn you if they've drifted apart.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

COMPILED_PATH = Path(__file__).parent.parent / "contracts" / "compiled" / "AuditAnchor.json"


def main() -> None:
    rpc_url = os.environ.get("AUDIT_RPC_URL")
    private_key = os.environ.get("AUDIT_DEPLOYER_PRIVATE_KEY")

    if not rpc_url or not private_key:
        print(
            "Missing configuration. Required env vars: AUDIT_RPC_URL, AUDIT_DEPLOYER_PRIVATE_KEY.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not COMPILED_PATH.exists():
        print(f"Compiled contract not found at {COMPILED_PATH}. Compile AuditAnchor.sol first.", file=sys.stderr)
        sys.exit(1)

    from web3 import Web3

    with COMPILED_PATH.open() as f:
        compiled = json.load(f)

    w3 = Web3(Web3.HTTPProvider(rpc_url))
    account = w3.eth.account.from_key(private_key)
    print(f"Deploying from {account.address} to chain id {w3.eth.chain_id}...")

    Contract = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
    tx = Contract.constructor(account.address).build_transaction(
        {
            "from": account.address,
            "nonce": w3.eth.get_transaction_count(account.address),
            "chainId": w3.eth.chain_id,
        }
    )
    signed = w3.eth.account.sign_transaction(tx, private_key=private_key)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    print(f"Transaction sent: {tx_hash.hex()}. Waiting for confirmation...")

    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    print(f"\nDeployed at: {receipt.contractAddress}")
    print(f"Block: {receipt.blockNumber}")
    print("\nSet these before using EthereumTestnetAnchor:")
    print(f"  export AUDIT_CONTRACT_ADDRESS={receipt.contractAddress}")
    print("  export AUDIT_PRIVATE_KEY=<same key used to deploy, since it is the contract owner>")


if __name__ == "__main__":
    main()
