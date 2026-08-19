// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// @title AuditAnchor
/// @notice Records Merkle roots of audit-log batches, tagged with a
/// caller-assigned batch identifier. Deliberately does almost nothing
/// else: it does not interpret, validate, or store the audit data
/// itself -- only a 32-byte root, a 32-byte batch id, plus the block
/// timestamp assigned by the network (not by the caller, which is the
/// entire point: the caller cannot forge when the anchor happened).
/// @dev Access control: `anchor()` is restricted to a single authorized
/// signer, set once at deployment and rotatable by the current owner.
/// This exists so a verifier can trust not just "some root was anchored
/// at some time" but "the specific operator I already trust anchored
/// it" -- without this, anyone could anchor arbitrary roots and create
/// ambiguity about which anchored roots are meaningful. This is
/// intentionally a single owner, not a multisig or DAO -- a portfolio
/// project's job is to demonstrate the mechanism correctly, not to solve
/// enterprise key-management, which is real, separate work.
contract AuditAnchor {
    event RootAnchored(bytes32 indexed batchId, bytes32 indexed rootHash, uint256 timestamp);
    event OwnerChanged(address indexed previousOwner, address indexed newOwner);

    address public owner;

    mapping(bytes32 => uint256) public anchoredAt;      // rootHash -> timestamp
    mapping(bytes32 => bytes32) public batchRoot;         // batchId  -> rootHash

    modifier onlyOwner() {
        require(msg.sender == owner, "AuditAnchor: caller is not the owner");
        _;
    }

    constructor(address initialOwner) {
        require(initialOwner != address(0), "AuditAnchor: owner cannot be the zero address");
        owner = initialOwner;
        emit OwnerChanged(address(0), initialOwner);
    }

    function anchor(bytes32 batchId, bytes32 rootHash) external onlyOwner {
        require(anchoredAt[rootHash] == 0, "AuditAnchor: root already anchored");
        require(batchRoot[batchId] == bytes32(0), "AuditAnchor: batch id already used");
        anchoredAt[rootHash] = block.timestamp;
        batchRoot[batchId] = rootHash;
        emit RootAnchored(batchId, rootHash, block.timestamp);
    }

    function isAnchored(bytes32 rootHash) external view returns (bool) {
        return anchoredAt[rootHash] != 0;
    }

    function rootForBatch(bytes32 batchId) external view returns (bytes32) {
        return batchRoot[batchId];
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "AuditAnchor: new owner cannot be the zero address");
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }
}
