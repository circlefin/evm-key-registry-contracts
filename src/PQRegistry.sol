/**
 * Copyright 2026 Circle Internet Group, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
pragma solidity 0.8.35;

import {IPQRegistry} from "./interfaces/IPQRegistry.sol";

/// @title PQRegistry
/// @notice Minimal, immutable onchain registry anchoring opaque post-quantum recovery payloads
///         for direct onchain signers (EOAs and smart contract accounts via `msg.sender`).
/// @dev Append-only with zero constructor arguments, zero admin keys, zero proxy upgradeability,
///      and zero external calls. `bytes32` `scheme` tags are unvalidated onchain (`bytes32(0) = UNSPECIFIED`).
///      Rotations and revocations append new entries without mutating prior history.
contract PQRegistry is IPQRegistry {
    /// @inheritdoc IPQRegistry
    bytes32 public constant override SCHEME_UNSPECIFIED = bytes32(0);

    /// @inheritdoc IPQRegistry
    uint256 public constant override MAX_BYTES = 8_192;

    /// @dev Append-only registration and revocation history per onchain signer (EOA or SCA).
    mapping(address account => Registration[] records) private _registrations;

    /// @inheritdoc IPQRegistry
    function register(bytes32 scheme, bytes calldata payload) external {
        _requireValidSender();
        if (payload.length == 0) {
            revert EmptyPayload();
        }
        if (payload.length > MAX_BYTES) {
            revert PayloadTooLarge(payload.length, MAX_BYTES);
        }

        (uint64 blockNumber, uint64 timestamp) = _currentBlockMetadata();
        bool fromEOA = _isDirectEOA();
        Registration[] storage list = _registrations[msg.sender];
        uint256 index = list.length;

        Registration storage entry = list.push();
        entry.blockNumber = blockNumber;
        entry.timestamp = timestamp;
        entry.fromEOA = fromEOA;
        entry.scheme = scheme;
        entry.payload = payload;

        emit Registered(msg.sender, index, scheme, fromEOA, keccak256(payload), payload);
    }

    /// @inheritdoc IPQRegistry
    function revoke() external {
        _requireValidSender();
        Registration[] storage list = _registrations[msg.sender];
        uint256 index = list.length;
        if (index == 0 || list[index - 1].isRevocation) {
            revert NoActiveRegistration();
        }

        (uint64 blockNumber, uint64 timestamp) = _currentBlockMetadata();
        bool fromEOA = _isDirectEOA();

        Registration storage entry = list.push();
        entry.blockNumber = blockNumber;
        entry.timestamp = timestamp;
        entry.isRevocation = true;
        entry.fromEOA = fromEOA;

        emit Revoked(msg.sender, index, fromEOA);
    }

    /// @inheritdoc IPQRegistry
    function registrationCount(address account) external view returns (uint256 count) {
        return _registrations[account].length;
    }

    /// @inheritdoc IPQRegistry
    function getRegistration(address account, uint256 index) external view returns (Registration memory record) {
        return _registrations[account][index];
    }

    /// @inheritdoc IPQRegistry
    function getRegistrationAtBlock(address account, uint64 cutoffBlock)
        external
        view
        returns (bool active, Registration memory record)
    {
        if (cutoffBlock > block.number) {
            revert FutureCutoffBlock(cutoffBlock, block.number);
        }

        Registration[] storage list = _registrations[account];
        uint256 len = list.length;
        if (len == 0 || list[0].blockNumber > cutoffBlock) {
            return (false, record);
        }

        uint256 lo = 0;
        uint256 hi = len - 1;
        while (lo < hi) {
            uint256 mid = lo + (hi - lo + 1) / 2;
            if (list[mid].blockNumber > cutoffBlock) {
                hi = mid - 1;
            } else {
                lo = mid;
            }
        }

        record = list[lo];
        active = !record.isRevocation;
    }

    /// @notice Reverts if `msg.sender` is in the reserved low address range (`<= 0xFFFF`).
    /// @dev Blocks precompiles and protocol entry-point constants (such as EIP-8141 `ENTRY_POINT`)
    ///      from becoming shared catch-all accounts.
    function _requireValidSender() private view {
        if (uint160(msg.sender) < 0x10000) {
            revert InvalidSender();
        }
    }

    /// @notice Returns true if `tx.origin == msg.sender && msg.sender.code.length == 0`.
    /// @dev Best-effort informational caller classification (never used for access control).
    ///      Returns false for smart contract accounts, non-wallet contracts, contract constructors,
    ///      and EIP-7702 delegated EOAs. Not a hard guarantee of a direct EOA signature on chains
    ///      where aliased L1-to-L2 contract calls or cross-VM calls also satisfy this condition.
    /// @return isDirectEOA True iff `tx.origin == msg.sender && msg.sender.code.length == 0`.
    function _isDirectEOA() private view returns (bool isDirectEOA) {
        // solhint-disable-next-line avoid-tx-origin
        return tx.origin == msg.sender && msg.sender.code.length == 0;
    }

    /// @notice Returns `(block.number, block.timestamp)` safely narrowed to `uint64`.
    /// @return blockNumber Current block number as `uint64`.
    /// @return timestamp Current block timestamp as `uint64`.
    function _currentBlockMetadata() private view returns (uint64 blockNumber, uint64 timestamp) {
        if (block.number > type(uint64).max) {
            revert BlockNumberOverflow(block.number);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > type(uint64).max) {
            revert TimestampOverflow(block.timestamp);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        blockNumber = uint64(block.number);
        // forge-lint: disable-next-line(unsafe-typecast)
        timestamp = uint64(block.timestamp);
    }
}
