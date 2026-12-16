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

import {IPQSignatureLog} from "./interfaces/IPQSignatureLog.sol";

/// @title PQSignatureLog
/// @notice Minimal, immutable append-only log anchoring arbitrary offchain signatures and opaque payloads
///         to block number and timestamp via compact storage commitments and full-bytes events.
/// @dev Separated from `PQRegistry` so unverified relayed logs never mix with direct `msg.sender` registrations.
///      Storage keeps only 3 fixed slots (`blockNumber`/`timestamp`, `signatureHash`, `payloadHash`) per entry,
///      while the full `signature` and `payload` bytes are emitted solely in `SignedRegistered` event logs.
///      Recovery tooling must therefore rely on archive nodes or offchain log indexers that retain historical
///      `SignedRegistered` events, verifying their hashes against onchain commitments.
///      Zero constructor arguments, zero admin keys, zero proxy upgradeability, and zero external calls.
contract PQSignatureLog is IPQSignatureLog {
    /// @inheritdoc IPQSignatureLog
    uint256 public constant override MAX_COMBINED_BYTES = 65_536;

    /// @dev Append-only commitment records; full signature and payload bytes live in `SignedRegistered` events.
    SignedRegistration[] private _signedRegistrations;

    /// @inheritdoc IPQSignatureLog
    function registerWithSignature(bytes calldata signature, bytes calldata payload) external {
        if (signature.length == 0) {
            revert EmptySignature();
        }
        if (payload.length == 0) {
            revert EmptyPayload();
        }
        uint256 combinedLength = signature.length + payload.length;
        if (combinedLength > MAX_COMBINED_BYTES) {
            revert CombinedLengthTooLarge(combinedLength, MAX_COMBINED_BYTES);
        }

        (uint64 blockNumber, uint64 timestamp) = _currentBlockMetadata();
        bytes32 signatureHash = keccak256(signature);
        bytes32 payloadHash = keccak256(payload);
        uint256 index = _signedRegistrations.length;

        {
            SignedRegistration storage entry = _signedRegistrations.push();
            entry.blockNumber = blockNumber;
            entry.timestamp = timestamp;
            entry.signatureHash = signatureHash;
            entry.payloadHash = payloadHash;
        }

        emit SignedRegistered(index, msg.sender, signatureHash, payloadHash, signature, payload);
    }

    /// @inheritdoc IPQSignatureLog
    function signedRegistrationCount() external view returns (uint256 count) {
        return _signedRegistrations.length;
    }

    /// @inheritdoc IPQSignatureLog
    function getSignedRegistration(uint256 index) external view returns (SignedRegistration memory record) {
        return _signedRegistrations[index];
    }

    /// @inheritdoc IPQSignatureLog
    function getSignedRegistrationCountAtBlock(uint64 cutoffBlock) external view returns (uint256 count) {
        if (cutoffBlock > block.number) {
            revert FutureCutoffBlock(cutoffBlock, block.number);
        }
        uint256 lo = 0;
        uint256 hi = _signedRegistrations.length;
        while (lo < hi) {
            uint256 mid = lo + (hi - lo) / 2;
            if (_signedRegistrations[mid].blockNumber > cutoffBlock) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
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
