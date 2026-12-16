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

/// @title IPQSignatureLog
/// @notice Interface for the immutable append-only log anchoring arbitrary offchain signatures and payloads.
interface IPQSignatureLog {
    /// @notice Compact commitment record for an arbitrary-signature submission.
    /// @dev Full signature and payload bytes are emitted solely in the `SignedRegistered` event;
    ///      offchain indexers or archive nodes must retain event logs for long-term recovery.
    /// @param blockNumber Block number (`block.number`) at which the entry was mined. On chains where Solidity
    ///        `block.number` reflects parent/L1 height rather than L2 height, this records the parent/L1 block number.
    /// @param timestamp Block timestamp at which the entry was mined.
    /// @param signatureHash Keccak-256 hash of the submitted signature bytes.
    /// @param payloadHash Keccak-256 hash of the submitted payload bytes.
    struct SignedRegistration {
        uint64 blockNumber;
        uint64 timestamp;
        bytes32 signatureHash;
        bytes32 payloadHash;
    }

    /// @notice Emitted when an arbitrary signature and payload pair is anchored.
    /// @param index Zero-based append index in the global signed registration log.
    /// @param submitter Transaction caller (`msg.sender`) that submitted the entry; an untrusted relayer, not the signer.
    /// @param signatureHash Keccak-256 hash of `signature`.
    /// @param payloadHash Keccak-256 hash of `payload`.
    /// @param signature Full arbitrary signature bytes.
    /// @param payload Full opaque payload bytes.
    event SignedRegistered(
        uint256 indexed index,
        address submitter,
        bytes32 indexed signatureHash,
        bytes32 indexed payloadHash,
        bytes signature,
        bytes payload
    );

    /// @notice Reverted when `signature` is empty.
    error EmptySignature();

    /// @notice Reverted when `payload` is empty.
    error EmptyPayload();

    /// @notice Reverted when `signature.length + payload.length` exceeds `MAX_COMBINED_BYTES`.
    /// @param length Combined byte length of `signature` and `payload`.
    /// @param maxBytes Maximum permitted combined byte length.
    error CombinedLengthTooLarge(uint256 length, uint256 maxBytes);

    /// @notice Reverted when `cutoffBlock` exceeds the current `block.number`.
    /// @param cutoffBlock The requested future cutoff block.
    /// @param currentBlock The current `block.number`.
    error FutureCutoffBlock(uint64 cutoffBlock, uint256 currentBlock);

    /// @notice Reverted when `block.number` exceeds `type(uint64).max`.
    /// @param blockNumber The overflowing block number.
    error BlockNumberOverflow(uint256 blockNumber);

    /// @notice Reverted when `block.timestamp` exceeds `type(uint64).max`.
    /// @param timestamp The overflowing block timestamp.
    error TimestampOverflow(uint256 timestamp);

    /// @notice Returns the maximum allowed combined byte length of `signature` and `payload`.
    /// @dev A combined cap keeps the largest transaction's calldata well under common node and sequencer
    ///      transaction size limits (such as the 128 KiB default txpool limit in Reth and Geth) while letting
    ///      callers split the budget between a large PQ signature and a small payload, or vice versa.
    /// @return maxCombinedBytes Maximum permitted combined byte length.
    function MAX_COMBINED_BYTES() external view returns (uint256 maxCombinedBytes);

    /// @notice Anchor an arbitrary signature paired with a self-describing opaque payload.
    /// @dev Performs no access control, verification, payload parsing, or deduplication; omits top-level tag
    ///      parameters so relayers cannot spoof metadata; and stamps only this chain's `block.number` and
    ///      `block.timestamp`. Anyone may submit or replay arbitrary bytes, so `submitter` is untrusted.
    ///      Suggested usage (not enforced onchain): prefer `PQRegistry.register()` whenever the account can call it
    ///      directly on its home chain (including deployed smart contract accounts).
    /// @param signature Arbitrary signature or commitment bytes (`signature.length >= 1`).
    /// @param payload Self-describing opaque payload bytes (`payload.length >= 1`,
    ///        `signature.length + payload.length <= MAX_COMBINED_BYTES`).
    function registerWithSignature(bytes calldata signature, bytes calldata payload) external;

    /// @notice Returns the total number of signed registration commitments recorded.
    /// @return count Total number of entries in the global signed registration log.
    function signedRegistrationCount() external view returns (uint256 count);

    /// @notice Returns a specific signed registration commitment by index.
    /// @param index Zero-based index into the global signed registration log.
    /// @return record The stored `SignedRegistration` commitment struct.
    function getSignedRegistration(uint256 index) external view returns (SignedRegistration memory record);

    /// @notice Returns the count N of signed registrations mined at or before `cutoffBlock`.
    /// @dev Reverts with `FutureCutoffBlock` if `cutoffBlock > block.number`.
    ///      Indices `0` through `N - 1` form the exact pre-cutoff prefix only when read at a finalized block
    ///      whose `block.number` is greater than `cutoffBlock`; earlier reads can miss entries mined at
    ///      `cutoffBlock`.
    ///      On chains where Solidity `block.number` reflects parent/L1 height rather than L2 height, do not pass an L2
    ///      block number as `cutoffBlock`: an L2 block higher than L1 height reverts with `FutureCutoffBlock`, while on
    ///      newer chains where L2 height is still lower than L1 height it will silently return `0` or an older count.
    ///      Convert L2 cutoffs to their anchored parent/L1 block when calling this view, or read state at the target L2
    ///      `blockTag` (archive/snapshot) or receipt L2 block numbers if sub-L1-block precision is needed.
    /// @param cutoffBlock Inclusive upper bound on `blockNumber` (must be `<= block.number`).
    /// @return count Number of signed registrations mined at or before `cutoffBlock`.
    function getSignedRegistrationCountAtBlock(uint64 cutoffBlock) external view returns (uint256 count);
}
