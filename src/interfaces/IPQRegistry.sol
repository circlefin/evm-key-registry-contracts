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

/// @title IPQRegistry
/// @notice Interface for the immutable onchain post-quantum key registry for direct onchain signers.
interface IPQRegistry {
    /// @notice Direct onchain registration or revocation tombstone anchored to block number and timestamp.
    /// @param blockNumber Block number (`block.number`) at which the entry was mined. On chains where Solidity
    ///        `block.number` reflects parent/L1 height rather than L2 height, this records the parent/L1 block number.
    /// @param timestamp Block timestamp at which the entry was mined.
    /// @param isRevocation True if this entry is an append-only revocation tombstone.
    /// @param fromEOA Best-effort informational caller classification
    ///        (`tx.origin == msg.sender && msg.sender.code.length == 0`); not a hard guarantee on chains with
    ///        aliased L1-to-L2 contract calls or cross-VM calls.
    /// @param scheme Open bytes32 payload format tag (`bytes32(0)` = UNSPECIFIED / OPAQUE; `bytes32(0)` on revocations).
    ///        Predefined codes: https://github.com/circlefin/evm-key-registry-contracts/blob/master/docs/SCHEMES.md
    /// @param payload Opaque recovery payload bytes (1..MAX_BYTES bytes when active; empty when revoked).
    struct Registration {
        uint64 blockNumber;
        uint64 timestamp;
        bool isRevocation;
        bool fromEOA;
        bytes32 scheme;
        bytes payload;
    }

    /// @notice Emitted when an onchain signer (EOA or smart contract account) appends a registration.
    /// @param account Calling onchain signer (`msg.sender`).
    /// @param index Zero-based append index in the account's history array.
    /// @param scheme Open bytes32 payload format tag (`bytes32(0)` = UNSPECIFIED / OPAQUE).
    ///        Predefined codes: https://github.com/circlefin/evm-key-registry-contracts/blob/master/docs/SCHEMES.md
    /// @param fromEOA Best-effort informational caller classification
    ///        (`tx.origin == msg.sender && msg.sender.code.length == 0`).
    /// @param payloadHash Keccak-256 hash of `payload`.
    /// @param payload Full opaque payload bytes.
    event Registered(
        address indexed account,
        uint256 index,
        bytes32 indexed scheme,
        bool fromEOA,
        bytes32 indexed payloadHash,
        bytes payload
    );

    /// @notice Emitted when an onchain signer appends a revocation tombstone.
    /// @param account Calling onchain signer (`msg.sender`).
    /// @param index Zero-based append index in the account's history array.
    /// @param fromEOA Best-effort informational caller classification
    ///        (`tx.origin == msg.sender && msg.sender.code.length == 0`).
    event Revoked(address indexed account, uint256 index, bool fromEOA); // solhint-disable-line gas-indexed-events

    /// @notice Reverted when `msg.sender` is a reserved low address (`uint160(msg.sender) <= 0xFFFF`),
    ///         such as precompiles or protocol entry-point constants (for example, EIP-8141 `ENTRY_POINT`).
    error InvalidSender();

    /// @notice Reverted when `payload` is empty.
    error EmptyPayload();

    /// @notice Reverted when `payload.length` exceeds `MAX_BYTES`.
    /// @param length Actual byte length of `payload`.
    /// @param maxBytes Maximum permitted byte length.
    error PayloadTooLarge(uint256 length, uint256 maxBytes);

    /// @notice Reverted when `revoke()` is called with no active registration.
    error NoActiveRegistration();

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

    /// @notice Returns the reserved `scheme` value denoting an unspecified or self-describing opaque payload format.
    /// @return scheme Always `bytes32(0)`.
    function SCHEME_UNSPECIFIED() external view returns (bytes32 scheme);

    /// @notice Returns the maximum allowed payload size in bytes.
    /// @return maxBytes Maximum permitted payload length.
    function MAX_BYTES() external view returns (uint256 maxBytes);

    /// @notice Bind the calling onchain signer (EOA or smart contract account) to a tagged opaque payload.
    /// @param scheme Open bytes32 payload format tag (`bytes32(0)` = UNSPECIFIED / OPAQUE, unvalidated onchain).
    ///        Predefined codes: https://github.com/circlefin/evm-key-registry-contracts/blob/master/docs/SCHEMES.md
    /// @param payload Opaque recovery payload bytes (`1 <= payload.length <= MAX_BYTES`).
    function register(bytes32 scheme, bytes calldata payload) external;

    /// @notice Append a revocation tombstone for the calling onchain signer without mutating prior entries.
    /// @dev Reverts with `NoActiveRegistration()` if `msg.sender` has never registered or is already revoked.
    function revoke() external;

    /// @notice Returns the total number of history entries (registrations and revocations) for `account`.
    /// @param account Onchain signer address to query.
    /// @return count Total number of recorded entries.
    function registrationCount(address account) external view returns (uint256 count);

    /// @notice Returns a specific history entry (registration or revocation tombstone) for `account` by index.
    /// @param account Onchain signer address to query.
    /// @param index Zero-based index into the account's history array.
    /// @return record The stored `Registration` struct.
    function getRegistration(address account, uint256 index) external view returns (Registration memory record);

    /// @notice Returns the latest entry for `account` as of `cutoffBlock` and whether it is active.
    /// @dev Performs an O(log n) binary search on the account's history. Reverts with `FutureCutoffBlock` if
    ///      `cutoffBlock > block.number`. Returns:
    ///      - `(true, record)` when the latest entry at or before `cutoffBlock` is an active registration.
    ///      - `(false, record)` with `record.isRevocation == true` when the latest entry at or before `cutoffBlock` is
    ///        a revocation tombstone (preserving cutoff revocation metadata: `blockNumber`, `timestamp`, `fromEOA`).
    ///      - `(false, empty)` with `record.blockNumber == 0` when no entry exists at or before `cutoffBlock`.
    ///      The result is final for `cutoffBlock` only when read at a finalized block whose `block.number` is greater
    ///      than `cutoffBlock`; earlier reads can miss entries mined at `cutoffBlock`.
    ///      On chains where Solidity `block.number` reflects parent/L1 height rather than L2 height, do not pass an L2
    ///      block number as `cutoffBlock`: an L2 block higher than L1 height reverts with `FutureCutoffBlock`, while on
    ///      newer chains where L2 height is still lower than L1 height it will silently return empty or older entries.
    ///      Convert L2 cutoffs to their anchored parent/L1 block when calling this view, or read state at the target L2
    ///      `blockTag` (archive/snapshot) or receipt L2 block numbers if sub-L1-block precision is needed.
    /// @param account Onchain signer address to query.
    /// @param cutoffBlock Inclusive upper bound on `blockNumber` (must be `<= block.number`).
    /// @return active True if the latest entry at or before `cutoffBlock` is an active (non-revoked) registration.
    /// @return record The latest `Registration` struct at or before `cutoffBlock` (zero-valued if none exists).
    function getRegistrationAtBlock(address account, uint64 cutoffBlock)
        external
        view
        returns (bool active, Registration memory record);
}
