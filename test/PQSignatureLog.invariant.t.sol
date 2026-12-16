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

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PQSignatureLog} from "../src/PQSignatureLog.sol";
import {IPQSignatureLog} from "../src/interfaces/IPQSignatureLog.sol";

/// @notice Stateful fuzz handler tracking expected append-only commitments on `PQSignatureLog`.
contract PQSignatureLogHandler is Test {
    PQSignatureLog public immutable SIGNATURE_LOG;

    address[] public submitters;
    IPQSignatureLog.SignedRegistration[] internal _expectedSigned;
    uint64 public currentBlock = 1_000;
    uint64 public currentTimestamp = 1_796_400_000;

    constructor(PQSignatureLog signatureLog_) {
        SIGNATURE_LOG = signatureLog_;

        submitters.push(makeAddr("relayer0"));
        submitters.push(makeAddr("relayer1"));
        submitters.push(makeAddr("relayer2"));

        vm.roll(currentBlock);
        vm.warp(currentTimestamp);
    }

    function advanceChain(uint8 blockDelta, uint16 timeDelta) external {
        currentBlock += blockDelta % 4;
        currentTimestamp += timeDelta;
        vm.roll(currentBlock);
        vm.warp(currentTimestamp);
    }

    function registerWithSignature(uint256 actorSeed, bytes32 sigSeed, bytes32 payloadSeed) external {
        address submitter = submitters[actorSeed % submitters.length];
        bytes memory sig = abi.encodePacked(sigSeed);
        bytes memory payload = abi.encodePacked(payloadSeed);

        vm.roll(currentBlock);
        vm.warp(currentTimestamp);
        vm.prank(submitter);
        SIGNATURE_LOG.registerWithSignature(sig, payload);

        _expectedSigned.push(
            IPQSignatureLog.SignedRegistration({
                blockNumber: currentBlock,
                timestamp: currentTimestamp,
                signatureHash: keccak256(sig),
                payloadHash: keccak256(payload)
            })
        );
    }

    function expectedSignedCount() external view returns (uint256) {
        return _expectedSigned.length;
    }

    function expectedSignedAt(uint256 index) external view returns (IPQSignatureLog.SignedRegistration memory) {
        return _expectedSigned[index];
    }
}

contract PQSignatureLogInvariantTest is StdInvariant, Test {
    PQSignatureLog public signatureLog;
    PQSignatureLogHandler public handler;

    function setUp() public {
        signatureLog = new PQSignatureLog();
        handler = new PQSignatureLogHandler(signatureLog);
        targetContract(address(handler));
    }

    function _assertCutoffCountMatchesOracle(uint256 expectedLen, uint64 cutoff) internal view {
        uint256 expectedCount = 0;
        for (uint256 i = 0; i < expectedLen; ++i) {
            if (handler.expectedSignedAt(i).blockNumber <= cutoff) {
                ++expectedCount;
            }
        }
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(cutoff), expectedCount);
    }

    /// @notice Verifies `PQSignatureLog` commitments are strictly append-only, monotonic, and match cutoff counts across history.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    function invariant_SignedRegistrationsAppendOnlyAndMonotonic() public view {
        uint256 expectedLen = handler.expectedSignedCount();
        assertEq(signatureLog.signedRegistrationCount(), expectedLen);

        uint64 prevBlock = 0;
        for (uint256 i = 0; i < expectedLen; ++i) {
            IPQSignatureLog.SignedRegistration memory actual = signatureLog.getSignedRegistration(i);
            IPQSignatureLog.SignedRegistration memory expected = handler.expectedSignedAt(i);

            assertEq(actual.blockNumber, expected.blockNumber);
            assertEq(actual.timestamp, expected.timestamp);
            assertEq(actual.signatureHash, expected.signatureHash);
            assertEq(actual.payloadHash, expected.payloadHash);
            assertGe(actual.blockNumber, prevBlock);
            prevBlock = actual.blockNumber;

            if (expected.blockNumber > 0) {
                _assertCutoffCountMatchesOracle(expectedLen, expected.blockNumber - 1);
            }
            _assertCutoffCountMatchesOracle(expectedLen, expected.blockNumber);
        }

        _assertCutoffCountMatchesOracle(expectedLen, 0);
        uint64 headBlock = handler.currentBlock();
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(headBlock), expectedLen);

        // Future cutoff block must revert
        try signatureLog.getSignedRegistrationCountAtBlock(headBlock + 1) returns (uint256) {
            assertTrue(false, "expected FutureCutoffBlock revert");
        } catch (bytes memory reason) {
            assertEq(
                reason, abi.encodeWithSelector(IPQSignatureLog.FutureCutoffBlock.selector, headBlock + 1, block.number)
            );
        }
    }
}
