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
import {PQRegistry} from "../src/PQRegistry.sol";
import {IPQRegistry} from "../src/interfaces/IPQRegistry.sol";

/// @notice Minimal smart contract account actor for stateful fuzzing.
contract InvariantSmartAccount {
    function registerOnRegistry(IPQRegistry registry, bytes32 scheme, bytes calldata payload) external {
        registry.register(scheme, payload);
    }

    function revokeOnRegistry(IPQRegistry registry) external {
        registry.revoke();
    }
}

/// @notice Stateful fuzz handler tracking expected append-only history on `PQRegistry`.
contract PQRegistryHandler is Test {
    PQRegistry public immutable REGISTRY;

    address[] public actors;
    mapping(address => bool) public isSmartAccount;
    mapping(address => IPQRegistry.Registration[]) internal _expectedDirect;
    uint64 public currentBlock = 1_000;
    uint64 public currentTimestamp = 1_796_400_000;

    constructor(PQRegistry registry_) {
        REGISTRY = registry_;

        actors.push(makeAddr("eoa0"));
        actors.push(makeAddr("eoa1"));

        InvariantSmartAccount sca = new InvariantSmartAccount();
        actors.push(address(sca));
        isSmartAccount[address(sca)] = true;

        vm.roll(currentBlock);
        vm.warp(currentTimestamp);
    }

    function advanceChain(uint8 blockDelta, uint16 timeDelta) external {
        currentBlock += blockDelta % 4;
        currentTimestamp += timeDelta;
        vm.roll(currentBlock);
        vm.warp(currentTimestamp);
    }

    function register(uint256 actorSeed, bytes32 scheme, bytes32 payloadSeed) external {
        address actor = actors[actorSeed % actors.length];
        bytes memory payload = abi.encodePacked(payloadSeed, scheme);
        bool expectedFromEOA = !isSmartAccount[actor];

        vm.roll(currentBlock);
        vm.warp(currentTimestamp);

        if (isSmartAccount[actor]) {
            InvariantSmartAccount(actor).registerOnRegistry(REGISTRY, scheme, payload);
        } else {
            vm.prank(actor, actor);
            REGISTRY.register(scheme, payload);
        }

        _expectedDirect[actor].push(
            IPQRegistry.Registration({
                blockNumber: currentBlock,
                timestamp: currentTimestamp,
                isRevocation: false,
                fromEOA: expectedFromEOA,
                scheme: scheme,
                payload: payload
            })
        );
    }

    function revoke(uint256 actorSeed) external {
        address actor = actors[actorSeed % actors.length];
        uint256 len = _expectedDirect[actor].length;
        bool hasActive = len > 0 && !_expectedDirect[actor][len - 1].isRevocation;
        bool expectedFromEOA = !isSmartAccount[actor];

        vm.roll(currentBlock);
        vm.warp(currentTimestamp);

        if (!hasActive) {
            vm.expectRevert(IPQRegistry.NoActiveRegistration.selector);
            if (isSmartAccount[actor]) {
                InvariantSmartAccount(actor).revokeOnRegistry(REGISTRY);
            } else {
                vm.prank(actor, actor);
                REGISTRY.revoke();
            }
            return;
        }

        if (isSmartAccount[actor]) {
            InvariantSmartAccount(actor).revokeOnRegistry(REGISTRY);
        } else {
            vm.prank(actor, actor);
            REGISTRY.revoke();
        }

        _expectedDirect[actor].push(
            IPQRegistry.Registration({
                blockNumber: currentBlock,
                timestamp: currentTimestamp,
                isRevocation: true,
                fromEOA: expectedFromEOA,
                scheme: bytes32(0),
                payload: ""
            })
        );
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function expectedDirectCount(address actor) external view returns (uint256) {
        return _expectedDirect[actor].length;
    }

    function expectedDirectAt(address actor, uint256 index) external view returns (IPQRegistry.Registration memory) {
        return _expectedDirect[actor][index];
    }
}

contract PQRegistryInvariantTest is StdInvariant, Test {
    PQRegistry public registry;
    PQRegistryHandler public handler;

    function setUp() public {
        registry = new PQRegistry();
        handler = new PQRegistryHandler(registry);
        targetContract(address(handler));
    }

    function _assertCutoffMatchesOracle(address actor, uint256 expectedLen, uint64 cutoff) internal view {
        bool hasEntry = false;
        uint256 lastIdx = 0;
        for (uint256 i = 0; i < expectedLen; ++i) {
            if (handler.expectedDirectAt(actor, i).blockNumber <= cutoff) {
                hasEntry = true;
                lastIdx = i;
            }
        }

        (bool active, IPQRegistry.Registration memory actual) = registry.getRegistrationAtBlock(actor, cutoff);
        if (hasEntry) {
            IPQRegistry.Registration memory expected = handler.expectedDirectAt(actor, lastIdx);
            assertEq(active, !expected.isRevocation);
            assertEq(actual.blockNumber, expected.blockNumber);
            assertEq(actual.timestamp, expected.timestamp);
            assertEq(actual.scheme, expected.scheme);
            assertEq(actual.isRevocation, expected.isRevocation);
            assertEq(actual.fromEOA, expected.fromEOA);
            assertEq(actual.payload, expected.payload);
        } else {
            assertFalse(active);
            assertEq(actual.blockNumber, 0);
            assertEq(actual.payload.length, 0);
            assertFalse(actual.isRevocation);
        }
    }

    /// @notice Verifies `PQRegistry` history is strictly append-only, monotonic, and cutoff lookups match oracle across history.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 32
    function invariant_DirectRegistrationsAppendOnlyAndMonotonic() public view {
        uint256 numActors = handler.actorCount();
        uint64 headBlock = handler.currentBlock();

        for (uint256 a = 0; a < numActors; ++a) {
            address actor = handler.actors(a);
            uint256 expectedLen = handler.expectedDirectCount(actor);
            assertEq(registry.registrationCount(actor), expectedLen);

            uint64 prevBlock = 0;
            for (uint256 i = 0; i < expectedLen; ++i) {
                IPQRegistry.Registration memory actual = registry.getRegistration(actor, i);
                IPQRegistry.Registration memory expected = handler.expectedDirectAt(actor, i);

                assertEq(actual.blockNumber, expected.blockNumber);
                assertEq(actual.timestamp, expected.timestamp);
                assertEq(actual.scheme, expected.scheme);
                assertEq(actual.isRevocation, expected.isRevocation);
                assertEq(actual.fromEOA, expected.fromEOA);
                assertEq(actual.payload, expected.payload);
                assertGe(actual.blockNumber, prevBlock);
                prevBlock = actual.blockNumber;

                // Exercise binary search at every historical boundary
                if (expected.blockNumber > 0) {
                    _assertCutoffMatchesOracle(actor, expectedLen, expected.blockNumber - 1);
                }
                _assertCutoffMatchesOracle(actor, expectedLen, expected.blockNumber);
            }

            _assertCutoffMatchesOracle(actor, expectedLen, 0);
            _assertCutoffMatchesOracle(actor, expectedLen, headBlock);

            // Future cutoff block must revert
            try registry.getRegistrationAtBlock(actor, headBlock + 1) returns (bool, IPQRegistry.Registration memory) {
                assertTrue(false, "expected FutureCutoffBlock revert");
            } catch (bytes memory reason) {
                assertEq(
                    reason, abi.encodeWithSelector(IPQRegistry.FutureCutoffBlock.selector, headBlock + 1, block.number)
                );
            }
        }
    }
}
