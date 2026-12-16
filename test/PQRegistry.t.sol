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
import {stdError} from "forge-std/StdError.sol";
import {PQRegistry} from "../src/PQRegistry.sol";
import {IPQRegistry} from "../src/interfaces/IPQRegistry.sol";

/// @notice Minimal mock smart contract account (Safe / ERC-4337 / DAO stand-in) to verify signer-agnostic calls.
contract MockSmartAccount {
    function registerOnRegistry(IPQRegistry registry, bytes32 scheme, bytes calldata payload) external {
        registry.register(scheme, payload);
    }

    function revokeOnRegistry(IPQRegistry registry) external {
        registry.revoke();
    }
}

/// @notice Contract that calls `register` inside its constructor when `code.length == 0` yet `tx.origin != msg.sender`.
contract ConstructorRegistrar {
    constructor(IPQRegistry registry, bytes32 scheme, bytes memory payload) {
        registry.register(scheme, payload);
    }
}

/// @notice Contract that calls both `register` and `revoke` inside its constructor.
contract ConstructorRegistrarAndRevoker {
    constructor(IPQRegistry registry, bytes32 scheme, bytes memory payload) {
        registry.register(scheme, payload);
        registry.revoke();
    }
}

contract PQRegistryTest is Test {
    PQRegistry public registry;
    MockSmartAccount public smartAccount;

    address internal _alice = makeAddr("alice");
    address internal _bob = makeAddr("bob");

    bytes32 internal constant _SCHEME_1 = bytes32(uint256(1));
    bytes32 internal constant _SCHEME_2 = bytes32(uint256(2));
    bytes32 internal constant _SCHEME_3 = bytes32(uint256(3));
    bytes32 internal constant _SCHEME_4 = bytes32(uint256(4));
    bytes32 internal constant _SCHEME_5 = bytes32(uint256(5));
    bytes32 internal constant _SCHEME_CUSTOM = keccak256("custom-org:ml-dsa-65:sha2");
    uint256 internal constant _EIP7825_TX_GAS_CAP = 16_777_216;
    uint256 internal constant _TX_BASE_GAS = 21_000;

    function setUp() public {
        registry = new PQRegistry();
        smartAccount = new MockSmartAccount();
        vm.roll(12_400_000);
        vm.warp(1_796_400_000);
    }

    // =========================================================================
    // Constants
    // =========================================================================

    function test_Constants() public view {
        IPQRegistry iface = IPQRegistry(address(registry));
        assertEq(registry.SCHEME_UNSPECIFIED(), bytes32(0));
        assertEq(registry.MAX_BYTES(), 8_192);
        assertEq(iface.SCHEME_UNSPECIFIED(), bytes32(0));
        assertEq(iface.MAX_BYTES(), 8_192);
    }

    // =========================================================================
    // register(bytes32 scheme, bytes calldata payload)
    // =========================================================================

    function test_Register_DirectEOA_SetsFromEOATrue() public {
        bytes memory payload = hex"aabbccdd11223344556677889900aabbccdd11223344556677889900aabbccdd";
        bytes32 scheme = _SCHEME_1;

        vm.expectEmit(true, true, true, true, address(registry));
        emit IPQRegistry.Registered(_alice, 0, scheme, true, keccak256(payload), payload);

        vm.prank(_alice, _alice);
        registry.register(scheme, payload);

        assertEq(registry.registrationCount(_alice), 1);

        IPQRegistry.Registration memory rec = registry.getRegistration(_alice, 0);
        assertEq(rec.blockNumber, uint64(block.number));
        assertEq(rec.timestamp, uint64(block.timestamp));
        assertEq(rec.scheme, scheme);
        assertFalse(rec.isRevocation);
        assertTrue(rec.fromEOA);
        assertEq(rec.payload, payload);
    }

    function test_Register_SCA_SetsFromEOAFalse() public {
        bytes memory payload = hex"0102030405060708";
        bytes32 scheme = bytes32(0);

        vm.expectEmit(true, true, true, true, address(registry));
        emit IPQRegistry.Registered(address(smartAccount), 0, scheme, false, keccak256(payload), payload);

        smartAccount.registerOnRegistry(registry, scheme, payload);

        assertEq(registry.registrationCount(address(smartAccount)), 1);
        IPQRegistry.Registration memory rec = registry.getRegistration(address(smartAccount), 0);
        assertEq(rec.scheme, bytes32(0));
        assertFalse(rec.isRevocation);
        assertFalse(rec.fromEOA);
        assertEq(rec.payload, payload);
        assertEq(rec.blockNumber, uint64(block.number));
        assertEq(rec.timestamp, uint64(block.timestamp));
    }

    function test_Register_ConstructorCaller_SetsFromEOAFalse() public {
        bytes memory payload = hex"1234";
        ConstructorRegistrar created = new ConstructorRegistrar(registry, _SCHEME_3, payload);

        IPQRegistry.Registration memory rec = registry.getRegistration(address(created), 0);
        assertFalse(rec.fromEOA);
        assertFalse(rec.isRevocation);
        assertEq(rec.scheme, _SCHEME_3);
        assertEq(rec.payload, payload);
    }

    function test_Register_EIP7702DelegatedEOA_SetsFromEOAFalse() public {
        // Simulate an EIP-7702 delegation designator (0xef0100 || 20-byte delegate address)
        bytes memory designator = abi.encodePacked(hex"ef0100", address(smartAccount));
        vm.etch(_alice, designator);

        vm.prank(_alice, _alice);
        registry.register(_SCHEME_2, hex"dddd");

        IPQRegistry.Registration memory rec = registry.getRegistration(_alice, 0);
        assertFalse(rec.fromEOA);
        assertFalse(rec.isRevocation);
        assertEq(rec.scheme, _SCHEME_2);
        assertEq(rec.payload, hex"dddd");
    }

    function test_Register_RevertsOnReservedLowAddressSenders() public {
        address[3] memory reserved = [address(0), address(0xaa), address(0xFFFF)];
        for (uint256 i = 0; i < reserved.length; ++i) {
            vm.prank(reserved[i], reserved[i]);
            vm.expectRevert(IPQRegistry.InvalidSender.selector);
            registry.register(_SCHEME_1, hex"01");
        }
    }

    function test_Register_SucceedsAtFirstNonReservedAddress() public {
        address firstValid = address(0x10000);
        vm.prank(firstValid, firstValid);
        registry.register(_SCHEME_1, hex"01");

        assertEq(registry.registrationCount(firstValid), 1);
        assertTrue(registry.getRegistration(firstValid, 0).fromEOA);
    }

    function test_Register_AllowsMultipleRotationsAndSameBlockEntries() public {
        bytes memory p0 = hex"01";
        bytes memory p1 = hex"0202";
        bytes memory p2 = hex"030303";

        vm.startPrank(_alice, _alice);
        registry.register(bytes32(0), p0);
        // Same block rotation
        registry.register(_SCHEME_1, p1);
        // Later block rotation using custom keccak256 scheme namespace
        vm.roll(12_400_500);
        vm.warp(1_796_406_000);
        registry.register(_SCHEME_CUSTOM, p2);
        vm.stopPrank();

        assertEq(registry.registrationCount(_alice), 3);

        IPQRegistry.Registration memory r0 = registry.getRegistration(_alice, 0);
        IPQRegistry.Registration memory r1 = registry.getRegistration(_alice, 1);
        IPQRegistry.Registration memory r2 = registry.getRegistration(_alice, 2);

        assertEq(r0.blockNumber, 12_400_000);
        assertEq(r0.scheme, bytes32(0));
        assertEq(r0.payload, p0);
        assertTrue(r0.fromEOA);
        assertFalse(r0.isRevocation);

        assertEq(r1.blockNumber, 12_400_000);
        assertEq(r1.scheme, _SCHEME_1);
        assertEq(r1.payload, p1);

        assertEq(r2.blockNumber, 12_400_500);
        assertEq(r2.timestamp, 1_796_406_000);
        assertEq(r2.scheme, _SCHEME_CUSTOM);
        assertEq(r2.payload, p2);
    }

    function test_Register_ReRegistrationSameScheme() public {
        bytes memory keyV1 = hex"11111111";
        bytes memory keyV2 = hex"22222222";

        vm.startPrank(_alice, _alice);
        registry.register(_SCHEME_1, keyV1);
        vm.roll(12_400_500);
        vm.warp(1_796_406_000);
        registry.register(_SCHEME_1, keyV2);
        vm.stopPrank();

        assertEq(registry.registrationCount(_alice), 2);

        (bool activePre, IPQRegistry.Registration memory recPre) = registry.getRegistrationAtBlock(_alice, 12_400_000);
        assertTrue(activePre);
        assertEq(recPre.scheme, _SCHEME_1);
        assertEq(recPre.payload, keyV1);

        (bool activePost, IPQRegistry.Registration memory recPost) = registry.getRegistrationAtBlock(_alice, 12_400_500);
        assertTrue(activePost);
        assertEq(recPost.scheme, _SCHEME_1);
        assertEq(recPost.payload, keyV2);
    }

    function test_Register_SharedPayloadAcrossAccountsAllowed() public {
        bytes memory sharedPqKey = new bytes(2592); // ML-DSA-87 key size
        sharedPqKey[0] = 0x42;
        sharedPqKey[2591] = 0x99;

        vm.prank(_alice, _alice);
        registry.register(_SCHEME_2, sharedPqKey);

        vm.prank(_bob, _bob);
        registry.register(_SCHEME_2, sharedPqKey);

        assertEq(registry.getRegistration(_alice, 0).payload, sharedPqKey);
        assertEq(registry.getRegistration(_bob, 0).payload, sharedPqKey);
    }

    function test_Register_MaxBytesBoundarySucceeds() public {
        // Non-zero bytes force the worst-case SSTORE on every slot; pricing calldata at the EIP-7623 floor
        // makes the total an upper bound on tx gas.
        uint256 maxBytes = registry.MAX_BYTES();
        bytes memory maxPayload = new bytes(maxBytes);
        for (uint256 i = 0; i < maxBytes; ++i) {
            maxPayload[i] = bytes1(uint8(i % 255) + 1);
        }

        vm.prank(_alice, _alice);
        registry.register(_SCHEME_4, maxPayload);
        uint256 executionGas = vm.lastCallGas().gasTotalUsed;

        bytes memory callData = abi.encodeCall(IPQRegistry.register, (_SCHEME_4, maxPayload));
        uint256 txGasUpperBound = executionGas + _TX_BASE_GAS + _calldataFloorGas(callData);
        assertLe(txGasUpperBound, _EIP7825_TX_GAS_CAP);

        IPQRegistry.Registration memory rec = registry.getRegistration(_alice, 0);
        assertEq(rec.payload.length, maxBytes);
        assertEq(keccak256(rec.payload), keccak256(maxPayload));
    }

    function test_Register_RevertsAboveMaxBytes() public {
        uint256 maxBytes = registry.MAX_BYTES();
        bytes memory oversized = new bytes(maxBytes + 1);

        vm.prank(_alice, _alice);
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.PayloadTooLarge.selector, maxBytes + 1, maxBytes));
        registry.register(_SCHEME_1, oversized);
    }

    function test_Register_RevertsOnEmptyPayload() public {
        vm.prank(_alice, _alice);
        vm.expectRevert(IPQRegistry.EmptyPayload.selector);
        registry.register(bytes32(0), "");
    }

    function test_Register_RevertsOnBlockNumberOverflow() public {
        uint256 overflowBlock = uint256(type(uint64).max) + 1;
        vm.roll(overflowBlock);

        vm.prank(_alice, _alice);
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.BlockNumberOverflow.selector, overflowBlock));
        registry.register(_SCHEME_1, hex"01");
    }

    function test_Register_RevertsOnTimestampOverflow() public {
        uint256 overflowTs = uint256(type(uint64).max) + 1;
        vm.warp(overflowTs);

        vm.prank(_alice, _alice);
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.TimestampOverflow.selector, overflowTs));
        registry.register(_SCHEME_1, hex"01");
    }

    function test_GetRegistration_RevertsOutOfBounds() public {
        vm.expectRevert(stdError.indexOOBError);
        registry.getRegistration(_alice, 0);
    }

    // =========================================================================
    // Storage Packing & Event Indices
    // =========================================================================

    function test_Storage_Slot0Packing() public {
        uint64 regBlock = 0x0102030405060708;
        uint64 regTs = 0x1112131415161718;
        vm.roll(regBlock);
        vm.warp(regTs);

        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"aabb");

        // Upgrade Alice to EIP-7702 and revoke so fromEOA == false, isRevocation == true
        uint64 revBlock = 0x0102030405060799;
        uint64 revTs = 0x1112131415161799;
        vm.roll(revBlock);
        vm.warp(revTs);
        vm.etch(_alice, abi.encodePacked(hex"ef0100", address(smartAccount)));

        vm.prank(_alice, _alice);
        registry.revoke();

        // _registrations is the sole storage variable (slot 0); each Registration occupies 3 slots.
        bytes32 arraySlot = keccak256(abi.encode(_alice, uint256(0)));
        uint256 baseElemSlot = uint256(keccak256(abi.encode(arraySlot)));

        uint256 rawSlot0Reg = uint256(vm.load(address(registry), bytes32(baseElemSlot)));
        uint256 expectedSlot0Reg =
            uint256(regBlock) | (uint256(regTs) << 64) | (uint256(0) << 128) | (uint256(1) << 136);
        assertEq(rawSlot0Reg, expectedSlot0Reg);
        assertEq(vm.load(address(registry), bytes32(baseElemSlot + 1)), _SCHEME_1);

        uint256 revElemSlot = baseElemSlot + 3;
        uint256 rawSlot0Rev = uint256(vm.load(address(registry), bytes32(revElemSlot)));
        uint256 expectedSlot0Rev =
            uint256(revBlock) | (uint256(revTs) << 64) | (uint256(1) << 128) | (uint256(0) << 136);
        assertEq(rawSlot0Rev, expectedSlot0Rev);
        assertEq(vm.load(address(registry), bytes32(revElemSlot + 1)), bytes32(0));
        assertEq(vm.load(address(registry), bytes32(revElemSlot + 2)), bytes32(0));
    }

    function test_Events_EmittedAtIndexGreaterThanOne() public {
        vm.startPrank(_alice, _alice);
        registry.register(_SCHEME_1, hex"aaaa");
        vm.roll(12_500_000);
        vm.warp(1_796_500_000);
        registry.revoke();

        vm.roll(12_600_000);
        vm.warp(1_796_600_000);
        bytes memory p2 = hex"bbbb";
        vm.expectEmit(true, true, true, true, address(registry));
        emit IPQRegistry.Registered(_alice, 2, _SCHEME_2, true, keccak256(p2), p2);
        registry.register(_SCHEME_2, p2);

        vm.roll(12_700_000);
        vm.warp(1_796_700_000);
        vm.expectEmit(true, false, false, true, address(registry));
        emit IPQRegistry.Revoked(_alice, 3, true);
        registry.revoke();
        vm.stopPrank();
    }

    // =========================================================================
    // revoke()
    // =========================================================================

    function test_Revoke_RevertsOnReservedLowAddressSenders() public {
        address[3] memory reserved = [address(0), address(0xaa), address(0xFFFF)];
        for (uint256 i = 0; i < reserved.length; ++i) {
            vm.prank(reserved[i], reserved[i]);
            vm.expectRevert(IPQRegistry.InvalidSender.selector);
            registry.revoke();
        }
    }

    function test_Revoke_RevertsWhenNeverRegistered() public {
        vm.prank(_alice, _alice);
        vm.expectRevert(IPQRegistry.NoActiveRegistration.selector);
        registry.revoke();
    }

    function test_Revoke_AppendsTombstoneWithoutMutatingHistory() public {
        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"aaaa");

        vm.roll(12_500_000);
        vm.warp(1_796_500_000);

        vm.expectEmit(true, false, false, true, address(registry));
        emit IPQRegistry.Revoked(_alice, 1, true);

        vm.prank(_alice, _alice);
        registry.revoke();

        assertEq(registry.registrationCount(_alice), 2);

        // Prior entry untouched
        IPQRegistry.Registration memory r0 = registry.getRegistration(_alice, 0);
        assertEq(r0.blockNumber, 12_400_000);
        assertEq(r0.scheme, _SCHEME_1);
        assertFalse(r0.isRevocation);
        assertTrue(r0.fromEOA);
        assertEq(r0.payload, hex"aaaa");

        // Tombstone appended
        IPQRegistry.Registration memory r1 = registry.getRegistration(_alice, 1);
        assertEq(r1.blockNumber, 12_500_000);
        assertEq(r1.timestamp, 1_796_500_000);
        assertEq(r1.scheme, bytes32(0));
        assertTrue(r1.isRevocation);
        assertTrue(r1.fromEOA);
        assertEq(r1.payload.length, 0);
    }

    function test_Revoke_RevertsWhenAlreadyRevoked() public {
        vm.startPrank(_alice, _alice);
        registry.register(_SCHEME_1, hex"aaaa");
        registry.revoke();

        vm.expectRevert(IPQRegistry.NoActiveRegistration.selector);
        registry.revoke();
        vm.stopPrank();
    }

    function test_Revoke_AllowsReRegistrationAndSecondRevoke() public {
        vm.startPrank(_alice, _alice);
        registry.register(_SCHEME_1, hex"aaaa");
        vm.roll(12_500_000);
        registry.revoke();
        vm.roll(12_600_000);
        registry.register(_SCHEME_2, hex"bbbb");
        vm.roll(12_700_000);
        registry.revoke();
        vm.stopPrank();

        assertEq(registry.registrationCount(_alice), 4);
        assertFalse(registry.getRegistration(_alice, 0).isRevocation);
        assertTrue(registry.getRegistration(_alice, 1).isRevocation);
        assertFalse(registry.getRegistration(_alice, 2).isRevocation);
        assertTrue(registry.getRegistration(_alice, 3).isRevocation);
    }

    function test_Revoke_SCA_SetsFromEOAFalse() public {
        smartAccount.registerOnRegistry(registry, _SCHEME_1, hex"abcd");

        vm.expectEmit(true, false, false, true, address(registry));
        emit IPQRegistry.Revoked(address(smartAccount), 1, false);

        smartAccount.revokeOnRegistry(registry);

        IPQRegistry.Registration memory rec = registry.getRegistration(address(smartAccount), 1);
        assertTrue(rec.isRevocation);
        assertFalse(rec.fromEOA);
    }

    function test_Revoke_EIP7702DelegatedEOA_SetsFromEOAFalse() public {
        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"abcd");
        assertTrue(registry.getRegistration(_alice, 0).fromEOA);

        bytes memory designator = abi.encodePacked(hex"ef0100", address(smartAccount));
        vm.etch(_alice, designator);

        vm.prank(_alice, _alice);
        registry.revoke();

        IPQRegistry.Registration memory rec = registry.getRegistration(_alice, 1);
        assertTrue(rec.isRevocation);
        assertFalse(rec.fromEOA);
    }

    function test_Revoke_ConstructorCaller_SetsFromEOAFalse() public {
        ConstructorRegistrarAndRevoker created = new ConstructorRegistrarAndRevoker(registry, _SCHEME_1, hex"ffff");

        assertEq(registry.registrationCount(address(created)), 2);
        IPQRegistry.Registration memory r0 = registry.getRegistration(address(created), 0);
        IPQRegistry.Registration memory r1 = registry.getRegistration(address(created), 1);
        assertFalse(r0.isRevocation);
        assertFalse(r0.fromEOA);
        assertTrue(r1.isRevocation);
        assertFalse(r1.fromEOA);
    }

    function test_Revoke_AtMaxUint64BlockAndTimestamp() public {
        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"01");

        vm.roll(type(uint64).max);
        vm.warp(type(uint64).max);

        vm.prank(_alice, _alice);
        registry.revoke();

        IPQRegistry.Registration memory rec = registry.getRegistration(_alice, 1);
        assertEq(rec.blockNumber, type(uint64).max);
        assertEq(rec.timestamp, type(uint64).max);
        assertTrue(rec.isRevocation);
    }

    function test_Revoke_RevertsOnBlockNumberOverflow() public {
        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"01");

        uint256 overflowBlock = uint256(type(uint64).max) + 1;
        vm.roll(overflowBlock);

        vm.prank(_alice, _alice);
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.BlockNumberOverflow.selector, overflowBlock));
        registry.revoke();
    }

    function test_Revoke_RevertsOnTimestampOverflow() public {
        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"01");

        uint256 overflowTs = uint256(type(uint64).max) + 1;
        vm.warp(overflowTs);

        vm.prank(_alice, _alice);
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.TimestampOverflow.selector, overflowTs));
        registry.revoke();
    }

    // =========================================================================
    // Cutoff Queries & Recovery Scenarios
    // =========================================================================

    function test_GetRegistrationAtBlock_RevertsOnFutureCutoffBlock() public {
        // Reverts even when account has no entries
        vm.expectRevert(
            abi.encodeWithSelector(IPQRegistry.FutureCutoffBlock.selector, uint64(block.number + 1), block.number)
        );
        registry.getRegistrationAtBlock(_alice, uint64(block.number + 1));

        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.FutureCutoffBlock.selector, type(uint64).max, block.number));
        registry.getRegistrationAtBlock(_alice, type(uint64).max);

        // Reverts for populated account as well, while cutoff == block.number succeeds
        vm.prank(_alice, _alice);
        registry.register(_SCHEME_1, hex"aaaa");

        (bool activeNow, IPQRegistry.Registration memory recNow) =
            registry.getRegistrationAtBlock(_alice, uint64(block.number));
        assertTrue(activeNow);
        assertEq(recNow.payload, hex"aaaa");

        vm.expectRevert(
            abi.encodeWithSelector(IPQRegistry.FutureCutoffBlock.selector, uint64(block.number + 1), block.number)
        );
        registry.getRegistrationAtBlock(_alice, uint64(block.number + 1));
    }

    function test_GetRegistrationAtBlock_EvenAndOddArrayLengths() public {
        // Test distinct block numbers across lengths 1..6 (odd and even)
        for (uint64 len = 1; len <= 6; ++len) {
            address account = makeAddr(string.concat("distinct-", vm.toString(len)));
            uint64 baseBlock = 1_000;

            vm.startPrank(account, account);
            for (uint64 i = 0; i < len; ++i) {
                vm.roll(baseBlock + i * 10);
                registry.register(bytes32(uint256(i) + 1), abi.encode(uint256(i)));
            }
            vm.stopPrank();

            uint64 headBlock = baseBlock + (len - 1) * 10 + 5;
            vm.roll(headBlock);

            // Before first entry
            (bool activeBefore, IPQRegistry.Registration memory recBefore) =
                registry.getRegistrationAtBlock(account, baseBlock - 1);
            assertFalse(activeBefore);
            assertEq(recBefore.blockNumber, 0);

            // Exact block and gap block after each entry
            for (uint64 i = 0; i < len; ++i) {
                uint64 exactBlock = baseBlock + i * 10;
                (bool activeExact, IPQRegistry.Registration memory recExact) =
                    registry.getRegistrationAtBlock(account, exactBlock);
                assertTrue(activeExact);
                assertEq(recExact.blockNumber, exactBlock);
                assertEq(recExact.payload, abi.encode(uint256(i)));

                (bool activeGap, IPQRegistry.Registration memory recGap) =
                    registry.getRegistrationAtBlock(account, exactBlock + 5);
                assertTrue(activeGap);
                assertEq(recGap.blockNumber, exactBlock);
                assertEq(recGap.payload, abi.encode(uint256(i)));
            }
        }

        // Test duplicate block runs across even/odd lengths: [2000, 2000, 2010, 2010, 2010, 2020]
        uint64[6] memory dupBlocks = [uint64(2000), 2000, 2010, 2010, 2010, 2020];
        for (uint256 len = 1; len <= 6; ++len) {
            address account = makeAddr(string.concat("dup-", vm.toString(len)));
            vm.startPrank(account, account);
            for (uint256 i = 0; i < len; ++i) {
                vm.roll(dupBlocks[i]);
                registry.register(bytes32(i + 1), abi.encode(i));
            }
            vm.stopPrank();

            uint64 headBlock = dupBlocks[len - 1] + 5;
            vm.roll(headBlock);

            for (uint64 cutoff = 1999; cutoff <= headBlock; ++cutoff) {
                bool found = false;
                uint256 lastIdx = 0;
                for (uint256 i = 0; i < len; ++i) {
                    if (dupBlocks[i] <= cutoff) {
                        found = true;
                        lastIdx = i;
                    }
                }
                (bool actualActive, IPQRegistry.Registration memory rec) =
                    registry.getRegistrationAtBlock(account, cutoff);
                assertEq(actualActive, found);
                if (found) {
                    assertEq(rec.blockNumber, dupBlocks[lastIdx]);
                    assertEq(rec.payload, abi.encode(lastIdx));
                }
            }
        }
    }

    function test_GetRegistrationAtBlock_EdgeCasesAndPostCutoffEntries() public {
        // Empty account
        (bool foundEmpty, IPQRegistry.Registration memory recEmpty) =
            registry.getRegistrationAtBlock(_alice, 12_400_000);
        assertFalse(foundEmpty);
        assertEq(recEmpty.blockNumber, 0);
        assertEq(recEmpty.payload.length, 0);

        // Block 12,400,000: Alice registers key v1, then rotates to v2 in the same block
        vm.startPrank(_alice, _alice);
        vm.roll(12_400_000);
        registry.register(_SCHEME_1, hex"aaaa");
        registry.register(_SCHEME_1, hex"bbbb");

        // Block 15,000,000: Alice rotates to v3
        vm.roll(15_000_000);
        registry.register(_SCHEME_2, hex"cccc");

        // Block 18,000,500 (post-cutoff): Attacker compromises Alice's ECDSA key and registers attackerKey
        vm.roll(18_000_500);
        registry.register(_SCHEME_2, hex"eeee");
        vm.stopPrank();

        // Cutoff before first registration
        (bool found0,) = registry.getRegistrationAtBlock(_alice, 0);
        assertFalse(found0);
        (bool foundBefore,) = registry.getRegistrationAtBlock(_alice, 12_399_999);
        assertFalse(foundBefore);

        // Cutoff at block 12,400,000: returns latest entry in that block (v2 = 0xbbbb)
        (bool found1, IPQRegistry.Registration memory rec1) = registry.getRegistrationAtBlock(_alice, 12_400_000);
        assertTrue(found1);
        assertEq(rec1.blockNumber, 12_400_000);
        assertEq(rec1.payload, hex"bbbb");
        assertTrue(rec1.fromEOA);
        assertFalse(rec1.isRevocation);

        // Cutoff between blocks (14,000,000): returns v2
        (bool foundMid, IPQRegistry.Registration memory recMid) = registry.getRegistrationAtBlock(_alice, 14_000_000);
        assertTrue(foundMid);
        assertEq(recMid.payload, hex"bbbb");

        // Cutoff at 18,000,000: excludes the post-cutoff attacker entry, returns v3 (0xcccc)
        (bool foundCutoff, IPQRegistry.Registration memory recCutoff) =
            registry.getRegistrationAtBlock(_alice, 18_000_000);
        assertTrue(foundCutoff);
        assertEq(recCutoff.blockNumber, 15_000_000);
        assertEq(recCutoff.scheme, _SCHEME_2);
        assertEq(recCutoff.payload, hex"cccc");

        // Forensics rolls cutoff back to 14,999,999: deterministically recovers v2 (0xbbbb)
        (bool foundRollback, IPQRegistry.Registration memory recRollback) =
            registry.getRegistrationAtBlock(_alice, 14_999_999);
        assertTrue(foundRollback);
        assertEq(recRollback.blockNumber, 12_400_000);
        assertEq(recRollback.payload, hex"bbbb");

        // Cutoff at current block.number returns latest entry
        (bool foundHead, IPQRegistry.Registration memory recHead) =
            registry.getRegistrationAtBlock(_alice, uint64(block.number));
        assertTrue(foundHead);
        assertEq(recHead.blockNumber, 18_000_500);
        assertEq(recHead.payload, hex"eeee");
    }

    function test_GetRegistrationAtBlock_PostCutoffRevokeDoesNotInvalidatePreCutoff() public {
        vm.startPrank(_alice, _alice);
        vm.roll(12_400_000);
        registry.register(_SCHEME_1, hex"aaaa");

        // Post-cutoff attacker calls revoke()
        vm.roll(18_000_500);
        registry.revoke();
        vm.stopPrank();

        // Pre-cutoff query still recovers block 12,400,000 entry
        (bool foundPre, IPQRegistry.Registration memory recPre) = registry.getRegistrationAtBlock(_alice, 18_000_000);
        assertTrue(foundPre);
        assertEq(recPre.blockNumber, 12_400_000);
        assertEq(recPre.payload, hex"aaaa");

        // Query at or after revocation returns (false, revocationRecord) preserving cutoff metadata
        (bool activePost, IPQRegistry.Registration memory recPost) = registry.getRegistrationAtBlock(_alice, 18_000_500);
        assertFalse(activePost);
        assertEq(recPost.blockNumber, 18_000_500);
        assertEq(recPost.timestamp, uint64(block.timestamp));
        assertEq(recPost.scheme, bytes32(0));
        assertTrue(recPost.isRevocation);
        assertTrue(recPost.fromEOA);
        assertEq(recPost.payload.length, 0);
    }

    function test_GetRegistrationAtBlock_PreCutoffRevokeAndReRegisterWindows() public {
        vm.startPrank(_alice, _alice);
        vm.roll(100);
        registry.register(_SCHEME_1, hex"01");

        // Revoked at block 200
        vm.roll(200);
        registry.revoke();

        // Re-registered at block 300
        vm.roll(300);
        registry.register(_SCHEME_2, hex"02");

        // Same-block register then revoke at block 400
        vm.roll(400);
        registry.register(_SCHEME_3, hex"03");
        registry.revoke();

        // Same-block re-register after revoke at block 500
        vm.roll(500);
        registry.register(_SCHEME_4, hex"04");
        registry.revoke();
        registry.register(_SCHEME_5, hex"05");
        vm.stopPrank();

        (bool f150, IPQRegistry.Registration memory r150) = registry.getRegistrationAtBlock(_alice, 150);
        assertTrue(f150);
        assertEq(r150.payload, hex"01");

        // Revoked window [200, 299] -> (false, revocationRecord)
        (bool f200, IPQRegistry.Registration memory r200) = registry.getRegistrationAtBlock(_alice, 200);
        assertFalse(f200);
        assertEq(r200.blockNumber, 200);
        assertTrue(r200.isRevocation);
        assertTrue(r200.fromEOA);
        assertEq(r200.payload.length, 0);

        (bool f299, IPQRegistry.Registration memory r299) = registry.getRegistrationAtBlock(_alice, 299);
        assertFalse(f299);
        assertEq(r299.blockNumber, 200);
        assertTrue(r299.isRevocation);

        // Active again at [300, 399]
        (bool f350, IPQRegistry.Registration memory r350) = registry.getRegistrationAtBlock(_alice, 350);
        assertTrue(f350);
        assertEq(r350.payload, hex"02");

        // Same-block register -> revoke at 400 -> (false, revocationRecord)
        (bool f400, IPQRegistry.Registration memory r400) = registry.getRegistrationAtBlock(_alice, 400);
        assertFalse(f400);
        assertEq(r400.blockNumber, 400);
        assertTrue(r400.isRevocation);
        assertEq(r400.payload.length, 0);

        // Same-block register -> revoke -> register at 500 -> active 0x05
        (bool f500, IPQRegistry.Registration memory r500) = registry.getRegistrationAtBlock(_alice, 500);
        assertTrue(f500);
        assertEq(r500.scheme, _SCHEME_5);
        assertEq(r500.payload, hex"05");
    }

    // =========================================================================
    // Fuzz Tests
    // =========================================================================

    function testFuzz_Register(
        address caller,
        bool sameOrigin,
        bytes32 scheme,
        bytes calldata payload,
        uint64 blockNum,
        uint64 ts
    ) public {
        vm.assume(uint160(caller) > type(uint16).max);
        vm.assume(payload.length > 0 && payload.length <= 4096);
        vm.roll(blockNum);
        vm.warp(ts);

        uint256 prevCount = registry.registrationCount(caller);
        address origin = sameOrigin ? caller : address(this);
        bool expectedFromEOA = (origin == caller && caller.code.length == 0);

        vm.expectEmit(true, true, true, true, address(registry));
        emit IPQRegistry.Registered(caller, prevCount, scheme, expectedFromEOA, keccak256(payload), payload);

        vm.prank(caller, origin);
        registry.register(scheme, payload);

        assertEq(registry.registrationCount(caller), prevCount + 1);
        IPQRegistry.Registration memory rec = registry.getRegistration(caller, prevCount);
        assertEq(rec.blockNumber, blockNum);
        assertEq(rec.timestamp, ts);
        assertEq(rec.scheme, scheme);
        assertFalse(rec.isRevocation);
        assertEq(rec.fromEOA, expectedFromEOA);
        assertEq(rec.payload, payload);
    }

    function testFuzz_Register_RevertsAboveMaxBytes(uint16 extraRaw) public {
        uint256 maxBytes = registry.MAX_BYTES();
        uint256 extra = bound(extraRaw, 1, 2048);
        bytes memory oversized = new bytes(maxBytes + extra);

        vm.prank(_alice, _alice);
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.PayloadTooLarge.selector, maxBytes + extra, maxBytes));
        registry.register(bytes32(0), oversized);
    }

    function testFuzz_GetRegistrationAtBlock_WithRotationsAndRevocations_MatchesLinearScan(
        uint8[12] memory deltas,
        uint16 revokeMask,
        uint8 countRaw,
        uint64 cutoff
    ) public {
        uint16 n = uint16(countRaw % 13);
        uint64 currentBlock = 100;
        vm.roll(currentBlock);

        uint64[] memory blocks = new uint64[](n);
        bool[] memory isRevocation = new bool[](n);
        bool active = false;

        for (uint16 i = 0; i < n; ++i) {
            currentBlock += deltas[i] % 5;
            blocks[i] = currentBlock;
            vm.roll(currentBlock);
            vm.prank(_alice, _alice);

            bool wantRevoke = ((revokeMask >> i) & 1) == 1;
            if (wantRevoke && active) {
                registry.revoke();
                isRevocation[i] = true;
                active = false;
            } else {
                registry.register(bytes32(uint256(i)), abi.encode(uint256(i)));
                isRevocation[i] = false;
                active = true;
            }
        }

        uint64 queryCutoff = uint64(bound(cutoff, 95, currentBlock));

        bool hasEntry = false;
        uint16 lastIdx = 0;
        for (uint16 i = 0; i < n; ++i) {
            if (blocks[i] <= queryCutoff) {
                hasEntry = true;
                lastIdx = i;
            }
        }

        bool expectedActive = hasEntry && !isRevocation[lastIdx];
        (bool actualActive, IPQRegistry.Registration memory rec) = registry.getRegistrationAtBlock(_alice, queryCutoff);
        assertEq(actualActive, expectedActive);
        if (expectedActive) {
            assertEq(rec.blockNumber, blocks[lastIdx]);
            assertEq(rec.scheme, bytes32(uint256(lastIdx)));
            assertFalse(rec.isRevocation);
            assertTrue(rec.fromEOA);
            assertEq(rec.payload, abi.encode(uint256(lastIdx)));
        } else if (hasEntry) {
            assertEq(rec.blockNumber, blocks[lastIdx]);
            assertEq(rec.scheme, bytes32(0));
            assertTrue(rec.isRevocation);
            assertTrue(rec.fromEOA);
            assertEq(rec.payload.length, 0);
        } else {
            assertEq(rec.blockNumber, 0);
            assertEq(rec.payload.length, 0);
            assertFalse(rec.isRevocation);
        }

        // Future cutoff block reverts
        vm.expectRevert(abi.encodeWithSelector(IPQRegistry.FutureCutoffBlock.selector, currentBlock + 1, currentBlock));
        registry.getRegistrationAtBlock(_alice, currentBlock + 1);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    function _calldataFloorGas(bytes memory data) internal pure returns (uint256 gas) {
        for (uint256 i = 0; i < data.length; ++i) {
            gas += data[i] == 0 ? 10 : 40;
        }
    }
}
