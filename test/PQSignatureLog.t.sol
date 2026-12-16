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
import {Vm} from "forge-std/Vm.sol";
import {PQSignatureLog} from "../src/PQSignatureLog.sol";
import {IPQSignatureLog} from "../src/interfaces/IPQSignatureLog.sol";

contract PQSignatureLogTest is Test {
    PQSignatureLog public signatureLog;

    address internal _relayer = makeAddr("relayer");
    address internal _attacker = makeAddr("attacker");

    uint256 internal constant _EIP7825_TX_GAS_CAP = 16_777_216;
    uint256 internal constant _TX_BASE_GAS = 21_000;
    uint256 internal constant _ARBITRUM_TX_MAX_DATA_SIZE = 95_000;

    function setUp() public {
        signatureLog = new PQSignatureLog();
        vm.roll(12_500_000);
        vm.warp(1_796_400_000);
    }

    // =========================================================================
    // Constants
    // =========================================================================

    function test_Constants() public view {
        assertEq(signatureLog.MAX_COMBINED_BYTES(), 65_536);
        assertEq(IPQSignatureLog(address(signatureLog)).MAX_COMBINED_BYTES(), 65_536);
    }

    // =========================================================================
    // registerWithSignature(bytes calldata signature, bytes calldata payload)
    // =========================================================================

    function test_RegisterWithSignature_StoresCommitmentAndEmitsFullBytes() public {
        bytes memory sig = hex"11223344556677889900aabbccddeeff";
        bytes memory payload = hex"0102030405060708090a0b0c";

        vm.expectEmit(true, true, true, true, address(signatureLog));
        emit IPQSignatureLog.SignedRegistered(0, _relayer, keccak256(sig), keccak256(payload), sig, payload);

        vm.prank(_relayer);
        signatureLog.registerWithSignature(sig, payload);

        assertEq(signatureLog.signedRegistrationCount(), 1);
        IPQSignatureLog.SignedRegistration memory rec = signatureLog.getSignedRegistration(0);
        assertEq(rec.blockNumber, uint64(block.number));
        assertEq(rec.timestamp, uint64(block.timestamp));
        assertEq(rec.signatureHash, keccak256(sig));
        assertEq(rec.payloadHash, keccak256(payload));
    }

    function test_RegisterWithSignature_AllowsDuplicateSubmissionsFromDifferentSubmitters() public {
        bytes memory sig = hex"11223344556677889900aabbccddeeff";
        bytes memory payload = hex"0102030405060708090a0b0c";
        bytes32 expectedSigHash = keccak256(sig);
        bytes32 expectedPayloadHash = keccak256(payload);

        vm.expectEmit(true, true, true, true, address(signatureLog));
        emit IPQSignatureLog.SignedRegistered(0, _relayer, expectedSigHash, expectedPayloadHash, sig, payload);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(sig, payload);

        vm.roll(block.number + 1);
        vm.warp(block.timestamp + 12);

        vm.expectEmit(true, true, true, true, address(signatureLog));
        emit IPQSignatureLog.SignedRegistered(1, _attacker, expectedSigHash, expectedPayloadHash, sig, payload);
        vm.prank(_attacker);
        signatureLog.registerWithSignature(sig, payload);

        assertEq(signatureLog.signedRegistrationCount(), 2);
        IPQSignatureLog.SignedRegistration memory first = signatureLog.getSignedRegistration(0);
        IPQSignatureLog.SignedRegistration memory second = signatureLog.getSignedRegistration(1);
        assertEq(first.signatureHash, expectedSigHash);
        assertEq(first.payloadHash, expectedPayloadHash);
        assertEq(second.signatureHash, expectedSigHash);
        assertEq(second.payloadHash, expectedPayloadHash);
        assertEq(second.blockNumber, first.blockNumber + 1);
        assertEq(second.timestamp, first.timestamp + 12);
    }

    // Mock payload layout and raw-digest signing for testing onchain commitments and events only.
    // DO NOT USE THIS SIGNING FORMAT IN PRODUCTION CODE.
    function test_RegisterWithSignature_OfflineECDSARelayAndRecoveryVerification() public {
        (address coldWallet, uint256 coldWalletPk) = makeAddrAndKey("coldWallet");

        vm.recordLogs();
        {
            bytes memory pqKey = new bytes(1952); // ML-DSA-65 pubkey
            pqKey[0] = 0xde;
            pqKey[1951] = 0xad;

            bytes memory payload = abi.encode(
                "PQSignatureLog:v1", "eip155:1", coldWallet, uint16(1), bytes32(uint256(1)), uint256(1), pqKey
            );
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(coldWalletPk, keccak256(payload));
            bytes memory sig = abi.encodePacked(r, s, v);

            vm.prank(_relayer);
            signatureLog.registerWithSignature(sig, payload);
        }

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);

        (address emittedSubmitter, bytes memory emittedSig, bytes memory emittedPayload) =
            abi.decode(logs[0].data, (address, bytes, bytes));
        bytes32 emittedPayloadHash = logs[0].topics[3];

        IPQSignatureLog.SignedRegistration memory stored = signatureLog.getSignedRegistration(0);
        assertEq(emittedSubmitter, _relayer);
        assertEq(stored.signatureHash, keccak256(emittedSig));
        assertEq(stored.payloadHash, emittedPayloadHash);
        assertEq(stored.payloadHash, keccak256(emittedPayload));

        assertEq(_recoverEcdsa(keccak256(emittedPayload), emittedSig), coldWallet);
    }

    // Mock payload layout and raw-digest signing for testing onchain commitments and events only.
    // DO NOT USE THIS SIGNING FORMAT IN PRODUCTION CODE.
    function test_RegisterWithSignature_UnusedColdWalletCommitAndRevealFlow() public {
        (address unusedWallet, uint256 unusedPk) = makeAddrAndKey("unusedColdWallet");

        bytes memory payload = abi.encode(
            "PQSignatureLog:v1", "eip155:1", unusedWallet, uint16(99), bytes32(uint256(1)), uint256(1), hex"01020304"
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(unusedPk, keccak256(payload));
        bytes memory rawSig = abi.encodePacked(r, s, v);
        bytes memory sigCommitment = abi.encodePacked(keccak256(rawSig));

        vm.recordLogs();
        vm.prank(_relayer);
        signatureLog.registerWithSignature(sigCommitment, payload);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);

        (, bytes memory emittedSigCommitment, bytes memory emittedPayload) =
            abi.decode(logs[0].data, (address, bytes, bytes));

        IPQSignatureLog.SignedRegistration memory stored = signatureLog.getSignedRegistration(0);
        assertEq(stored.signatureHash, keccak256(emittedSigCommitment));
        assertEq(stored.payloadHash, keccak256(emittedPayload));
        assertEq(emittedSigCommitment, abi.encodePacked(keccak256(rawSig)));
        assertEq(_recoverEcdsa(keccak256(emittedPayload), rawSig), unusedWallet);
    }

    function test_RegisterWithSignature_MaxBytesBoundarySucceeds() public {
        // Non-zero bytes maximize calldata cost; pricing calldata at the EIP-7623 floor makes the total an upper
        // bound on tx gas.
        uint256 maxBytes = signatureLog.MAX_COMBINED_BYTES();
        bytes memory maxSig = _nonZeroBytes(maxBytes / 2);
        bytes memory maxPayload = _nonZeroBytes(maxBytes - maxBytes / 2);

        vm.prank(_relayer);
        signatureLog.registerWithSignature(maxSig, maxPayload);
        uint256 executionGas = vm.lastCallGas().gasTotalUsed;

        bytes memory callData = abi.encodeCall(IPQSignatureLog.registerWithSignature, (maxSig, maxPayload));
        uint256 txGasUpperBound = executionGas + _TX_BASE_GAS + _calldataFloorGas(callData);
        assertLe(txGasUpperBound, _EIP7825_TX_GAS_CAP);
        assertLe(callData.length, _ARBITRUM_TX_MAX_DATA_SIZE);

        IPQSignatureLog.SignedRegistration memory rec = signatureLog.getSignedRegistration(0);
        assertEq(rec.signatureHash, keccak256(maxSig));
        assertEq(rec.payloadHash, keccak256(maxPayload));
    }

    function test_RegisterWithSignature_MaxBytesBoundaryLopsidedSucceeds() public {
        uint256 maxBytes = signatureLog.MAX_COMBINED_BYTES();

        vm.startPrank(_relayer);
        signatureLog.registerWithSignature(new bytes(maxBytes - 1), hex"01");
        signatureLog.registerWithSignature(hex"01", new bytes(maxBytes - 1));
        vm.stopPrank();

        assertEq(signatureLog.signedRegistrationCount(), 2);
    }

    function test_RegisterWithSignature_RevertsAboveCombinedMaxBytes() public {
        uint256 maxBytes = signatureLog.MAX_COMBINED_BYTES();

        vm.startPrank(_relayer);
        vm.expectRevert(abi.encodeWithSelector(IPQSignatureLog.CombinedLengthTooLarge.selector, maxBytes + 1, maxBytes));
        signatureLog.registerWithSignature(new bytes(maxBytes), hex"01");

        vm.expectRevert(abi.encodeWithSelector(IPQSignatureLog.CombinedLengthTooLarge.selector, maxBytes + 1, maxBytes));
        signatureLog.registerWithSignature(hex"01", new bytes(maxBytes));

        vm.expectRevert(abi.encodeWithSelector(IPQSignatureLog.CombinedLengthTooLarge.selector, maxBytes + 1, maxBytes));
        signatureLog.registerWithSignature(new bytes(maxBytes / 2 + 1), new bytes(maxBytes - maxBytes / 2));
        vm.stopPrank();
    }

    function test_RegisterWithSignature_RevertsOnEmptySignature() public {
        vm.prank(_relayer);
        vm.expectRevert(IPQSignatureLog.EmptySignature.selector);
        signatureLog.registerWithSignature("", hex"01");
    }

    function test_RegisterWithSignature_RevertsOnEmptyPayload() public {
        vm.prank(_relayer);
        vm.expectRevert(IPQSignatureLog.EmptyPayload.selector);
        signatureLog.registerWithSignature(hex"01", "");
    }

    function test_RegisterWithSignature_RevertsEmptySignatureFirstWhenBothEmpty() public {
        vm.prank(_relayer);
        vm.expectRevert(IPQSignatureLog.EmptySignature.selector);
        signatureLog.registerWithSignature("", "");
    }

    function test_RegisterWithSignature_RevertsOnBlockNumberOverflow() public {
        uint256 overflowBlock = uint256(type(uint64).max) + 1;
        vm.roll(overflowBlock);

        vm.prank(_relayer);
        vm.expectRevert(abi.encodeWithSelector(IPQSignatureLog.BlockNumberOverflow.selector, overflowBlock));
        signatureLog.registerWithSignature(hex"01", hex"02");
    }

    function test_RegisterWithSignature_RevertsOnTimestampOverflow() public {
        uint256 overflowTs = uint256(type(uint64).max) + 1;
        vm.warp(overflowTs);

        vm.prank(_relayer);
        vm.expectRevert(abi.encodeWithSelector(IPQSignatureLog.TimestampOverflow.selector, overflowTs));
        signatureLog.registerWithSignature(hex"01", hex"02");
    }

    function test_RegisterWithSignature_AtMaxUint64BlockAndTimestamp() public {
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"01", hex"02");

        vm.roll(type(uint64).max);
        vm.warp(type(uint64).max);

        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"03", hex"04");

        IPQSignatureLog.SignedRegistration memory rec = signatureLog.getSignedRegistration(1);
        assertEq(rec.blockNumber, type(uint64).max);
        assertEq(rec.timestamp, type(uint64).max);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(type(uint64).max - 1), 1);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(type(uint64).max), 2);
    }

    function test_RegisterWithSignature_AtBlockZero() public {
        vm.roll(0);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"01", hex"02");

        assertEq(signatureLog.getSignedRegistration(0).blockNumber, 0);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(0), 1);

        vm.roll(1);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"03", hex"04");

        assertEq(signatureLog.getSignedRegistrationCountAtBlock(0), 1);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(1), 2);
    }

    function test_GetSignedRegistration_RevertsOutOfBounds() public {
        vm.expectRevert(stdError.indexOOBError);
        signatureLog.getSignedRegistration(0);
    }

    // =========================================================================
    // Storage Layout & Event Indices
    // =========================================================================

    function test_Storage_SignedRegistrationLayout() public {
        uint64 firstBlock = 0x0102030405060708;
        uint64 firstTs = 0x1112131415161718;
        vm.roll(firstBlock);
        vm.warp(firstTs);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"aa", hex"bb");

        uint64 secondBlock = 0x0102030405060799;
        uint64 secondTs = 0x1112131415161799;
        vm.roll(secondBlock);
        vm.warp(secondTs);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"cc", hex"dd");

        // _signedRegistrations is the sole storage variable (slot 0); each SignedRegistration occupies 3 slots.
        assertEq(uint256(vm.load(address(signatureLog), bytes32(uint256(0)))), 2);
        uint256 baseElemSlot = uint256(keccak256(abi.encode(uint256(0))));

        assertEq(
            uint256(vm.load(address(signatureLog), bytes32(baseElemSlot))),
            uint256(firstBlock) | (uint256(firstTs) << 64)
        );
        assertEq(vm.load(address(signatureLog), bytes32(baseElemSlot + 1)), keccak256(hex"aa"));
        assertEq(vm.load(address(signatureLog), bytes32(baseElemSlot + 2)), keccak256(hex"bb"));

        assertEq(
            uint256(vm.load(address(signatureLog), bytes32(baseElemSlot + 3))),
            uint256(secondBlock) | (uint256(secondTs) << 64)
        );
        assertEq(vm.load(address(signatureLog), bytes32(baseElemSlot + 4)), keccak256(hex"cc"));
        assertEq(vm.load(address(signatureLog), bytes32(baseElemSlot + 5)), keccak256(hex"dd"));
    }

    function test_Events_EmittedAtIndexGreaterThanOne() public {
        vm.startPrank(_relayer);
        signatureLog.registerWithSignature(hex"01", hex"aa");
        signatureLog.registerWithSignature(hex"02", hex"bb");
        vm.stopPrank();

        vm.roll(block.number + 1);
        bytes memory sig = hex"03";
        bytes memory payload = hex"cc";
        vm.expectEmit(true, true, true, true, address(signatureLog));
        emit IPQSignatureLog.SignedRegistered(2, _attacker, keccak256(sig), keccak256(payload), sig, payload);
        vm.prank(_attacker);
        signatureLog.registerWithSignature(sig, payload);

        assertEq(signatureLog.getSignedRegistration(2).payloadHash, keccak256(payload));
    }

    // =========================================================================
    // Cutoff Queries & Prefix Extraction
    // =========================================================================

    function test_GetSignedRegistrationCountAtBlock_EdgeCasesAndPostCutoffPrefix() public {
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(uint64(block.number)), 0);

        // Two entries at block 12,500,000
        vm.roll(12_500_000);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"01", hex"aa");
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"02", hex"bb");

        // One entry at block 15,000,000
        vm.roll(15_000_000);
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"03", hex"cc");

        // Two post-cutoff entries at block 18,000,500
        vm.roll(18_000_500);
        vm.prank(_attacker);
        signatureLog.registerWithSignature(hex"04", hex"dd");
        vm.prank(_attacker);
        signatureLog.registerWithSignature(hex"05", hex"ee");

        assertEq(signatureLog.getSignedRegistrationCountAtBlock(0), 0);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(12_499_999), 0);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(12_500_000), 2);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(14_999_999), 2);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(15_000_000), 3);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(18_000_000), 3);
        assertEq(signatureLog.getSignedRegistrationCountAtBlock(18_000_500), 5);
    }

    function test_GetSignedRegistrationCountAtBlock_RevertsOnFutureCutoffBlock() public {
        // Reverts even when the log is empty
        vm.expectRevert(
            abi.encodeWithSelector(IPQSignatureLog.FutureCutoffBlock.selector, uint64(block.number + 1), block.number)
        );
        signatureLog.getSignedRegistrationCountAtBlock(uint64(block.number + 1));

        vm.expectRevert(
            abi.encodeWithSelector(IPQSignatureLog.FutureCutoffBlock.selector, type(uint64).max, block.number)
        );
        signatureLog.getSignedRegistrationCountAtBlock(type(uint64).max);

        // Reverts for a populated log as well, while cutoff == block.number succeeds
        vm.prank(_relayer);
        signatureLog.registerWithSignature(hex"01", hex"aa");

        assertEq(signatureLog.getSignedRegistrationCountAtBlock(uint64(block.number)), 1);

        vm.expectRevert(
            abi.encodeWithSelector(IPQSignatureLog.FutureCutoffBlock.selector, uint64(block.number + 1), block.number)
        );
        signatureLog.getSignedRegistrationCountAtBlock(uint64(block.number + 1));
    }

    function test_GetSignedRegistrationCountAtBlock_EvenAndOddArrayLengths() public {
        // Test distinct block numbers across lengths 1..6 (odd and even)
        for (uint64 len = 1; len <= 6; ++len) {
            PQSignatureLog log = new PQSignatureLog();
            uint64 baseBlock = 1_000;

            vm.startPrank(_relayer);
            for (uint64 i = 0; i < len; ++i) {
                vm.roll(baseBlock + i * 10);
                log.registerWithSignature(abi.encode(uint256(i)), abi.encode(uint256(i) + 100));
            }
            vm.stopPrank();

            vm.roll(baseBlock + (len - 1) * 10 + 5);

            assertEq(log.getSignedRegistrationCountAtBlock(baseBlock - 1), 0);

            for (uint64 i = 0; i < len; ++i) {
                uint64 exactBlock = baseBlock + i * 10;
                assertEq(log.getSignedRegistrationCountAtBlock(exactBlock), uint256(i) + 1);
                assertEq(log.getSignedRegistrationCountAtBlock(exactBlock + 5), uint256(i) + 1);
            }
        }

        // Test duplicate block runs across even/odd lengths: [2000, 2000, 2010, 2010, 2010, 2020]
        uint64[6] memory dupBlocks = [uint64(2000), 2000, 2010, 2010, 2010, 2020];
        for (uint256 len = 1; len <= 6; ++len) {
            PQSignatureLog log = new PQSignatureLog();

            vm.startPrank(_relayer);
            for (uint256 i = 0; i < len; ++i) {
                vm.roll(dupBlocks[i]);
                log.registerWithSignature(abi.encode(i), abi.encode(i + 100));
            }
            vm.stopPrank();

            uint64 maxBlock = dupBlocks[len - 1] + 5;
            vm.roll(maxBlock);
            for (uint64 cutoff = 1999; cutoff <= maxBlock; ++cutoff) {
                uint256 expectedCount = 0;
                for (uint256 i = 0; i < len; ++i) {
                    if (dupBlocks[i] <= cutoff) {
                        ++expectedCount;
                    }
                }
                assertEq(log.getSignedRegistrationCountAtBlock(cutoff), expectedCount);
            }
        }
    }

    function test_GetSignedRegistrationCountAtBlock_LargeArrays() public {
        uint256[4] memory lengths = [uint256(64), 65, 128, 129];
        uint64 baseBlock = 1_000;

        for (uint256 l = 0; l < lengths.length; ++l) {
            uint256 len = lengths[l];
            PQSignatureLog log = new PQSignatureLog();

            // Pairs of entries share a block so the search must land past same-block runs.
            uint64[] memory blocks = new uint64[](len);
            vm.startPrank(_relayer);
            for (uint256 i = 0; i < len; ++i) {
                blocks[i] = uint64(baseBlock + (i / 2) * 3);
                vm.roll(blocks[i]);
                log.registerWithSignature(abi.encode(i), abi.encode(i + 100));
            }
            vm.stopPrank();

            uint64 lastBlock = blocks[len - 1];
            vm.roll(lastBlock + 1);

            for (uint64 cutoff = baseBlock - 1; cutoff <= lastBlock + 1; ++cutoff) {
                uint256 expectedCount = 0;
                for (uint256 i = 0; i < len; ++i) {
                    if (blocks[i] <= cutoff) {
                        ++expectedCount;
                    }
                }
                assertEq(log.getSignedRegistrationCountAtBlock(cutoff), expectedCount);
            }
        }
    }

    // =========================================================================
    // Fuzz Tests
    // =========================================================================

    function testFuzz_RegisterWithSignature(
        address submitter,
        uint64 blockNum,
        uint64 ts,
        bytes calldata sig,
        bytes calldata payload
    ) public {
        vm.assume(sig.length > 0 && sig.length <= 2048);
        vm.assume(payload.length > 0 && payload.length <= 2048);
        vm.roll(blockNum);
        vm.warp(ts);

        uint256 prevCount = signatureLog.signedRegistrationCount();

        vm.expectEmit(true, true, true, true, address(signatureLog));
        emit IPQSignatureLog.SignedRegistered(prevCount, submitter, keccak256(sig), keccak256(payload), sig, payload);

        vm.prank(submitter);
        signatureLog.registerWithSignature(sig, payload);

        assertEq(signatureLog.signedRegistrationCount(), prevCount + 1);
        IPQSignatureLog.SignedRegistration memory rec = signatureLog.getSignedRegistration(prevCount);
        assertEq(rec.blockNumber, blockNum);
        assertEq(rec.timestamp, ts);
        assertEq(rec.signatureHash, keccak256(sig));
        assertEq(rec.payloadHash, keccak256(payload));
    }

    function testFuzz_RegisterWithSignature_RevertsAboveCombinedMaxBytes(uint16 sigRaw, uint16 extraRaw) public {
        uint256 maxBytes = signatureLog.MAX_COMBINED_BYTES();
        uint256 sigLength = bound(sigRaw, 1, maxBytes);
        uint256 extra = bound(extraRaw, 1, 2048);
        uint256 payloadLength = maxBytes - sigLength + extra;

        vm.prank(_relayer);
        vm.expectRevert(
            abi.encodeWithSelector(IPQSignatureLog.CombinedLengthTooLarge.selector, maxBytes + extra, maxBytes)
        );
        signatureLog.registerWithSignature(new bytes(sigLength), new bytes(payloadLength));
    }

    function testFuzz_GetSignedRegistrationCountAtBlock_MatchesLinearScan(
        uint8[12] memory deltas,
        uint8 countRaw,
        uint64 cutoff
    ) public {
        uint16 n = uint16(countRaw % 13);
        uint64 currentBlock = 100;

        uint64[] memory blocks = new uint64[](n);
        for (uint16 i = 0; i < n; ++i) {
            currentBlock += deltas[i] % 5;
            blocks[i] = currentBlock;
            vm.roll(currentBlock);
            vm.prank(_relayer);
            signatureLog.registerWithSignature(abi.encode(uint256(i)), abi.encode(uint256(i) + 100));
        }

        uint64 headBlock = currentBlock + 5;
        vm.roll(headBlock);
        uint64 queryCutoff = uint64(bound(cutoff, 95, headBlock));

        uint256 expectedCount = 0;
        for (uint16 i = 0; i < n; ++i) {
            if (blocks[i] <= queryCutoff) {
                ++expectedCount;
            }
        }

        uint256 actualCount = signatureLog.getSignedRegistrationCountAtBlock(queryCutoff);
        assertEq(actualCount, expectedCount);

        vm.expectRevert(abi.encodeWithSelector(IPQSignatureLog.FutureCutoffBlock.selector, headBlock + 1, headBlock));
        signatureLog.getSignedRegistrationCountAtBlock(headBlock + 1);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    function _recoverEcdsa(bytes32 digest, bytes memory sig) internal pure returns (address) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        return ecrecover(digest, v, r, s);
    }

    function _nonZeroBytes(uint256 length) internal pure returns (bytes memory data) {
        data = new bytes(length);
        for (uint256 i = 0; i < length; ++i) {
            data[i] = bytes1(uint8(i % 255) + 1);
        }
    }

    function _calldataFloorGas(bytes memory data) internal pure returns (uint256 gas) {
        for (uint256 i = 0; i < data.length; ++i) {
            gas += data[i] == 0 ? 10 : 40;
        }
    }
}
