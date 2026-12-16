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
import {
    DeploymentConfig,
    DeploymentConstants,
    Environment,
    SpecifyEntryPoint
} from "../../scripts/DeploymentConstants.sol";
import {Verify} from "../../scripts/Verify.s.sol";
import {IDeploymentFactory} from "../../scripts/interfaces/IDeploymentFactory.sol";
import {PQRegistry} from "../../src/PQRegistry.sol";
import {PQSignatureLog} from "../../src/PQSignatureLog.sol";
import {MockDeploymentFactory} from "../mocks/MockDeploymentFactory.sol";

/// @notice Exercises `Verify` against a mock CREATE2 factory.
contract VerifyTest is Test {
    Verify internal _verifier;
    MockDeploymentFactory internal _factory;
    address internal _deployer = makeAddr("create2Deployer");

    function setUp() public {
        _verifier = new Verify();
        _factory = new MockDeploymentFactory(_deployer);
    }

    function test_verifiesEachDeployedContract() public {
        DeploymentConfig[] memory cfgs = _configs();
        for (uint256 i = 0; i < cfgs.length; ++i) {
            _deploy(cfgs[i]);
            assertEq(uint8(_verifier.verify(cfgs[i])), uint8(Verify.Status.Verified), cfgs[i].name);
        }
    }

    function test_reportsAnUndeployedContract() public view {
        assertEq(uint8(_verifier.verify(_registryConfig())), uint8(Verify.Status.NotDeployed));
    }

    /// @dev Code that reached the pinned address some other way is not verified.
    function test_revertsOnForeignCodeAtThePinnedAddress() public {
        DeploymentConfig memory cfg = _registryConfig();
        vm.etch(cfg.expectedAddress, hex"602a60005260206000f3");
        vm.expectRevert(
            abi.encodeWithSelector(
                Verify.RuntimeCodeMismatch.selector,
                cfg.expectedAddress,
                cfg.expectedRuntimeCodeHash,
                cfg.expectedAddress.codehash
            )
        );
        _verifier.verify(cfg);
    }

    function test_revertsWhenTheBuildIsNotPinned() public {
        DeploymentConfig memory cfg = _registryConfig();
        cfg.expectedCreationCodeHash = bytes32(0);
        vm.expectRevert(Verify.BuildNotPinned.selector);
        _verifier.verify(cfg);
    }

    /// @dev Even with a consistent address for the altered build, a stale pin must not verify.
    function test_revertsWhenTheBuildDoesNotReproduceThePin() public {
        DeploymentConfig memory cfg = _registryConfig();
        cfg.expectedCreationCodeHash = keccak256("another build");
        _deploy(cfg);
        vm.expectRevert(
            abi.encodeWithSelector(
                Verify.BuildDoesNotReproducePin.selector, cfg.expectedCreationCodeHash, keccak256(cfg.creationCode)
            )
        );
        _verifier.verify(cfg);
    }

    function test_revertsWhenTheFactoryHasNoCode() public {
        DeploymentConfig memory cfg = _registryConfig();
        cfg.factory = IDeploymentFactory(makeAddr("noFactory"));
        vm.expectRevert(abi.encodeWithSelector(Verify.DeploymentFactoryHasNoCode.selector, cfg.factory));
        _verifier.verify(cfg);
    }

    function test_revertsWhenTheFactoryPredictsAnotherAddress() public {
        DeploymentConfig memory cfg = _registryConfig();
        address predicted = cfg.expectedAddress;
        cfg.expectedAddress = makeAddr("wrongAddress");
        vm.expectRevert(
            abi.encodeWithSelector(Verify.PredictedAddressMismatch.selector, cfg.expectedAddress, predicted)
        );
        _verifier.verify(cfg);
    }

    function test_runRevertsWithoutAnEntryPoint() public {
        vm.expectRevert(SpecifyEntryPoint.selector);
        _verifier.run();
    }

    /// @dev Pinned builds are checked against the current build by `DeploymentConstantsTest` instead.
    function test_entryPointsAreRefusedUntilPinned() public {
        uint256 checked;
        checked += _checkRefusedUntilPinned(
            _verifier.verifyPQRegistryTestnet, DeploymentConstants.pqRegistry(Environment.Testnet)
        );
        checked += _checkRefusedUntilPinned(
            _verifier.verifyPQRegistryMainnet, DeploymentConstants.pqRegistry(Environment.Mainnet)
        );
        checked += _checkRefusedUntilPinned(
            _verifier.verifyPQSignatureLogTestnet, DeploymentConstants.pqSignatureLog(Environment.Testnet)
        );
        checked += _checkRefusedUntilPinned(
            _verifier.verifyPQSignatureLogMainnet, DeploymentConstants.pqSignatureLog(Environment.Mainnet)
        );
        vm.skip(checked == 0, "every build is pinned");
    }

    /// @dev Returns 1 if `cfg` is unpinned and `entryPoint` refused to verify it, 0 if `cfg` is pinned.
    function _checkRefusedUntilPinned(
        function() external view returns (Verify.Status) entryPoint,
        DeploymentConfig memory cfg
    ) internal returns (uint256) {
        if (cfg.expectedCreationCodeHash != bytes32(0)) return 0;
        vm.expectRevert(Verify.BuildNotPinned.selector);
        entryPoint();
        return 1;
    }

    function _configs() internal view returns (DeploymentConfig[] memory cfgs) {
        cfgs = new DeploymentConfig[](2);
        cfgs[0] = _registryConfig();
        cfgs[1] = _config("PQSignatureLog", type(PQSignatureLog).creationCode, type(PQSignatureLog).runtimeCode);
    }

    function _registryConfig() internal view returns (DeploymentConfig memory) {
        return _config("PQRegistry", type(PQRegistry).creationCode, type(PQRegistry).runtimeCode);
    }

    function _config(string memory name, bytes memory creationCode, bytes memory runtimeCode)
        internal
        view
        returns (DeploymentConfig memory cfg)
    {
        cfg.name = name;
        cfg.factory = _factory;
        cfg.salt = keccak256(abi.encodePacked("test.", name));
        cfg.creationCode = creationCode;
        cfg.expectedCreationCodeHash = keccak256(creationCode);
        cfg.expectedRuntimeCodeHash = keccak256(runtimeCode);
        cfg.expectedAddress = _factory.getCreate2Address(cfg.salt, creationCode);
    }

    function _deploy(DeploymentConfig memory cfg) internal {
        vm.prank(_deployer);
        _factory.deployCreate2(cfg.salt, cfg.creationCode);
    }
}
