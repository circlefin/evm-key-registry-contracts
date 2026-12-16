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
import {VmSafe} from "forge-std/Vm.sol";
import {Deploy} from "../../scripts/Deploy.s.sol";
import {
    DeploymentConfig,
    DeploymentConstants,
    Environment,
    SpecifyEntryPoint
} from "../../scripts/DeploymentConstants.sol";
import {IDeploymentFactory} from "../../scripts/interfaces/IDeploymentFactory.sol";
import {PQRegistry} from "../../src/PQRegistry.sol";
import {PQSignatureLog} from "../../src/PQSignatureLog.sol";
import {MockDeploymentFactory} from "../mocks/MockDeploymentFactory.sol";

/// @notice Exercises `Deploy` end to end against a mock CREATE2 factory, including every check that must stop a run
/// before anything is sent.
contract DeployTest is Test {
    /// @dev Init code that deploys the 10-byte runtime `PUSH1 0x2a PUSH1 0 MSTORE PUSH1 0x20 PUSH1 0 RETURN`.
    bytes internal constant _FOREIGN_CODE = hex"600a600c600039600a6000f3602a60005260206000f3";

    Deploy internal _script;
    MockDeploymentFactory internal _factory;
    address internal _deployer = makeAddr("create2Deployer");

    function setUp() public {
        _script = new Deploy();
        _factory = new MockDeploymentFactory(_deployer);
    }

    // ---- happy path ----

    function test_deploysEachContractAtItsPinnedAddress() public {
        DeploymentConfig[] memory cfgs = _configs();
        for (uint256 i = 0; i < cfgs.length; ++i) {
            address deployed = _script.deploy(cfgs[i]);
            assertEq(deployed, cfgs[i].expectedAddress, cfgs[i].name);
            assertEq(deployed.codehash, cfgs[i].expectedRuntimeCodeHash, cfgs[i].name);
        }
    }

    function test_rerunVerifiesWithoutRedeploying() public {
        DeploymentConfig memory cfg = _registryConfig();
        _script.deploy(cfg);

        // A second deployCreate2 of the same code and salt would revert, so success means nothing was sent.
        assertEq(_script.deploy(cfg), cfg.expectedAddress);
    }

    /// @dev The deployment is sent by whoever the factory authorizes at the time, so rotating it needs no script change.
    function test_sendsFromTheFactorysCurrentDeployer() public {
        DeploymentConfig memory cfg = _registryConfig();
        _factory.setCreate2Deployer(makeAddr("rotatedDeployer"));

        assertEq(_script.deploy(cfg), cfg.expectedAddress);
    }

    // ---- entry points ----

    function test_runRevertsWithoutAnEntryPoint() public {
        vm.expectRevert(SpecifyEntryPoint.selector);
        _script.run();
    }

    /// @dev Neither pinned factory exists on the test chain, so every entry point stops at the first check.
    function test_entryPointsFailClosedWhereTheirFactoryIsAbsent() public {
        _expectFactoryHasNoCode(_script.deployPQRegistryTestnet, Environment.Testnet);
        _expectFactoryHasNoCode(_script.deployPQRegistryMainnet, Environment.Mainnet);
        _expectFactoryHasNoCode(_script.deployPQSignatureLogTestnet, Environment.Testnet);
        _expectFactoryHasNoCode(_script.deployPQSignatureLogMainnet, Environment.Mainnet);
    }

    /// @dev Until a contract's audited build is pinned, its entry points must refuse to deploy and report the hash to
    /// pin. Pinned builds are checked against the current build by `DeploymentConstantsTest` instead.
    function test_entryPointsRefuseToDeployUntilPinned() public {
        _etchMockFactoryAt(address(DeploymentConstants.DEPLOYMENT_FACTORY_TESTNET), _deployer);
        _etchMockFactoryAt(address(DeploymentConstants.DEPLOYMENT_FACTORY_MAINNET), _deployer);

        uint256 checked;
        checked += _checkRefusesUntilPinned(
            _script.deployPQRegistryTestnet, DeploymentConstants.pqRegistry(Environment.Testnet)
        );
        checked += _checkRefusesUntilPinned(
            _script.deployPQRegistryMainnet, DeploymentConstants.pqRegistry(Environment.Mainnet)
        );
        checked += _checkRefusesUntilPinned(
            _script.deployPQSignatureLogTestnet, DeploymentConstants.pqSignatureLog(Environment.Testnet)
        );
        checked += _checkRefusesUntilPinned(
            _script.deployPQSignatureLogMainnet, DeploymentConstants.pqSignatureLog(Environment.Mainnet)
        );
        vm.skip(checked == 0, "every build is pinned");
    }

    /// @dev Once a contract's build is pinned, its entry points deploy it at the pinned address (offline, with the mock
    /// at each factory's address), and a rerun sends nothing.
    function test_entryPointsDeployAtThePinnedAddressOncePinned() public {
        // `forge coverage` builds without the optimizer, so its bytecode can never reproduce a pin.
        vm.skip(vm.isContext(VmSafe.ForgeContext.Coverage), "coverage bytecode cannot reproduce a pin");
        _etchMockFactoryAt(address(DeploymentConstants.DEPLOYMENT_FACTORY_TESTNET), _deployer);
        _etchMockFactoryAt(address(DeploymentConstants.DEPLOYMENT_FACTORY_MAINNET), _deployer);

        uint256 checked;
        checked += _checkDeploysOncePinned(
            _script.deployPQRegistryTestnet, DeploymentConstants.pqRegistry(Environment.Testnet)
        );
        checked += _checkDeploysOncePinned(
            _script.deployPQRegistryMainnet, DeploymentConstants.pqRegistry(Environment.Mainnet)
        );
        checked += _checkDeploysOncePinned(
            _script.deployPQSignatureLogTestnet, DeploymentConstants.pqSignatureLog(Environment.Testnet)
        );
        checked += _checkDeploysOncePinned(
            _script.deployPQSignatureLogMainnet, DeploymentConstants.pqSignatureLog(Environment.Mainnet)
        );
        vm.skip(checked == 0, "no build is pinned");
    }

    // ---- checks before anything is sent ----

    function test_revertsWhenTheFactoryHasNoCode() public {
        DeploymentConfig memory cfg = _registryConfig();
        cfg.factory = IDeploymentFactory(makeAddr("noFactory"));
        vm.expectRevert(abi.encodeWithSelector(Deploy.DeploymentFactoryHasNoCode.selector, cfg.factory));
        _script.deploy(cfg);
    }

    function test_revertsWhenTheCreationCodeIsNotThePinnedBuild() public {
        DeploymentConfig memory cfg = _registryConfig();
        bytes32 actual = keccak256(cfg.creationCode);
        cfg.expectedCreationCodeHash = keccak256("another build");
        vm.expectRevert(
            abi.encodeWithSelector(Deploy.CreationCodeHashMismatch.selector, cfg.expectedCreationCodeHash, actual)
        );
        _script.deploy(cfg);
    }

    function test_revertsWhenTheAddressIsNotThePinnedOne() public {
        DeploymentConfig memory cfg = _registryConfig();
        address predicted = cfg.expectedAddress;
        cfg.expectedAddress = makeAddr("wrongAddress");
        vm.expectRevert(
            abi.encodeWithSelector(Deploy.PredictedAddressMismatch.selector, cfg.expectedAddress, predicted)
        );
        _script.deploy(cfg);
    }

    /// @dev A dry run must not simulate the deployment from `address(0)`.
    function test_revertsWhenTheFactoryHasNoCreate2Deployer() public {
        DeploymentConfig memory cfg = _registryConfig();
        _factory.setCreate2Deployer(address(0));
        vm.expectRevert(abi.encodeWithSelector(Deploy.NoCreate2Deployer.selector, cfg.factory));
        _script.deploy(cfg);
    }

    // ---- verification of what is onchain ----

    /// @dev Other code under the same salt lands at another address, because a CREATE2 address commits to the code;
    /// the pinned address stays free for the pinned build.
    function test_otherCodeUnderTheSameSaltLandsElsewhere() public {
        DeploymentConfig memory cfg = _registryConfig();
        vm.prank(_deployer);
        address other = _factory.deployCreate2(cfg.salt, _FOREIGN_CODE);
        assertTrue(other != cfg.expectedAddress, "other code took the pinned address");
        assertEq(_script.deploy(cfg), cfg.expectedAddress);
    }

    /// @dev Code that reached the pinned address some other way is not adopted.
    function test_revertsOnForeignCodeAtThePinnedAddress() public {
        DeploymentConfig memory cfg = _registryConfig();
        vm.etch(cfg.expectedAddress, hex"602a60005260206000f3");
        vm.expectRevert(
            abi.encodeWithSelector(
                Deploy.RuntimeCodeMismatch.selector, cfg.expectedRuntimeCodeHash, cfg.expectedAddress.codehash
            )
        );
        _script.deploy(cfg);
    }

    /// @dev Creation code that deploys something other than the expected runtime must fail, even on first deploy.
    function test_revertsWhenTheDeployedCodeIsNotTheExpectedRuntime() public {
        DeploymentConfig memory cfg = _registryConfig();
        cfg.creationCode = _FOREIGN_CODE;
        cfg.expectedCreationCodeHash = keccak256(_FOREIGN_CODE);
        cfg.expectedAddress = _factory.getCreate2Address(cfg.salt, _FOREIGN_CODE);
        vm.expectRevert(
            abi.encodeWithSelector(
                Deploy.RuntimeCodeMismatch.selector, cfg.expectedRuntimeCodeHash, keccak256(hex"602a60005260206000f3")
            )
        );
        _script.deploy(cfg);
    }

    // ---- helpers ----

    /// @dev Complete configs for the mock factory, one per contract, with every pin derived rather than hardcoded.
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

    function _expectFactoryHasNoCode(function() external returns (address) entryPoint, Environment env) internal {
        vm.expectRevert(
            abi.encodeWithSelector(Deploy.DeploymentFactoryHasNoCode.selector, DeploymentConstants.factory(env))
        );
        entryPoint();
    }

    /// @dev Returns 1 if `cfg` is unpinned and `entryPoint` refused to deploy it, 0 if `cfg` is pinned.
    function _checkRefusesUntilPinned(function() external returns (address) entryPoint, DeploymentConfig memory cfg)
        internal
        returns (uint256)
    {
        if (cfg.expectedCreationCodeHash != bytes32(0)) return 0;
        vm.expectRevert(
            abi.encodeWithSelector(Deploy.CreationCodeHashMismatch.selector, bytes32(0), keccak256(cfg.creationCode))
        );
        entryPoint();
        return 1;
    }

    /// @dev Returns 1 if `cfg` is pinned and `entryPoint` deployed it at the pinned address, 0 if `cfg` is unpinned.
    function _checkDeploysOncePinned(function() external returns (address) entryPoint, DeploymentConfig memory cfg)
        internal
        returns (uint256)
    {
        if (cfg.expectedCreationCodeHash == bytes32(0)) return 0;
        assertEq(entryPoint(), cfg.expectedAddress, cfg.name);
        assertEq(cfg.expectedAddress.codehash, cfg.expectedRuntimeCodeHash, cfg.name);
        assertEq(entryPoint(), cfg.expectedAddress, string.concat(cfg.name, " rerun"));
        return 1;
    }

    function _etchMockFactoryAt(address target, address deployer) internal {
        MockDeploymentFactory template = new MockDeploymentFactory(address(0));
        vm.etch(target, address(template).code);
        MockDeploymentFactory(target).setCreate2Deployer(deployer);
    }
}
