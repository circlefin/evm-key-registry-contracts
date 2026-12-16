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
import {DeploymentConfig, DeploymentConstants, Environment} from "../../scripts/DeploymentConstants.sol";
import {PQRegistry} from "../../src/PQRegistry.sol";
import {PQSignatureLog} from "../../src/PQSignatureLog.sol";
import {MockDeploymentFactory} from "../mocks/MockDeploymentFactory.sol";

/// @notice Locks the pinned deployment constants to the build. Run in CI, this is the rebuild check: a pinned build
/// fails here as soon as the current build no longer reproduces it.
contract DeploymentConstantsTest is Test {
    function test_configsCarryThePins() public pure {
        for (uint256 e = 0; e < 2; ++e) {
            Environment env = Environment(e);
            bool testnet = env == Environment.Testnet;
            _checkConfig(
                DeploymentConstants.pqRegistry(env),
                "PQRegistry",
                env,
                DeploymentConstants.PQ_REGISTRY_SALT,
                type(PQRegistry).creationCode,
                DeploymentConstants.PQ_REGISTRY_CREATION_CODE_HASH,
                type(PQRegistry).runtimeCode,
                testnet ? DeploymentConstants.PQ_REGISTRY_TESTNET : DeploymentConstants.PQ_REGISTRY_MAINNET
            );
            _checkConfig(
                DeploymentConstants.pqSignatureLog(env),
                "PQSignatureLog",
                env,
                DeploymentConstants.PQ_SIGNATURE_LOG_SALT,
                type(PQSignatureLog).creationCode,
                DeploymentConstants.PQ_SIGNATURE_LOG_CREATION_CODE_HASH,
                type(PQSignatureLog).runtimeCode,
                testnet ? DeploymentConstants.PQ_SIGNATURE_LOG_TESTNET : DeploymentConstants.PQ_SIGNATURE_LOG_MAINNET
            );
        }
    }

    /// @dev The environments' addresses differ only because their factories do.
    function test_environmentsUseDifferentFactories() public pure {
        assertTrue(address(DeploymentConstants.DEPLOYMENT_FACTORY_TESTNET) != address(0), "testnet factory");
        assertTrue(address(DeploymentConstants.DEPLOYMENT_FACTORY_MAINNET) != address(0), "mainnet factory");
        assertTrue(
            address(DeploymentConstants.DEPLOYMENT_FACTORY_TESTNET)
                != address(DeploymentConstants.DEPLOYMENT_FACTORY_MAINNET),
            "same factory"
        );
    }

    /// @dev Contracts share a factory, so a shared salt would make one contract's address depend on another's build.
    function test_saltsAreDistinct() public pure {
        DeploymentConfig[] memory cfgs = _configs(Environment.Testnet);
        for (uint256 i = 0; i < cfgs.length; ++i) {
            for (uint256 j = i + 1; j < cfgs.length; ++j) {
                assertTrue(cfgs[i].salt != cfgs[j].salt, string.concat(cfgs[i].name, " and ", cfgs[j].name));
            }
        }
    }

    /// @dev The contracts are immutable and take no constructor arguments, so both environments deploy the same builds
    /// under the same salts.
    function test_bothEnvironmentsPinTheSameBuilds() public pure {
        DeploymentConfig[] memory testnet = _configs(Environment.Testnet);
        DeploymentConfig[] memory mainnet = _configs(Environment.Mainnet);
        assertEq(testnet.length, mainnet.length, "contract count");
        for (uint256 i = 0; i < testnet.length; ++i) {
            assertEq(testnet[i].name, mainnet[i].name, "order");
            assertEq(testnet[i].salt, mainnet[i].salt, testnet[i].name);
            assertEq(testnet[i].expectedCreationCodeHash, mainnet[i].expectedCreationCodeHash, testnet[i].name);
        }
    }

    /// @dev A contract's addresses depend on its build, so an unpinned build leaves them unset.
    function test_unpinnedBuildsLeaveTheirAddressesUnset() public pure {
        for (uint256 e = 0; e < 2; ++e) {
            DeploymentConfig[] memory cfgs = _configs(Environment(e));
            for (uint256 i = 0; i < cfgs.length; ++i) {
                if (cfgs[i].expectedCreationCodeHash != bytes32(0)) continue;
                assertEq(
                    cfgs[i].expectedAddress, address(0), string.concat(cfgs[i].name, " address set while unpinned")
                );
            }
        }
    }

    /// @dev A pinned build must reproduce from the current build, and its address must be where its factory deploys
    /// that build (checked offline, with the mock at the factory's address).
    function test_pinnedBuildsMatchTheCurrentBuild() public {
        // `forge coverage` builds without the optimizer, so its bytecode can never reproduce a pin.
        vm.skip(vm.isContext(VmSafe.ForgeContext.Coverage), "coverage bytecode cannot reproduce a pin");

        bool checked;
        for (uint256 e = 0; e < 2; ++e) {
            Environment env = Environment(e);
            vm.etch(address(DeploymentConstants.factory(env)), address(new MockDeploymentFactory(address(0))).code);
            DeploymentConfig[] memory cfgs = _configs(env);
            for (uint256 i = 0; i < cfgs.length; ++i) {
                DeploymentConfig memory cfg = cfgs[i];
                if (cfg.expectedCreationCodeHash == bytes32(0)) continue;
                checked = true;
                assertEq(
                    cfg.expectedCreationCodeHash,
                    keccak256(cfg.creationCode),
                    string.concat("build does not reproduce the pinned ", cfg.name, " creation-code hash")
                );
                assertEq(
                    cfg.factory.getCreate2Address(cfg.salt, cfg.creationCode),
                    cfg.expectedAddress,
                    string.concat(
                        "regenerate the ", DeploymentConstants.environmentName(env), " ", cfg.name, " address"
                    )
                );
            }
        }
        vm.skip(!checked, "no build is pinned");
    }

    function _checkConfig(
        DeploymentConfig memory cfg,
        string memory name,
        Environment env,
        bytes32 salt,
        bytes memory creationCode,
        bytes32 creationCodeHash,
        bytes memory runtimeCode,
        address expectedAddress
    ) internal pure {
        assertEq(cfg.name, name, "name");
        assertEq(uint8(cfg.env), uint8(env), name);
        assertEq(address(cfg.factory), address(DeploymentConstants.factory(env)), name);
        assertEq(cfg.salt, salt, name);
        assertEq(cfg.creationCode, creationCode, name);
        assertEq(cfg.expectedCreationCodeHash, creationCodeHash, name);
        assertEq(cfg.expectedRuntimeCodeHash, keccak256(runtimeCode), name);
        assertEq(cfg.expectedAddress, expectedAddress, name);
    }

    /// @dev Every contract `Deploy` and `Verify` handle.
    function _configs(Environment env) internal pure returns (DeploymentConfig[] memory cfgs) {
        cfgs = new DeploymentConfig[](2);
        cfgs[0] = DeploymentConstants.pqRegistry(env);
        cfgs[1] = DeploymentConstants.pqSignatureLog(env);
    }
}
