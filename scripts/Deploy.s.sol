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

/* solhint-disable no-console */

// solhint-disable-next-line import-path-check
import {Script, console} from "forge-std/Script.sol";
import {DeploymentConfig, DeploymentConstants, Environment, SpecifyEntryPoint} from "./DeploymentConstants.sol";

/// @title Deploy
/// @notice Deploys each immutable contract in `DeploymentConstants` at its pinned address for an environment, using the
/// permissioned CREATE2 mode of Circle's `DeploymentFactory` (`PQRegistry` on supported EVM chains; `PQSignatureLog` on
/// Arc only).
/// @dev Each entry point deploys one contract in one environment, with one CREATE2 deployment sent by the factory's
/// authorized CREATE2 deployer. Every check runs before anything is sent. The contracts have no proxy, no initializer
/// and no constructor arguments, so each is usable as soon as it lands.
///
/// Usage (the contract and environment are always explicit):
///
///     forge script scripts/Deploy.s.sol --sig 'deployPQRegistryMainnet()' --rpc-url $RPC_URL
///
/// Without `--broadcast` this is a dry run: it simulates the deployment and writes the transaction under `broadcast/`.
/// With `--broadcast`, forge must be given a wallet for the logged CREATE2 deployer. A contract already at its pinned
/// address is verified instead of redeployed, so running it again after the deployment verifies the result onchain and
/// sends nothing.
contract Deploy is Script {
    /// @notice The factory has no code on this chain; usually the wrong environment was declared.
    error DeploymentFactoryHasNoCode(address factory);
    /// @notice The creation code is not the pinned build. `expected` is zero while no build is pinned; `actual` is then
    /// the value to pin.
    error CreationCodeHashMismatch(bytes32 expected, bytes32 actual);
    /// @notice The factory predicts a different address than the pinned one.
    error PredictedAddressMismatch(address expected, address actual);
    /// @notice The factory has no authorized CREATE2 deployer, so no one can send the deployment.
    error NoCreate2Deployer(address factory);
    /// @notice `deployCreate2` returned an address other than the predicted one.
    error DeployedAddressMismatch(address expected, address actual);
    /// @notice The code at the pinned address is not the pinned contract.
    error RuntimeCodeMismatch(bytes32 expected, bytes32 actual);

    /// @notice Deploys, or verifies, the testnet `PQRegistry` on the current chain.
    /// @return The `PQRegistry` address.
    function deployPQRegistryTestnet() external returns (address) {
        return deploy(DeploymentConstants.pqRegistry(Environment.Testnet));
    }

    /// @notice Deploys, or verifies, the mainnet `PQRegistry` on the current chain.
    /// @return The `PQRegistry` address.
    function deployPQRegistryMainnet() external returns (address) {
        return deploy(DeploymentConstants.pqRegistry(Environment.Mainnet));
    }

    /// @notice Deploys, or verifies, the testnet `PQSignatureLog` on the current chain (Arc testnet only).
    /// @return The `PQSignatureLog` address.
    function deployPQSignatureLogTestnet() external returns (address) {
        return deploy(DeploymentConstants.pqSignatureLog(Environment.Testnet));
    }

    /// @notice Deploys, or verifies, the mainnet `PQSignatureLog` on the current chain (Arc mainnet only).
    /// @return The `PQSignatureLog` address.
    function deployPQSignatureLogMainnet() external returns (address) {
        return deploy(DeploymentConstants.pqSignatureLog(Environment.Mainnet));
    }

    /// @notice Always reverts: there is no default contract or environment.
    /// @dev Forge calls `run()` when `--sig` is omitted, and silently picking a contract or environment there is
    /// exactly the mistake the explicit entry points exist to prevent.
    function run() external pure {
        revert SpecifyEntryPoint();
    }

    /// @notice Deploys, or verifies, the contract described by `cfg`.
    /// @dev Idempotent: a contract already at the pinned address is verified instead of redeployed.
    /// @param cfg The configuration to check against.
    /// @return deployed The contract address.
    function deploy(DeploymentConfig memory cfg) public returns (address deployed) {
        console.log("Environment:     %s", DeploymentConstants.environmentName(cfg.env));
        console.log("Chain ID:        %s", block.chainid);
        console.log("Contract:        %s", cfg.name);
        _requireDeployable(cfg);

        deployed = cfg.expectedAddress;
        if (deployed.code.length > 0) {
            console.log("Found; verifying");
        } else {
            address deployer = cfg.factory.create2Deployer();
            if (deployer == address(0)) revert NoCreate2Deployer(address(cfg.factory));
            console.log("CREATE2 deployer: %s", deployer);
            vm.startBroadcast(deployer);
            address actual = cfg.factory.deployCreate2(cfg.salt, cfg.creationCode);
            vm.stopBroadcast();
            if (actual != deployed) revert DeployedAddressMismatch(deployed, actual);
        }

        if (deployed.codehash != cfg.expectedRuntimeCodeHash) {
            revert RuntimeCodeMismatch(cfg.expectedRuntimeCodeHash, deployed.codehash);
        }
        console.log("Address:         %s", deployed);
    }

    /// @notice Reverts unless the factory exists on this chain, the creation code is the pinned build and the factory
    /// predicts the pinned address.
    /// @param cfg The configuration to check against.
    function _requireDeployable(DeploymentConfig memory cfg) internal view {
        address factory = address(cfg.factory);
        if (factory.code.length == 0) revert DeploymentFactoryHasNoCode(factory);

        bytes32 actual = keccak256(cfg.creationCode);
        if (actual != cfg.expectedCreationCodeHash) {
            revert CreationCodeHashMismatch(cfg.expectedCreationCodeHash, actual);
        }

        address predicted = cfg.factory.getCreate2Address(cfg.salt, cfg.creationCode);
        if (predicted != cfg.expectedAddress) revert PredictedAddressMismatch(cfg.expectedAddress, predicted);
    }
}
