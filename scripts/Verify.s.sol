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

/// @title Verify
/// @notice Checks, without sending anything, that a contract's pinned address holds the audited contract on the current
/// chain.
/// @dev The pinned address is where the factory deploys the pinned creation code with the pinned salt. Each entry point
/// confirms that for one contract in one environment, and that the code there is the runtime code of the pinned build:
///
///     forge script scripts/Verify.s.sol --sig 'verifyPQRegistryMainnet()' --rpc-url $RPC_URL
contract Verify is Script {
    /// @notice What a pinned address holds.
    enum Status {
        NotDeployed,
        Verified
    }

    /// @notice No build is pinned, so there is nothing to verify against.
    error BuildNotPinned();
    /// @notice This checkout does not build the pinned code.
    error BuildDoesNotReproducePin(bytes32 expected, bytes32 actual);
    /// @notice The factory has no code on this chain; usually the wrong environment was declared.
    error DeploymentFactoryHasNoCode(address factory);
    /// @notice The factory predicts a different address than the pinned one.
    error PredictedAddressMismatch(address expected, address actual);
    /// @notice The pinned address holds code other than the pinned contract.
    error RuntimeCodeMismatch(address deployed, bytes32 expected, bytes32 actual);

    /// @notice Verifies the testnet `PQRegistry` on the current chain.
    /// @return What the `PQRegistry` address holds.
    function verifyPQRegistryTestnet() external view returns (Status) {
        return _verify(DeploymentConstants.pqRegistry(Environment.Testnet));
    }

    /// @notice Verifies the mainnet `PQRegistry` on the current chain.
    /// @return What the `PQRegistry` address holds.
    function verifyPQRegistryMainnet() external view returns (Status) {
        return _verify(DeploymentConstants.pqRegistry(Environment.Mainnet));
    }

    /// @notice Verifies the testnet `PQSignatureLog` on the current chain (Circle deploys `PQSignatureLog` on Arc only).
    /// @return What the `PQSignatureLog` address holds.
    function verifyPQSignatureLogTestnet() external view returns (Status) {
        return _verify(DeploymentConstants.pqSignatureLog(Environment.Testnet));
    }

    /// @notice Verifies the mainnet `PQSignatureLog` on the current chain (Circle deploys `PQSignatureLog` on Arc only).
    /// @return What the `PQSignatureLog` address holds.
    function verifyPQSignatureLogMainnet() external view returns (Status) {
        return _verify(DeploymentConstants.pqSignatureLog(Environment.Mainnet));
    }

    /// @notice Always reverts: there is no default contract or environment.
    /// @dev Forge calls `run()` when `--sig` is omitted, and silently picking a contract or environment there is
    /// exactly the mistake the explicit entry points exist to prevent.
    function run() external pure {
        revert SpecifyEntryPoint();
    }

    /// @notice Verifies the contract described by `cfg` on the current chain.
    /// @param cfg The configuration to check against.
    /// @return What the pinned address holds. Reverts if it holds anything other than the pinned contract.
    function verify(DeploymentConfig memory cfg) public view returns (Status) {
        if (cfg.expectedCreationCodeHash == bytes32(0)) revert BuildNotPinned();
        bytes32 built = keccak256(cfg.creationCode);
        if (built != cfg.expectedCreationCodeHash) {
            revert BuildDoesNotReproducePin(cfg.expectedCreationCodeHash, built);
        }

        address factory = address(cfg.factory);
        if (factory.code.length == 0) revert DeploymentFactoryHasNoCode(factory);
        address predicted = cfg.factory.getCreate2Address(cfg.salt, cfg.creationCode);
        if (predicted != cfg.expectedAddress) revert PredictedAddressMismatch(cfg.expectedAddress, predicted);

        address deployed = cfg.expectedAddress;
        if (deployed.code.length == 0) return Status.NotDeployed;
        if (deployed.codehash != cfg.expectedRuntimeCodeHash) {
            revert RuntimeCodeMismatch(deployed, cfg.expectedRuntimeCodeHash, deployed.codehash);
        }
        return Status.Verified;
    }

    /// @notice Logs the run's environment and chain, then runs `verify` with `cfg`.
    /// @param cfg The configuration to check against.
    /// @return status What the pinned address holds.
    function _verify(DeploymentConfig memory cfg) internal view returns (Status status) {
        console.log("Environment:     %s", DeploymentConstants.environmentName(cfg.env));
        console.log("Chain ID:        %s", block.chainid);
        console.log("Contract:        %s", cfg.name);

        status = verify(cfg);
        if (status == Status.Verified) {
            console.log("OK: verified at %s", cfg.expectedAddress);
        } else {
            console.log("NOT DEPLOYED: no code at %s", cfg.expectedAddress);
        }
    }
}
