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

import {PQRegistry} from "../src/PQRegistry.sol";
import {PQSignatureLog} from "../src/PQSignatureLog.sol";
import {IDeploymentFactory} from "./interfaces/IDeploymentFactory.sol";

/// @notice Which deployment the operator targets. Each environment has its own `DeploymentFactory`, so `PQRegistry`
/// has one address across supported testnets and a different one across supported mainnets. Circle deploys
/// `PQSignatureLog` on Arc (Arc testnet and Arc mainnet) only.
enum Environment {
    Testnet,
    Mainnet
}

/// @notice Raised by `run()`. Every entry point names its contract and environment, so there is no default.
error SpecifyEntryPoint();

/// @notice Everything the deployment of one contract is checked against.
/// @dev Production runs read it from `DeploymentConstants`; tests build their own.
struct DeploymentConfig {
    /// @dev Contract name, for logs.
    string name;
    /// @dev Target environment, for logs.
    Environment env;
    /// @dev The environment's `DeploymentFactory`.
    IDeploymentFactory factory;
    /// @dev CREATE2 salt of the contract.
    bytes32 salt;
    /// @dev Creation code. The contracts take no constructor arguments, so this is the complete init code.
    bytes creationCode;
    /// @dev keccak256 of `creationCode`. Pins the reviewed build.
    bytes32 expectedCreationCodeHash;
    /// @dev `extcodehash` the deployed contract must have.
    bytes32 expectedRuntimeCodeHash;
    /// @dev Pinned contract address, `factory.getCreate2Address(salt, creationCode)`.
    address expectedAddress;
}

/// @title DeploymentConstants
/// @notice Reviewed inputs for deploying the immutable contracts of this repository through Circle's
/// `DeploymentFactory`.
/// @dev A zero creation-code hash means "not pinned yet": the deployment script refuses to run until it is set, and its
/// revert carries the value to pin. A contract's addresses are zero until then too, since a CREATE2 address depends on
/// the creation code. `test/deploy/DeploymentConstants.t.sol` locks the pins to the build.
///
/// Every contract takes no constructor arguments and has no immutables, so its runtime code is identical on every chain
/// and is derived from the build rather than pinned: pinning the creation code already pins the runtime code it
/// returns. `type(C).runtimeCode` only compiles while `C` has no immutables.
library DeploymentConstants {
    /// @notice `DeploymentFactory` deployed on every supported testnet.
    IDeploymentFactory internal constant DEPLOYMENT_FACTORY_TESTNET =
        IDeploymentFactory(0x073281FBE2E2e084DcC594b029CBC2966981B467);
    /// @notice `DeploymentFactory` deployed on every supported mainnet.
    IDeploymentFactory internal constant DEPLOYMENT_FACTORY_MAINNET =
        IDeploymentFactory(0xfe942bd835C228C37529FBD20A4728ac6C501218);

    /// @notice CREATE2 salt of `PQRegistry`, shared by both environments. A new build gets a new version suffix.
    bytes32 internal constant PQ_REGISTRY_SALT = keccak256("circle.pqregistry.PQRegistry.v1");
    /// @notice keccak256 of the audited `PQRegistry` creation code.
    bytes32 internal constant PQ_REGISTRY_CREATION_CODE_HASH =
        0x0aec17e69b01b50a417658a91da7f514e5365a2d057f54f9bf669ca742f0342c;
    /// @notice `PQRegistry` address on every supported testnet.
    address internal constant PQ_REGISTRY_TESTNET = 0x316987154ce657B7Fb0BA56F67Fb784966774A5e;
    /// @notice `PQRegistry` address on every supported mainnet.
    address internal constant PQ_REGISTRY_MAINNET = 0x878231F41DA08c3F5dE43a3dD552634262De2BD8;

    /// @notice CREATE2 salt of `PQSignatureLog`, shared by both environments. A new build gets a new version suffix.
    // solhint-disable-next-line gas-small-strings
    bytes32 internal constant PQ_SIGNATURE_LOG_SALT = keccak256("circle.pqregistry.PQSignatureLog.v1");
    /// @notice keccak256 of the audited `PQSignatureLog` creation code.
    bytes32 internal constant PQ_SIGNATURE_LOG_CREATION_CODE_HASH =
        0xe3b1edc2a8a33f40a81082015c02b19cdd04e0d1a0f3de6134e411c7895852ca;
    /// @notice `PQSignatureLog` address on Arc testnet (Circle deploys `PQSignatureLog` on Arc only).
    address internal constant PQ_SIGNATURE_LOG_TESTNET = 0x550167Fa4b0AB26964dbd2f5934C09138b3b9EBB;
    /// @notice `PQSignatureLog` address on Arc mainnet (Circle deploys `PQSignatureLog` on Arc only).
    address internal constant PQ_SIGNATURE_LOG_MAINNET = 0xE87B0bd9e1e8a2Bee9dF891DbE562d132803CF07;

    /// @notice Returns the pinned configuration of `PQRegistry` for `env`.
    /// @param env The declared environment.
    /// @return The configuration.
    function pqRegistry(Environment env) internal pure returns (DeploymentConfig memory) {
        return DeploymentConfig({
            name: "PQRegistry",
            env: env,
            factory: factory(env),
            salt: PQ_REGISTRY_SALT,
            creationCode: type(PQRegistry).creationCode,
            expectedCreationCodeHash: PQ_REGISTRY_CREATION_CODE_HASH,
            expectedRuntimeCodeHash: keccak256(type(PQRegistry).runtimeCode),
            expectedAddress: env == Environment.Testnet ? PQ_REGISTRY_TESTNET : PQ_REGISTRY_MAINNET
        });
    }

    /// @notice Returns the pinned configuration of `PQSignatureLog` for `env` (deployed on Arc only).
    /// @param env The declared environment.
    /// @return The configuration.
    function pqSignatureLog(Environment env) internal pure returns (DeploymentConfig memory) {
        return DeploymentConfig({
            name: "PQSignatureLog",
            env: env,
            factory: factory(env),
            salt: PQ_SIGNATURE_LOG_SALT,
            creationCode: type(PQSignatureLog).creationCode,
            expectedCreationCodeHash: PQ_SIGNATURE_LOG_CREATION_CODE_HASH,
            expectedRuntimeCodeHash: keccak256(type(PQSignatureLog).runtimeCode),
            expectedAddress: env == Environment.Testnet ? PQ_SIGNATURE_LOG_TESTNET : PQ_SIGNATURE_LOG_MAINNET
        });
    }

    /// @notice The `DeploymentFactory` of `env`.
    /// @param env The environment.
    /// @return The factory.
    function factory(Environment env) internal pure returns (IDeploymentFactory) {
        return env == Environment.Testnet ? DEPLOYMENT_FACTORY_TESTNET : DEPLOYMENT_FACTORY_MAINNET;
    }

    /// @notice Human-readable environment name, logged first by every run.
    /// @param env The environment.
    /// @return "testnet" or "mainnet".
    function environmentName(Environment env) internal pure returns (string memory) {
        return env == Environment.Testnet ? "testnet" : "mainnet";
    }
}
