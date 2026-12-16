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

/// @title IDeploymentFactory
/// @notice The subset of Circle's `DeploymentFactory` used to deploy through its permissioned CREATE2 mode.
/// @dev A CREATE2 address depends on the factory, the salt and the creation code, so the same salt and the same code
/// give the same address on every chain the factory is deployed to, and the address commits to the code.
/// @custom:source
/// https://github.com/circlefin/buidl-wallet-contracts/blob/33301ecc9788d06d21e894981528ff816d915b5d/src/factory/DeploymentFactory.sol
interface IDeploymentFactory {
    /// @notice Deploys `creationCode` at the CREATE2 address for `salt`. Callable only by `create2Deployer()`.
    /// @param salt Caller-chosen salt; the factory namespaces it internally.
    /// @param creationCode Creation code including any constructor arguments.
    /// @return deployed The deployed contract's address.
    function deployCreate2(bytes32 salt, bytes calldata creationCode) external returns (address deployed);

    /// @notice Returns the address `deployCreate2(salt, creationCode)` deploys to.
    /// @param salt Caller-chosen salt.
    /// @param creationCode Creation code including any constructor arguments.
    /// @return predicted The CREATE2 address for `salt` and `creationCode`.
    function getCreate2Address(bytes32 salt, bytes calldata creationCode) external view returns (address predicted);

    /// @notice Returns the only account allowed to call `deployCreate2`.
    /// @return The authorized CREATE2 deployer.
    function create2Deployer() external view returns (address);
}
