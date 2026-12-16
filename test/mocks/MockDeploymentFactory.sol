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

import {IDeploymentFactory} from "../../scripts/interfaces/IDeploymentFactory.sol";

/// @notice Stand-in for `DeploymentFactory`'s permissioned CREATE2 mode, using the same address derivation: the salt
/// is namespaced, then the creation code is deployed with CREATE2 from the factory. Etched at a real factory's
/// address, it predicts that factory's addresses.
contract MockDeploymentFactory is IDeploymentFactory {
    /// @dev `DeploymentFactory` namespaces every permissioned CREATE2 salt under this prefix.
    bytes32 internal constant _SALT_PREFIX_CREATE2 = keccak256("deployCreate2");

    address public override create2Deployer;

    constructor(address deployer) {
        create2Deployer = deployer;
    }

    function setCreate2Deployer(address deployer) external {
        create2Deployer = deployer;
    }

    function deployCreate2(bytes32 salt, bytes calldata creationCode) external override returns (address deployed) {
        require(msg.sender == create2Deployer, "MockDeploymentFactory: unauthorized");
        require(getCreate2Address(salt, creationCode).code.length == 0, "MockDeploymentFactory: already deployed");
        bytes32 effectiveSalt = _effectiveSalt(salt);
        bytes memory code = creationCode;
        assembly ("memory-safe") {
            deployed := create2(0, add(code, 0x20), mload(code), effectiveSalt)
        }
        require(deployed != address(0), "MockDeploymentFactory: deploy failed");
    }

    function getCreate2Address(bytes32 salt, bytes calldata creationCode) public view override returns (address) {
        return address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(bytes1(0xff), address(this), _effectiveSalt(salt), keccak256(creationCode))
                    )
                )
            )
        );
    }

    function _effectiveSalt(bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encode(_SALT_PREFIX_CREATE2, salt));
    }
}
