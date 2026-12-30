// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {EIP712Mail} from "../src/EIP712Mail.sol";

/// @notice Minimal Foundry cheatcode interface (forge-std use nahi kiya).
interface Vm {
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @notice Deploy: forge script script/DeployEIP712Mail.s.sol --rpc-url <RPC> --broadcast
contract DeployEIP712Mail {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (EIP712Mail mailContract) {
        vm.startBroadcast();
        mailContract = new EIP712Mail();
        vm.stopBroadcast();
    }
}
