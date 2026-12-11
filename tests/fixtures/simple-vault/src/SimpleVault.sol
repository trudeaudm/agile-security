// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Holds ETH deposits per user. Deliberately vulnerable test fixture.
contract SimpleVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    /* Sends before updating state: reentrancy. */
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        unchecked {
            balances[msg.sender] -= amount;
        }
    }

    // Anyone can take the owner role.
    function setOwner(address newOwner) external {
        owner = newOwner;
    }
}
