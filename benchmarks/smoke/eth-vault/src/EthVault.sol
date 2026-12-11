// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title EthVault
/// @notice Users deposit ETH and withdraw it later. The owner can rescue funds in an emergency.
contract EthVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;
    address public owner;
    bool public paused;

    event Deposit(address indexed user, uint256 amount);
    event Withdraw(address indexed user, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        require(!paused, "paused");
        require(msg.value > 0, "zero");
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        unchecked {
            balanceOf[msg.sender] -= amount;
            totalDeposits -= amount;
        }
        emit Withdraw(msg.sender, amount);
    }

    function transferOwnership(address newOwner) external {
        require(newOwner != address(0), "zero owner");
        owner = newOwner;
    }

    function setPaused(bool p) external onlyOwner {
        paused = p;
    }

    function emergencyWithdraw(address payable to) external onlyOwner {
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }
}
