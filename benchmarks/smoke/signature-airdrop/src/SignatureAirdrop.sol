// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title SignatureAirdrop
/// @notice Users claim tokens with an allocation signed off-chain by the project's signer.
contract SignatureAirdrop {
    IERC20 public immutable token;
    address public signer;
    address public owner;
    mapping(address => uint256) public claimed;

    constructor(IERC20 _token) {
        token = _token;
        owner = msg.sender;
    }

    function setSigner(address _signer) external {
        require(msg.sender == owner, "not owner");
        signer = _signer;
    }

    /// @notice Claim `amount` tokens to `account`, authorised by the signer.
    function claim(address account, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked(account, amount));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");
        claimed[account] += amount;
        require(token.transfer(account, amount), "transfer failed");
    }
}
