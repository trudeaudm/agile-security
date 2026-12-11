# Overview
Some text.

# Scope

The code under review can be found within the [C4 Demo repository](https://github.com/code-423n4/2099-01-demo), and is composed of 2 smart contracts.

# High Risk Findings (1)
## [[H-01] Anyone can drain the vault through `withdraw`](https://github.com/code-423n4/2099-01-demo-findings/issues/7)
*Submitted by [alice](https://github.com/code-423n4/2099-01-demo-findings/issues/7), also found by [bob](https://github.com/x)*

<https://github.com/code-423n4/2099-01-demo/blob/main/src/Vault.sol#L10-L20>

The `withdraw` function sends ETH before updating balances.

```solidity
function withdraw() external {}
```

# Medium Risk Findings (2)
## [[M-01] Fee rounding leaks value](https://github.com/code-423n4/2099-01-demo-findings/issues/9)
See [this line](https://github.com/code-423n4/2099-01-demo/blob/main/src/Fees.sol#L33) and an unrelated [link](https://github.com/code-423n4/other-repo/blob/main/src/X.sol#L1).

## [[M-02] Owner can be front-run in Router.sol](https://github.com/code-423n4/2099-01-demo-findings/issues/12)
The setter in Router.sol is not protected.

# Low Risk and Non-Critical Issues
## [L-01] Something minor
