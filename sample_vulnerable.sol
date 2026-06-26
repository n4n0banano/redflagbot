// SPDX-License-Identifier: MIT
// Sample contract with intentionally risky patterns, for demonstrating redflag.
pragma solidity ^0.8.19;

contract DemoToken {
    address public owner;
    mapping(address => bool) private _isBlacklisted;
    uint256 public sellTax;        // can be changed by owner
    uint256 public maxTxAmount;
    bool public tradingEnabled;
    address constant ROUTER = 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D;

    modifier onlyOwner() {
        require(tx.origin == owner, "not owner"); // tx.origin auth: phishing-prone
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        // owner can inflate supply at will
    }

    function setSellTax(uint256 t) external onlyOwner {
        sellTax = t; // could be set to 100%
    }

    function setBlacklist(address a, bool v) external onlyOwner {
        _isBlacklisted[a] = v; // owner can freeze any wallet
    }

    function enableTrading() external onlyOwner {
        tradingEnabled = true;
    }

    function rescueTokens(address token) external onlyOwner {
        (bool ok, ) = token.call{value: 0}(""); // arbitrary low-level call
        require(ok);
    }

    function blob() external view returns (uint256 x) {
        assembly {
            x := chainid()
        }
    }

    function nuke() external onlyOwner {
        selfdestruct(payable(owner)); // contract can be destroyed
    }

    function proxyExec(address impl, bytes calldata data) external onlyOwner {
        (bool ok, ) = impl.delegatecall(data); // executes external code in our context
        require(ok);
    }
}
