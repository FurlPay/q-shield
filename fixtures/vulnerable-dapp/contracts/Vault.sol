// Deliberately vulnerable scan fixture. Not production code.
pragma solidity ^0.8.24;

contract Vault {
    mapping(address => uint256) public balances;
    bytes32 public DOMAIN_SEPARATOR;

    // QS-CRYPTO-027: public-key recovery from a secp256k1 signature.
    function authorize(bytes32 digest, uint8 v, bytes32 r, bytes32 s) public view returns (address) {
        return ecrecover(digest, v, r, s);
    }

    // QS-CRYPTO-026: EIP-712 typed-data authorization.
    function permit(address owner, uint256 amount, bytes32 structHash) external {
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        address signer = ecrecover(digest, 27, bytes32(0), bytes32(0));
        require(signer == owner, "invalid signature");
        balances[owner] += amount;
    }
}
