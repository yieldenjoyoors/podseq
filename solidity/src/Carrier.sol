// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// Genesis predeploy that carries forced transactions onto the L2.
///
/// `inbox::submit` accepts arbitrary bytes, and the pool only accepts signed,
/// decodable transactions — bytes that decode to nothing can never be included
/// directly. The sequencer wraps such bytes in a `carry` call instead, so every
/// forced submission becomes includable and inclusion stops implying
/// successful execution: the carried bytes are recorded on-chain and visible,
/// while the deadline gate reads inclusion, not execution success.
///
/// `carry` is permissionless by design. The record's authenticity comes from
/// who sent the carrying transaction (the sequencer's operator key), which
/// verifiers read off the receipt; an auth gate would add an initialize
/// ceremony without strengthening anything. A genesis predeploy needs no
/// constructor, so the contract boots ready.
contract Carrier {
    /// A forced submission was carried into a block. `nonce` is the inbox
    /// nonce; `data` is the raw submitted bytes, verbatim.
    event Carried(uint256 indexed nonce, bytes data);

    /// Records `data` for inbox `nonce` by emitting [`Carried`]. Never reverts
    /// on input: the bytes are recorded as-is, decodable or not.
    function carry(uint256 nonce, bytes calldata data) external {
        emit Carried(nonce, data);
    }
}
