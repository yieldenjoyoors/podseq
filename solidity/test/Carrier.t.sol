// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Carrier} from "../src/Carrier.sol";

/// Genesis-predeploy carrier tests.
///
/// The carrier is the include-to-revert path for forced transactions: the
/// sequencer wraps raw inbox bytes it cannot otherwise include in a `carry`
/// call, so every submission becomes includable and inclusion stops implying
/// successful execution. The event is the on-chain record; authenticity comes
/// from the transaction sender (the operator key), not from an auth gate.
contract CarrierTest is Test {
    Carrier internal carrier;

    function setUp() public {
        carrier = new Carrier();
    }

    function test_CarryEmitsCarriedWithExactArgs() public {
        bytes memory junk = hex"deadbeef";
        vm.expectEmit(true, false, false, true, address(carrier));
        emit Carrier.Carried(7, junk);
        carrier.carry(7, junk);
    }

    function test_CarryRoundTripsArbitraryBytes(uint256 seed) public {
        // Deterministic pseudo-random payload: the carrier must accept and
        // echo any byte string, not just well-formed transactions.
        bytes memory payload = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            payload[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i))) % 256));
        }
        vm.expectEmit(true, false, false, true, address(carrier));
        emit Carrier.Carried(seed, payload);
        carrier.carry(seed, payload);
    }

    function test_CarryIsPermissionless() public {
        vm.prank(address(0xBAD));
        bytes memory junk = hex"01";
        vm.expectEmit(true, false, false, true, address(carrier));
        emit Carrier.Carried(0, junk);
        carrier.carry(0, junk);
    }

    function test_CarryRoundTripsTransactionSizedPayload() public {
        // A legacy signed transaction is ~110-400 bytes; pin a payload of
        // that class end to end.
        bytes memory payload = new bytes(300);
        for (uint256 i = 0; i < 300; i++) {
            payload[i] = bytes1(uint8(i % 251));
        }
        vm.expectEmit(true, false, false, true, address(carrier));
        emit Carrier.Carried(3, payload);
        carrier.carry(3, payload);
    }
}
