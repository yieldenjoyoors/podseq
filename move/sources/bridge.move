/// Podseq enshrined bridge vault.
///
/// Holds Sui coins locked by users until they withdraw them back to Sui. The L2
/// side (`solidity/Bridge.sol`) mirrors each deposit as a mint and each burn as a
/// withdrawal request. The sequencer, holding `BridgeCap`, is the only party that
/// can release coins, so the bridge needs no external relayer.
///
/// Deposits are generic over the coin type: `deposit<SUI>` locks SUI, `deposit<USDS>`
/// locks USDSui, etc. Any coin type is accepted: on the L2 side a `BridgeFactory`
/// lets anyone create the canonical ERC20 for a coin type that lacks one, and the
/// relayer creates it on demand when a deposit arrives, so a deposit can always
/// be represented and later burned for release.
///
/// The Sui gRPC read API has no event query, so each deposit is also stored in a
/// `Table<u64, DepositRecord>` keyed by its nonce. The relayer reads deposits the
/// same way a full node reads settled heights: by fetching each nonce's dynamic
/// field object id. This mirrors `settlement::commitment_at`.
module podseq::bridge {
    use podseq::rotation;
    #[test_only]
    use podseq::settlement;
    #[test_only]
    use podseq::inbox;
    use sui::coin::{Self, Coin};
    use sui::bag::{Self, Bag};
    use sui::object::{Self, UID};
    use sui::transfer;
    use sui::tx_context::{Self, TxContext};
    use std::type_name::{Self, TypeName};
    use sui::table::{Self, Table};
    use sui::event;
    use std::ascii;
    use std::bcs;

    /// Deposit amount must be greater than zero.
    const E_ZERO_AMOUNT: u64 = 0;
    /// Vault holds less of this coin type than requested.
    const E_INSUFFICIENT_LIQUIDITY: u64 = 1;
    /// L2 recipient must be exactly 20 bytes.
    const E_INVALID_RECIPIENT: u64 = 2;
    /// The capability gate moved into rotation state; `withdraw` is retired.
    const E_ROTATED: u64 = 3;

    /// Authorizes the sequencer to release locked coins. Transferred to the
    /// operator at initialization; transferable for sequencer rotation.
    public struct BridgeCap has key, store {
        id: UID,
    }

    /// One locked deposit, readable by the relayer via its dynamic-field object.
    public struct DepositRecord has store {
        amount: u64,
        recipient_l2: vector<u8>,
        coin_type: vector<u8>,
    }

    /// Shared vault holding one locked `Coin<T>` per coin type and one
    /// `DepositRecord` per deposit nonce.
    public struct Vault has key {
        id: UID,
        /// Monotonic counter for deposits; mirrored on L2 as the mint nonce.
        deposit_nonce: u64,
        /// Monotonic counter for sequencer-initiated releases.
        withdraw_nonce: u64,
        /// `type_name<T>() -> Coin<T>`. Heterogeneous values require `Bag`.
        reserves: Bag,
        /// `nonce -> DepositRecord`.
        deposits: Table<u64, DepositRecord>,
        /// `withdraw_key<T>(l2_nonce) -> true`. Makes `withdraw` idempotent so a
        /// relayer crash between the Sui release and its cursor persist cannot
        /// release the same burn twice. Keyed per-coin-type because each L2
        /// `Bridge` has its own withdrawal-nonce sequence.
        processed_withdrawals: Table<vector<u8>, bool>,
    }

    /// Emitted on every deposit. For external indexers; the relayer reads state.
    public struct Deposit has copy, drop {
        nonce: u64,
        coin_type: TypeName,
        amount: u64,
        recipient_l2: vector<u8>,
    }

    /// Emitted on every release. Lets indexers track Sui outflows.
    public struct Withdrawal has copy, drop {
        nonce: u64,
        coin_type: TypeName,
        amount: u64,
        recipient_sui: address,
        l2_nonce: u64,
    }

    /// Emitted on every escape release: the payout left through the exit
    /// queue's halt path, not through a sequencer release. `address` is the
    /// 20-byte L2 address the balance was proven for.
    public struct EscapeReleased has copy, drop {
        address: vector<u8>,
        coin_type: TypeName,
        amount: u64,
        recipient: address,
    }

    /// One proven escape payout, minted by [`podseq::exit_queue::redeem`]
    /// and consumed by [`escape_release`]. A hot potato — no abilities — so
    /// it cannot be dropped, copied, or stored: the PTB that mints it must
    /// hand it to the vault, and nothing else accepts it.
    public struct ExitClaim {
        /// The 20-byte L2 address the balance was proven for.
        addr: vector<u8>,
        /// What the vault releases.
        amount: u64,
        /// Where the released coin goes.
        recipient: address,
    }

    /// Mints an escape claim. `public(package)`: only this package's modules
    /// — the exit queue, which holds the halt verdict and the signature
    /// binding (address, amount, recipient) — may construct one.
    public(package) fun escape_claim(addr: vector<u8>, amount: u64, recipient: address): ExitClaim {
        ExitClaim { addr, amount, recipient }
    }

    /// Releases an escape payout from the vault without any sequencer
    /// capability.
    ///
    /// The claim arrives from `exit_queue::redeem`, which checked the
    /// inbox-derived halt and verified an L2 signature binding (address,
    /// amount, recipient); the hot potato makes double-release impossible.
    /// Deliberately does not touch `withdraw_nonce` or the per-burn
    /// idempotency markers: escape releases have no L2 nonce, and their
    /// dedup lives in the exit queue's `paid` accounting.
    public fun escape_release<T>(vault: &mut Vault, claim: ExitClaim, ctx: &mut TxContext) {
        let ExitClaim { addr, amount, recipient } = claim;
        assert!(amount > 0, E_ZERO_AMOUNT);
        assert!(bag::contains(&vault.reserves, type_key<T>()), E_INSUFFICIENT_LIQUIDITY);
        let held: &mut Coin<T> = bag::borrow_mut(&mut vault.reserves, type_key<T>());
        assert!(coin::value(held) >= amount, E_INSUFFICIENT_LIQUIDITY);
        let coin = coin::split(held, amount, ctx);
        event::emit(EscapeReleased {
            address: addr,
            coin_type: type_name::with_defining_ids<T>(),
            amount,
            recipient,
        });
        transfer::public_transfer(coin, recipient);
    }

    /// Creates and shares the vault. Transfers `BridgeCap` to the caller.
    ///
    /// Call once at package publish or via a dedicated setup transaction.
    #[allow(lint(self_transfer))]
    public fun initialize(ctx: &mut TxContext) {
        let vault = Vault {
            id: object::new(ctx),
            deposit_nonce: 0,
            withdraw_nonce: 0,
            reserves: bag::new(ctx),
            deposits: table::new(ctx),
            processed_withdrawals: table::new(ctx),
        };
        transfer::share_object(vault);
        transfer::transfer(
            BridgeCap { id: object::new(ctx) },
            tx_context::sender(ctx),
        );
    }

    /// Locks `coin` into the vault, crediting `recipient_l2` on L2.
    ///
    /// `recipient_l2` is the 20-byte EVM address that will receive the minted
    /// bridged token. Anyone may call this with any coin type; the locked coins
    /// can only leave via [`withdraw`], which is gated by `BridgeCap`.
    public fun deposit<T>(
        vault: &mut Vault,
        coin: Coin<T>,
        recipient_l2: vector<u8>,
        _ctx: &mut TxContext,
    ) {
        let amount = coin::value(&coin);
        assert!(amount > 0, E_ZERO_AMOUNT);
        assert!(vector::length(&recipient_l2) == 20, E_INVALID_RECIPIENT);

        if (bag::contains(&vault.reserves, type_key<T>())) {
            let held: &mut Coin<T> = bag::borrow_mut(&mut vault.reserves, type_key<T>());
            coin::join(held, coin);
        } else {
            bag::add(&mut vault.reserves, type_key<T>(), coin);
        };

        let nonce = vault.deposit_nonce;
        table::add(&mut vault.deposits, nonce, DepositRecord {
            amount,
            recipient_l2: recipient_l2,
            coin_type: type_key<T>(),
        });
        vault.deposit_nonce = nonce + 1;
        event::emit(Deposit {
            nonce,
            coin_type: type_name::with_defining_ids<T>(),
            amount,
            recipient_l2,
        });
    }

    /// Retired: the capability gate moved into rotation state on the Vault.
    ///
    /// The signature is frozen by Sui's upgrade-compatibility rules, so the
    /// entrypoint stays and aborts instead. The relayer calls
    /// [`withdraw_as`]; entombment (`entomb_bridge_cap`) makes this input
    /// impossible to provide, and this abort is defense in depth.
    #[allow(unused_type_parameter)]
    public fun withdraw<T>(
        _cap: &BridgeCap,
        _vault: &mut Vault,
        _recipient: address,
        _amount: u64,
        _l2_nonce: u64,
        _ctx: &mut TxContext,
    ): bool {
        abort E_ROTATED
    }

    /// Releases `amount` of coin type `T` to `recipient` on Sui as the
    /// rotation-state authority (or the previous authority inside its grace
    /// window).
    ///
    /// `l2_nonce` is the L2 withdrawal nonce that triggered the release,
    /// replayed in the `Withdrawal` event for indexer correlation. Idempotent
    /// per `(T, l2_nonce)`: re-submitting the same burn is a no-op that
    /// returns `false`, so a relayer crash can never release coins twice.
    public fun withdraw_as<T>(
        vault: &mut Vault,
        clock: &sui::clock::Clock,
        recipient: address,
        amount: u64,
        l2_nonce: u64,
        ctx: &mut TxContext,
    ): bool {
        rotation::assert_can_act(&vault.id, clock, ctx);
        do_withdraw<T>(vault, recipient, amount, l2_nonce, ctx)
    }

    /// The withdraw body shared by the rotation-aware entrypoint.
    fun do_withdraw<T>(
        vault: &mut Vault,
        recipient: address,
        amount: u64,
        l2_nonce: u64,
        ctx: &mut TxContext,
    ): bool {
        let key = withdraw_key<T>(l2_nonce);
        if (table::contains(&vault.processed_withdrawals, key)) {
            return false
        };
        table::add(&mut vault.processed_withdrawals, key, true);

        assert!(amount > 0, E_ZERO_AMOUNT);
        assert!(bag::contains(&vault.reserves, type_key<T>()), E_INSUFFICIENT_LIQUIDITY);
        let held: &mut Coin<T> = bag::borrow_mut(&mut vault.reserves, type_key<T>());
        assert!(coin::value(held) >= amount, E_INSUFFICIENT_LIQUIDITY);

        let coin = coin::split(held, amount, ctx);
        let nonce = vault.withdraw_nonce;
        vault.withdraw_nonce = nonce + 1;
        event::emit(Withdrawal {
            nonce,
            coin_type: type_name::with_defining_ids<T>(),
            amount,
            recipient_sui: recipient,
            l2_nonce,
        });
        transfer::public_transfer(coin, recipient);
        true
    }

    /// Entombs the BridgeCap inside the Vault and initializes rotation state
    /// with the sender as authority.
    ///
    /// Signature frozen by the published package; superseded by
    /// [`entomb_bridge_cap_ops`], which also mints the Vault's `OpsCap`.
    /// The body delegates to the tombstoned `rotation::entomb` and aborts.
    public fun entomb_bridge_cap(cap: BridgeCap, vault: &mut Vault, ctx: &TxContext) {
        rotation::entomb(&mut vault.id, cap, ctx)
    }

    /// Entombs the BridgeCap inside the Vault, initializes rotation state
    /// with the sender as authority, and mints the Vault's `OpsCap` to the
    /// sender. The Vault-side twin of [`entomb_settler_cap_ops`].
    public fun entomb_bridge_cap_ops(cap: BridgeCap, vault: &mut Vault, ctx: &mut TxContext) {
        rotation::entomb_ops(&mut vault.id, cap, ctx)
    }

    /// Pre-authorizes `to` to claim the bridge authority after `delay_ms`.
    ///
    /// Signature frozen by the published package; the body delegates to the
    /// tombstoned `rotation::request_rotation` and aborts — steering
    /// requires the Vault's `OpsCap` via [`request_rotation_ops`].
    public fun request_rotation(
        vault: &mut Vault,
        clock: &sui::clock::Clock,
        to: address,
        delay_ms: u64,
        ctx: &TxContext,
    ) {
        rotation::request_rotation(&mut vault.id, to, delay_ms, clock, ctx)
    }

    /// Pre-authorizes `to` to claim the bridge authority after `delay_ms`,
    /// authorized by holding the Vault's `OpsCap` — the steering authority —
    /// rather than by being the rotation authority. Aborts with
    /// `rotation::E_OPS_MISMATCH` for a cap minted for another object.
    public fun request_rotation_ops(
        vault: &mut Vault,
        clock: &sui::clock::Clock,
        to: address,
        delay_ms: u64,
        ops: &rotation::OpsCap,
    ) {
        rotation::request_rotation_ops(&mut vault.id, to, delay_ms, clock, ops)
    }

    /// Cancels the pending bridge rotation. Authority only.
    public fun cancel_rotation(vault: &mut Vault, ctx: &TxContext) {
        rotation::cancel_rotation(&mut vault.id, ctx)
    }

    /// Claims the bridge authority. Pending target only, inside the claim
    /// window; starts the previous owner's grace window.
    public fun claim_rotation(vault: &mut Vault, clock: &sui::clock::Clock, ctx: &TxContext) {
        rotation::claim_rotation(&mut vault.id, clock, ctx)
    }

    /// Retires the previous bridge authority early. Authority only.
    public fun retire_previous(vault: &mut Vault, ctx: &TxContext) {
        rotation::retire_previous(&mut vault.id, ctx)
    }

    /// Borrows the bridge rotation state (for indexers and tests; the node
    /// reads the dynamic field's BCS directly).
    public fun rotation_state(vault: &Vault): &rotation::RotationState {
        rotation::state(&vault.id)
    }

    /// Returns the next deposit nonce to be assigned.
    public fun deposit_nonce(vault: &Vault): u64 {
        vault.deposit_nonce
    }

    /// Returns the next withdraw nonce to be assigned.
    public fun withdraw_nonce(vault: &Vault): u64 {
        vault.withdraw_nonce
    }

    /// Returns the deposit record for `nonce`, if it exists.
    public fun deposit_record(vault: &Vault, nonce: u64): &DepositRecord {
        table::borrow(&vault.deposits, nonce)
    }

    /// Returns the currently locked balance for coin type `T`.
    public fun reserve<T>(vault: &Vault): u64 {
        if (bag::contains(&vault.reserves, type_key<T>())) {
            let held: &Coin<T> = bag::borrow(&vault.reserves, type_key<T>());
            coin::value(held)
        } else {
            0
        }
    }

    /// Stable byte key for a coin type. `type_name::get_raw` is unavailable on
    /// all toolchain versions, so round-trip through the string form.
    fun type_key<T>(): vector<u8> {
        let s = type_name::with_defining_ids<T>().into_string();
        *ascii::as_bytes(&s)
    }

    /// Dedup key for a withdrawal: `type_key<T>() || l2_nonce_le`. Per-coin-type
    /// because each L2 `Bridge` has its own withdrawal-nonce sequence.
    fun withdraw_key<T>(l2_nonce: u64): vector<u8> {
        let mut key = type_key<T>();
        // BCS of a u64 is exactly its 8 little-endian bytes.
        vector::append(&mut key, bcs::to_bytes(&l2_nonce));
        key
    }

    // ---------- tests ----------

    #[test_only]
    use sui::balance;
    #[test_only]
    use sui::clock;
    #[test_only]
    use sui::dynamic_field as df;
    #[test_only]
    use std::option;

    /// Phantom coin type standing in for a real bridged asset.
    #[test_only]
    public struct TestCoin has drop {}

    /// Mirrors `rotation::E_*`; constants are module-private there.
    #[test_only]
    const E_NOT_AUTHORIZED_FOR_TEST: u64 = 0;
    #[test_only]
    const E_NOT_CLAIM_TARGET_FOR_TEST: u64 = 2;
    #[test_only]
    const E_CLAIM_TOO_EARLY_FOR_TEST: u64 = 3;

    #[test_only]
    const ALICE: address = @0xA;
    #[test_only]
    const BOB: address = @0xB;

    /// Sender-switching test context; `dummy` pins the sender to @0x0.
    ///
    /// `tx_context::sender` reads a runtime native: in unit tests the
    /// effective sender is the one from the most recently *constructed*
    /// context, so bind a fresh context before every sender-sensitive call.
    #[test_only]
    fun ctx_for(sender: address, hint: u64): TxContext {
        tx_context::new_from_hint(sender, hint, 0, 0, 0)
    }

    #[test_only]
    fun test_cap(ctx: &mut TxContext): BridgeCap {
        BridgeCap { id: object::new(ctx) }
    }

    /// A vault whose cap is entombed, so `withdraw_as` is callable.
    #[test_only]
    fun rotated_vault_for_testing(ctx: &mut TxContext): Vault {
        let mut vault = test_vault(ctx);
        entomb_bridge_cap_ops(test_cap(ctx), &mut vault, ctx);
        vault
    }

    /// An `OpsCap` bound to the vault, mirroring what the entombment mint
    /// transferred to the sender.
    #[test_only]
    fun ops_cap_for_testing(vault: &Vault, ctx: &mut TxContext): rotation::OpsCap {
        rotation::mint_ops_for_testing(&vault.id, ctx)
    }

    /// Removes the entombed cap, the mint marker, and the rotation state so
    /// tests can destroy the vault.
    #[test_only]
    fun destroy_rotation_for_testing(vault: &mut Vault) {
        let _ = df::remove<rotation::StateKey, rotation::RotationState>(
            &mut vault.id,
            rotation::state_key(),
        );
        let _ = df::remove<rotation::OpsMintedKey, bool>(
            &mut vault.id,
            rotation::ops_minted_key(),
        );
        let cap = df::remove<rotation::TombKey, BridgeCap>(&mut vault.id, rotation::tomb_key());
        let BridgeCap { id } = cap;
        id.delete();
    }

    /// Removes a processed-withdrawal marker so the table can be destroyed.
    #[test_only]
    fun clear_withdrawal_for_testing<T>(vault: &mut Vault, l2_nonce: u64) {
        table::remove<vector<u8>, bool>(&mut vault.processed_withdrawals, withdraw_key<T>(l2_nonce));
    }

    #[test_only]
    fun test_vault(ctx: &mut TxContext): Vault {
        Vault {
            id: object::new(ctx),
            deposit_nonce: 0,
            withdraw_nonce: 0,
            reserves: bag::new(ctx),
            deposits: table::new(ctx),
            processed_withdrawals: table::new(ctx),
        }
    }

    #[test_only]
    fun destroy_vault_empty(vault: Vault) {
        let Vault {
            id,
            deposit_nonce: _,
            withdraw_nonce: _,
            reserves,
            deposits,
            processed_withdrawals,
        } = vault;
        bag::destroy_empty(reserves);
        table::destroy_empty(deposits);
        table::destroy_empty(processed_withdrawals);
        object::delete(id);
    }

    /// A fresh empty vault for sibling-module tests.
    #[test_only]
    public fun vault_for_testing(ctx: &mut TxContext): Vault {
        test_vault(ctx)
    }

    /// Drops the coin-type `T` reserve and the deposit records so the vault
    /// can be destroyed empty.
    #[test_only]
    public fun drain_for_testing<T>(vault: &mut Vault) {
        if (bag::contains(&vault.reserves, type_key<T>())) {
            let held = bag::remove<vector<u8>, Coin<T>>(&mut vault.reserves, type_key<T>());
            balance::destroy_for_testing(coin::into_balance(held));
        };
        let mut i: u64 = 0;
        while (i < vault.deposit_nonce) {
            let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } =
                table::remove(&mut vault.deposits, i);
            i = i + 1;
        };
    }

    /// Tears a vault down; every structure must be empty first.
    #[test_only]
    public fun destroy_vault_for_testing(vault: Vault) {
        destroy_vault_empty(vault)
    }

    /// Consumes a claim in tests that expect `exit_queue::redeem` to abort
    /// before returning one: the hot potato must be statically consumed on
    /// every path, and this is the sink when the release never runs.
    #[test_only]
    public fun drop_claim_for_testing(claim: ExitClaim) {
        let ExitClaim { addr: _, amount: _, recipient: _ } = claim;
    }

    #[test_only]
    const TEST_RECIPIENT: vector<u8> = x"0000000000000000000000000000000000000000";

    #[test]
    fun deposit_locks_coins_and_records_nonce() {
        let ctx = &mut tx_context::dummy();
        let mut vault = test_vault(ctx);

        let coin = coin::mint_for_testing<TestCoin>(250, ctx);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, ctx);
        assert!(reserve<TestCoin>(&vault) == 250, 0);
        assert!(deposit_nonce(&vault) == 1, 0);

        drain_test_reserve<TestCoin>(&mut vault);
        let rec = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec;
        destroy_vault_empty(vault);
    }

    /// Phantom second coin type.
    #[test_only]
    public struct OtherCoin has drop {}

    #[test]
    fun deposit_accepts_any_coin_independently() {
        // Two unrelated coin types share one vault; reserves and records stay
        // independent, and both draw from the same global nonce stream.
        let ctx = &mut tx_context::dummy();
        let mut vault = test_vault(ctx);

        let coin = coin::mint_for_testing<TestCoin>(100, ctx);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, ctx);
        let other = coin::mint_for_testing<OtherCoin>(50, ctx);
        deposit<OtherCoin>(&mut vault, other, TEST_RECIPIENT, ctx);

        assert!(reserve<TestCoin>(&vault) == 100, 0);
        assert!(reserve<OtherCoin>(&vault) == 50, 0);
        assert!(deposit_nonce(&vault) == 2, 0);

        drain_test_reserve<TestCoin>(&mut vault);
        drain_test_reserve<OtherCoin>(&mut vault);
        let rec0 = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec0;
        let rec1 = table::remove(&mut vault.deposits, 1);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec1;
        destroy_vault_empty(vault);
    }

    /// Empties the vault's `T` reserve so tests can destroy the vault.
    #[test_only]
    fun drain_test_reserve<T: drop>(vault: &mut Vault) {
        let held = bag::remove<vector<u8>, Coin<T>>(&mut vault.reserves, type_key<T>());
        balance::destroy_for_testing(coin::into_balance(held));
    }

    #[test]
    fun withdraw_as_releases_idempotently_per_l2_nonce() {
        let ctx = &mut ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(ctx);
        let clock = clock::create_for_testing(ctx);

        let coin = coin::mint_for_testing<TestCoin>(250, ctx);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, ctx);

        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 100, 7, ctx), 0);
        assert!(reserve<TestCoin>(&vault) == 150, 0);
        assert!(withdraw_nonce(&vault) == 1, 0);

        // Crash-retry of the same L2 burn: no-op success.
        assert!(!withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 100, 7, ctx), 0);
        assert!(reserve<TestCoin>(&vault) == 150, 0);
        assert!(withdraw_nonce(&vault) == 1, 0);

        // A distinct L2 nonce releases again.
        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x2, 50, 8, ctx), 0);
        assert!(reserve<TestCoin>(&vault) == 100, 0);

        clock::destroy_for_testing(clock);
        drain_test_reserve<TestCoin>(&mut vault);
        let rec = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec;
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 7);
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 8);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    /// The replay key is `(coin_type, l2_nonce)`: two coin types sharing one
    /// L2 nonce release independently, and each replay guard holds without
    /// touching the other. An indexer that correlated releases by
    /// `l2_nonce` alone would conflate these two withdrawals.
    #[test]
    fun withdraw_keys_are_independent_across_coin_types() {
        let ctx = &mut ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(ctx);
        let clock = clock::create_for_testing(ctx);

        let coin = coin::mint_for_testing<TestCoin>(100, ctx);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, ctx);
        let other = coin::mint_for_testing<OtherCoin>(60, ctx);
        deposit<OtherCoin>(&mut vault, other, TEST_RECIPIENT, ctx);

        // Same L2 nonce, two coin types: both release.
        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 40, 7, ctx), 0);
        assert!(withdraw_as<OtherCoin>(&mut vault, &clock, @0x2, 60, 7, ctx), 0);
        assert!(reserve<TestCoin>(&vault) == 60, 0);
        assert!(reserve<OtherCoin>(&vault) == 0, 0);
        assert!(withdraw_nonce(&vault) == 2, 0);

        // Each side's replay no-ops; the other's nonce stays live.
        assert!(!withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 40, 7, ctx), 0);
        assert!(reserve<TestCoin>(&vault) == 60, 0);
        assert!(!withdraw_as<OtherCoin>(&mut vault, &clock, @0x2, 60, 7, ctx), 0);
        assert!(withdraw_nonce(&vault) == 2, 0);

        clock::destroy_for_testing(clock);
        drain_test_reserve<TestCoin>(&mut vault);
        drain_test_reserve<OtherCoin>(&mut vault);
        let rec0 = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec0;
        let rec1 = table::remove(&mut vault.deposits, 1);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec1;
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 7);
        clear_withdrawal_for_testing<OtherCoin>(&mut vault, 7);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    /// The relayer classifies an over-reserve release as retriable and funds
    /// the vault before the next pass; the abort must name the liquidity
    /// class the alert pages on.
    #[test, expected_failure(abort_code = E_INSUFFICIENT_LIQUIDITY)]
    fun withdraw_over_reserve_aborts() {
        let ctx = &mut ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(ctx);
        let clock = clock::create_for_testing(ctx);

        let coin = coin::mint_for_testing<TestCoin>(10, ctx);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, ctx);
        withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 11, 7, ctx);

        clock::destroy_for_testing(clock);
        drain_test_reserve<TestCoin>(&mut vault);
        let rec = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec;
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    #[test, expected_failure(abort_code = E_NOT_AUTHORIZED_FOR_TEST, location = rotation)]
    fun withdraw_as_requires_the_authority() {
        let mut ctx_a = ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let clock = clock::create_for_testing(&mut ctx_a);

        let mut ctx_b = ctx_for(BOB, 2);
        withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 1, 7, &mut ctx_b);
        clock::destroy_for_testing(clock);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    #[test]
    fun bridge_rotation_swaps_release_authority() {
        let mut ctx_a = ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let mut clock = clock::create_for_testing(&mut ctx_a);

        let coin = coin::mint_for_testing<TestCoin>(100, &mut ctx_a);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, &mut ctx_a);
        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 10, 7, &mut ctx_a), 0);

        let ops = ops_cap_for_testing(&vault, &mut ctx_a);
        request_rotation_ops(&mut vault, &clock, BOB, rotation::min_delay_ms(), &ops);
        let ctx_b = ctx_for(BOB, 2);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms());
        claim_rotation(&mut vault, &clock, &ctx_b);
        assert!(rotation::authority(rotation_state(&vault)) == BOB);

        // The new authority releases; the old one still releases in grace.
        let mut ctx_b_mut = ctx_for(BOB, 5);
        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x2, 10, 8, &mut ctx_b_mut), 0);
        let mut ctx_a2 = ctx_for(ALICE, 3);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms() + rotation::prev_grace_ms());
        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x3, 10, 9, &mut ctx_a2), 0);

        let ctx_b2 = ctx_for(BOB, 4);
        retire_previous(&mut vault, &ctx_b2);

        rotation::retire_ops_cap(ops);
        clock::destroy_for_testing(clock);
        drain_test_reserve<TestCoin>(&mut vault);
        let rec = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec;
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 7);
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 8);
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 9);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    #[test, expected_failure(abort_code = E_NOT_AUTHORIZED_FOR_TEST, location = rotation)]
    fun old_bridge_authority_is_rejected_after_retire_and_grace() {
        let mut ctx_a = ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let mut clock = clock::create_for_testing(&mut ctx_a);

        let coin = coin::mint_for_testing<TestCoin>(100, &mut ctx_a);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, &mut ctx_a);

        let ops = ops_cap_for_testing(&vault, &mut ctx_a);
        request_rotation_ops(&mut vault, &clock, BOB, rotation::min_delay_ms(), &ops);
        let ctx_b = ctx_for(BOB, 2);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms());
        claim_rotation(&mut vault, &clock, &ctx_b);
        retire_previous(&mut vault, &ctx_b);

        let mut ctx_a2 = ctx_for(ALICE, 3);
        clock::set_for_testing(
            &mut clock,
            rotation::min_delay_ms() + rotation::prev_grace_ms() + 1,
        );
        withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 10, 7, &mut ctx_a2);

        rotation::retire_ops_cap(ops);
        clock::destroy_for_testing(clock);
        drain_test_reserve<TestCoin>(&mut vault);
        let rec = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec;
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    #[test, expected_failure(abort_code = E_NOT_CLAIM_TARGET_FOR_TEST, location = rotation)]
    fun bridge_claim_by_the_wrong_owner_aborts() {
        let mut ctx_a = ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let mut clock = clock::create_for_testing(&mut ctx_a);

        let ops = ops_cap_for_testing(&vault, &mut ctx_a);
        request_rotation_ops(&mut vault, &clock, ALICE, rotation::min_delay_ms(), &ops);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms());
        let ctx_b = ctx_for(BOB, 2);
        claim_rotation(&mut vault, &clock, &ctx_b);

        rotation::retire_ops_cap(ops);
        clock::destroy_for_testing(clock);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    #[test, expected_failure(abort_code = E_CLAIM_TOO_EARLY_FOR_TEST, location = rotation)]
    fun bridge_claim_before_the_timelock_elapses_aborts() {
        let mut ctx_a = ctx_for(ALICE, 1);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let mut clock = clock::create_for_testing(&mut ctx_a);

        let ops = ops_cap_for_testing(&vault, &mut ctx_a);
        request_rotation_ops(&mut vault, &clock, BOB, rotation::min_delay_ms(), &ops);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms() - 1);
        let ctx_b = ctx_for(BOB, 2);
        claim_rotation(&mut vault, &clock, &ctx_b);

        rotation::retire_ops_cap(ops);
        clock::destroy_for_testing(clock);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
    }

    #[test, expected_failure(abort_code = E_ROTATED)]
    fun withdraw_aborts_once_the_package_rotates() {
        let ctx = &mut tx_context::dummy();
        let mut vault = test_vault(ctx);
        let cap = test_cap(ctx);

        withdraw<TestCoin>(&cap, &mut vault, @0x1, 1, 7, ctx);

        destroy_vault_empty(vault);
        let BridgeCap { id } = cap;
        id.delete();
    }

    // ---------- adversarial: gate independence across the two objects ----------

    #[test]
    fun the_vault_gate_rotates_independently_of_the_registry_gate() {
        let mut ctx_a = ctx_for(ALICE, 41);
        let mut registry = settlement::rotated_registry_for_testing(&mut ctx_a);
        let mut inbox = inbox::inbox_for_testing(&mut ctx_a);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let mut clock = clock::create_for_testing(&mut ctx_a);

        let coin = coin::mint_for_testing<TestCoin>(100, &mut ctx_a);
        deposit<TestCoin>(&mut vault, coin, TEST_RECIPIENT, &mut ctx_a);

        // Rotate the vault to BOB; the registry stays on ALICE. The two
        // records are independent dynamic fields, so a partial rotation is a
        // representable chain state.
        let ops = ops_cap_for_testing(&vault, &mut ctx_a);
        request_rotation_ops(&mut vault, &clock, BOB, rotation::min_delay_ms(), &ops);
        let ctx_b = ctx_for(BOB, 42);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms());
        claim_rotation(&mut vault, &clock, &ctx_b);

        // The rotated key releases on the vault while the unrotated key
        // settles the registry: each gate checks its own record only.
        let mut ctx_b_mut = ctx_for(BOB, 43);
        assert!(withdraw_as<TestCoin>(&mut vault, &clock, @0x1, 10, 7, &mut ctx_b_mut), 0);
        let ctx_a2 = ctx_for(ALICE, 44);
        settlement::settle_as(&mut registry, &mut inbox, &clock, b"blob-1", 1, 1_000, 0, &ctx_a2);
        assert!(settlement::latest_height(&registry) == 1);

        rotation::retire_ops_cap(ops);
        clock::destroy_for_testing(clock);
        drain_test_reserve<TestCoin>(&mut vault);
        let rec = table::remove(&mut vault.deposits, 0);
        let DepositRecord { amount: _, recipient_l2: _, coin_type: _ } = rec;
        clear_withdrawal_for_testing<TestCoin>(&mut vault, 7);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
        settlement::destroy_inbox_helper(inbox);
        settlement::destroy_rotation_for_testing(&mut registry);
        settlement::destroy_registry(registry);
    }

    #[test, expected_failure(abort_code = E_NOT_AUTHORIZED_FOR_TEST, location = rotation)]
    fun the_new_authority_cannot_settle_while_the_registry_is_unrotated() {
        let mut ctx_a = ctx_for(ALICE, 45);
        let mut registry = settlement::rotated_registry_for_testing(&mut ctx_a);
        let mut inbox = inbox::inbox_for_testing(&mut ctx_a);
        let mut vault = rotated_vault_for_testing(&mut ctx_a);
        let mut clock = clock::create_for_testing(&mut ctx_a);

        let ops = ops_cap_for_testing(&vault, &mut ctx_a);
        request_rotation_ops(&mut vault, &clock, BOB, rotation::min_delay_ms(), &ops);
        let ctx_b = ctx_for(BOB, 46);
        clock::set_for_testing(&mut clock, rotation::min_delay_ms());
        claim_rotation(&mut vault, &clock, &ctx_b);

        // Vault rotated, registry not: the staged key releases on the vault
        // but cannot settle — fail-closed per object, which is exactly why
        // the node adopts only when both objects agree.
        let ctx_b2 = ctx_for(BOB, 47);
        settlement::settle_as(&mut registry, &mut inbox, &clock, b"blob-1", 1, 1_000, 0, &ctx_b2);

        rotation::retire_ops_cap(ops);
        clock::destroy_for_testing(clock);
        destroy_rotation_for_testing(&mut vault);
        destroy_vault_empty(vault);
        settlement::destroy_inbox_helper(inbox);
        settlement::destroy_rotation_for_testing(&mut registry);
        settlement::destroy_registry(registry);
    }
}
