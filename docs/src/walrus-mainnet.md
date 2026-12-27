# Walrus on mainnet

Podseq's testnet posture writes and reads blobs through the public testnet
publisher and aggregator. A mainnet deployment cannot copy that posture: the
defaults differ, and one write-path assumption breaks outright. This page is
the production reference for Walrus on mainnet: configuration, endpoints, blob
lifecycle, and what storage costs. It is written against the node's actual
config surface (`WalrusConfig` in `crates/node/src/config.rs`); the concepts
behind the DA design live in [Walrus & Sui](./walrus-sui.md).

All prices and system parameters below were recorded from a live
`walrus --context mainnet info` on 2026-12-26 (epoch 46) and re-checked live
on 2026-12-27 (prices unchanged), plus the canonical
[network reference](https://docs.wal.app/docs/network-reference).
Walrus prices storage in USD terms and settles in WAL, so WAL amounts move
when the oracle votes move. Never hardcode them; re-run `walrus info` at
deploy time.

## What changes from testnet

|                  | Testnet                          | Mainnet                                   |
| ---------------- | -------------------------------- | ----------------------------------------- |
| Epoch length     | 1 day                            | 14 days                                   |
| Max retention    | 53 epochs (~2 months)            | 53 epochs (~2 years)                      |
| Public publisher | yes (`publisher.walrus-testnet.walrus.space`) | **none**                      |
| Public aggregator| `aggregator.walrus-testnet.walrus.space` | `aggregator.walrus-mainnet.walrus.space` |
| WAL source       | exchange objects swap testnet SUI | buy WAL on a market                       |
| System object    | `0x6c2547cb…f6af`                | `0x2134d52768ea07e8c43570ef975eb3e4c27a39fa6396bef985b5abc58d03ddd2` |
| Staking object   | `0xbe461803…ee3`                 | `0x10b9d30c28448939ce6c4d6c6e0ffce4a7f8a4ada8248bdad09ef8b70e4a3904` |

The publisher row is the one that blocks a naive migration: there is no public
unauthenticated publisher on mainnet, so the sequencer's testnet default write
endpoint has no direct equivalent. See the write path section.

## Client configuration (operator tooling)

The node itself never reads a Walrus client config; it writes through a
publisher and reads through an aggregator over HTTP. The `walrus` CLI matters
for operators: triage (`blob-status`), recovery reads, and price checks.

Download the canonical config, which defines both contexts:

```sh
curl --create-dirs https://docs.wal.app/setup/client_config.yaml \
  -o ~/.config/walrus/client_config.yaml
```

Select the mainnet context per command (`--context mainnet`) or by setting
`default_context: mainnet` in the file. The config pins the system and staking
objects, shard count (1000), and the Sui RPC URL
(`https://fullnode.mainnet.sui.io:443`). The object IDs above are copied from
that canonical file; the file, not this page, is the authoritative source.

Useful read-only commands on mainnet:

```sh
walrus --context mainnet info                      # epoch, prices, max blob size
walrus --context mainnet blob-status --blob-id <id>  # is a blob available, until when
walrus --context mainnet read <blob-id> -o out.bin   # recovery read via an aggregator
```

When every read fails with "the blob has not been registered or has already
expired", check `blob-status` before blaming config: storage nodes lag events
briefly, and that transient is documented upstream. A blob expires at the
BEGINNING of its end epoch, so `epochs = 1` on mainnet dies at the next
14-day boundary.

## Node configuration surface

```toml
[walrus]
publisher_url = "https://walrus-publisher.internal.example"  # self-hosted, mainnet
aggregator_url = "https://aggregator.walrus-mainnet.walrus.space"
publisher_auth_token = "<token>"   # required for an authenticated publisher
# epochs = 53                      # storage lifetime; default = max (53 ≈ 2 years)
# batch_size_bytes = 65536         # flush a DA blob once blocks reach this size
# batch_flush_ms = 120000          # flush once the oldest block waited this long (0 = off)
```

The testnet defaults live in `crates/sui/src/lib.rs`
(`TESTNET_PUBLISHER`, `TESTNET_AGGREGATOR`, `MAX_EPOCHS = 53`). A mainnet
deployment overrides the two URLs and the auth token, and makes a deliberate
`epochs` choice (see the cost model).

## Write path

Three supported ways to get bytes into mainnet Walrus:

| Path                              | Pick it when                                  | What you operate                    |
| --------------------------------- | --------------------------------------------- | ----------------------------------- |
| Self-hosted authenticated publisher | server-side writers with a funded wallet and an HTTP interface expectation | a publisher you fund, run, and gate behind a bearer token |
| Upload relay                      | clients that cannot hold WAL or run an encoder | nothing public (Mysten runs `https://upload-relay.mainnet.walrus.space`); the client pays a per-upload tip |
| SDK in-process                    | your application signs and pays directly      | nothing beyond the application      |

The sequencer is the first case: an internal client with a funded wallet that
today expects an HTTP publisher endpoint. Point `publisher_url` at your own
publisher and set `publisher_auth_token`. Full nodes only read, so the public
mainnet aggregator (or a private one from the
[operator list](https://docs.wal.app/operators.json)) covers them.

## Blob lifecycle

Batches flush by size (`batch_size_bytes`, default 64 KiB) or by age
(`batch_flush_ms`, default 120 s), and each flush posts one blob. Blobs are
stored permanent: the sequencer cannot delete them. Registration pays for
`epochs` epochs up front; the `extend` operation adds epochs later, priced at
the then-current unit price.

That makes retention a two-phase decision, not a one-time one. The default
(`epochs = 53`) buys two years of availability for every blob the moment it is
posted. A shorter initial purchase with an extension policy buys the same
total retention only for blobs that turn out to matter, at the cost of running
the extension procedure. Settlement records every height's blob id forever,
regardless of blob expiry; what expires is the DATA, and with it a full node's
ability to re-execute that height from DA. The retention window is therefore a
verification-budget statement: how far back must independent re-execution
remain possible. That question is the same one the full-node deadline
verification answers on Sui state alone (K3), and the two windows should be
sized together.

## Cost model

Walrus bills storage units, not data. RedStuff erasure coding expands a blob
about 4.5x, a fixed 64 MiB of per-blob metadata sits on top, and the billed
units exceed that encoded size by roughly 1.15x (per-symbol overhead that the
encoded-size figure does not show). The fixed part dominates small blobs
entirely. A linear model of the live price points — billed units
= 71 + 5.2 per MiB of data — reproduces all three of `walrus info`'s example
prices (16 MiB → 0.015 WAL, 512 MiB → 0.272, 13.6 GiB → 7.205 per epoch) within
3%, so the WAL figures below are derived from it. Treat them as ±3% and
re-price from `walrus info` at deploy time; an earlier version of this page
priced blobs at one unit per encoded MiB, which understated WAL costs by
6–13% depending on the figure.

Live prices (epoch 46, 2026-12-26, re-checked 2026-12-27):

| Item                          | Price                        |
| ----------------------------- | ---------------------------- |
| Storage unit (1 MiB encoded, 1 epoch) | 0.0001 WAL           |
| Per-blob write fee            | 0.0002 WAL (one-time)        |
| Metadata alone (64 MiB, 1 epoch) | 0.0071 WAL                |
| USD peg                       | $0.023 per GB per month, encoded size |

Per-blob cost at the batch sizes worth considering (billed units from the
model above; the 16 MiB row is `walrus info`'s own example price):

| Batch size | Encoded MiB | Billed units | 1 epoch  | 53 epochs |
| ---------- | ----------- | ------------ | -------- | --------- |
| 64 KiB     | 64.3        | 71.3         | 0.0071 WAL | 0.378 WAL |
| 1 MiB      | 68.5        | 76.2         | 0.0076 WAL | 0.404 WAL |
| 4 MiB      | 82          | 91.8         | 0.0092 WAL | 0.487 WAL |
| 16 MiB     | 134         | 150          | 0.015 WAL | 0.795 WAL |

Steady-state daily cost by sustained traffic (2 s blocks, ~250 bytes per
transfer in the block payload, a 2-minute age flush as the floor under low
traffic):

| Sustained tps | Batch   | Blobs/day | Encoded GB/day | WAL/day at 53 epochs | WAL/day at 4 epochs |
| ------------- | ------- | --------- | -------------- | -------------------- | ------------------- |
| 5             | 64 KiB  | 1,648     | 105            | 655                  | 49                  |
| 5             | 1 MiB   | 720       | 49             | 306                  | 23                  |
| 25            | 64 KiB  | 8,240     | 523            | 3,264                | 246                 |
| 25            | 1 MiB   | 720       | 49             | 306                  | 23                  |
| 25            | 4 MiB   | 720       | 58             | 362                  | 27                  |
| 100           | 64 KiB  | 32,959    | 2,092          | 13,057               | 985                 |
| 100           | 1 MiB   | 2,060     | 139            | 868                  | 65                  |
| 100           | 4 MiB   | 720       | 58             | 362                  | 27                  |

Four conclusions fall out of the table:

1. The default posture (64 KiB batches, 53-epoch retention) is expensive at
   any sustained traffic. At 25 tps it posts 8,240 blobs/day and burns about
   3,264 WAL/day, roughly $340/day at the peg. Every 64 KiB blob pays for
   about 71 billed units of which effectively all are metadata.
2. Batch size amortizes the metadata. At 1 MiB batches the blob count drops to
   the age-flush floor (one blob per 2 minutes, 720/day) and daily cost falls
   by an order of magnitude at the same retention. Above roughly 4 MiB the
   batch itself starts to dominate and further growth saves little.
3. The age flush is a safety property, not a cost knob. The 120 s default
   gives five flush opportunities inside the force-inclusion inbox's 10-minute
   window, so batching alone can never let the on-chain inclusion cursor
   outlive a deadline (see [block production](./block-production.md) and
   [force inclusion](./force-inclusion.md)). Lengthening it trades a
   correctness bound for storage cost; the batch size is the lever instead.
4. Retention is the other lever, and it is linear. At 25 tps with 4 MiB
   batches: 6.8 WAL/day at 1 epoch, 27.3 at 4, 88.8 at 13, 177.6 at 26,
   362 at 53. The idle floor is 720 blobs/day, about 5.1 WAL/day at 1 epoch
   and 272 WAL/day at 53.

Secondary costs: the write fee (720 blobs/day is 0.14 WAL/day, noise) and Sui
gas, two to three transactions per blob, on the order of 1,500 to 2,200
transactions/day at the flush floor.

### Recommended starting posture

Until the soak measures real sustained traffic:

- `batch_size_bytes = 1048576` (1 MiB), or 4 MiB once sustained traffic
  exceeds roughly 50 tps.
- `epochs = 4` (56 days of re-executability) with an extension pass for
  archives, per the runbook's
  [extending blob retention](./runbook.md#extending-blob-retention),
  rather than the 53-epoch default.
- Re-price from `walrus info` at deploy time; the WAL figures above move with
  the oracle.

## Sources

- [Network reference](https://docs.wal.app/docs/network-reference): endpoints,
  object IDs, token units, upload-relay configuration.
- [Storage costs](https://docs.wal.app/docs/system-overview/storage-costs):
  the USD peg, encoded-size arithmetic, the cost calculator.
- Live `walrus --context mainnet info` (epoch 46, 2026-12-26; re-checked
  2026-12-27, prices unchanged, epoch running 2026-12-15 → 2026-12-29):
  94 storage nodes, 1000 shards, prices as tabled above; its three example
  prices pin the billed-units factor (~1.15x the encoded size) that the
  derived tables use.
- Config surface: `crates/node/src/config.rs` (`WalrusConfig`),
  `crates/sui/src/lib.rs` (`TESTNET_PUBLISHER`, `TESTNET_AGGREGATOR`,
  `MAX_EPOCHS`).
