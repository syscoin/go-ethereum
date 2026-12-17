# Sysgeth on go-ethereum v1.17.11

## Pairing with Core

Use this standalone port with Syscoin Core 5.1.3. Core chooses the chain,
validates Syscoin blocks and sends the embedded NEVM blocks to its managed
Sysgeth. Upgraded Sysgeth peers exchange transactions using ETH/69 through
ETH/72. Coordinate the peer upgrade because these versions omit ETH/68.
Block import still works with no Ethereum peers.

Core 5.1.3 accepts exactly the topic and height in a block status reply.
Sysgeth reads the execution tip and its paired Syscoin entry together.
It reports an unavailable height if it cannot obtain a consistent pair.
The status reply cannot tell Core which branch won an equal-height reorg.
This version uses the original startnetwork command. Keep these binaries
together. The later Core and Sysgeth pairing protocol requires a third
frame containing the block hash and a versioned start command.

Use the managed engine for both mainnet (57) and Tanenbaum (5700). Core
sets the network, data directory and local pairing endpoint. Preserve the
matching Core and engine databases together before any upgrade. A Core
reindex can replace the managed engine database. Never run it against the
only copy of an existing installation to test a new build.

## Database and memory

The default storage engine is Pebble v2. Geth v1.17 uses a 4,096 MiB
cache budget on both networks before memory-based limits. Tanenbaum
previously defaulted to 1,024 MiB. To keep its former budget, pass
`-gethcommandline=--cache=1024` through Core. Cache budgets do not measure
process memory.

## Checking an independent replay

To replay without downloading a bootstrap archive, start Core with a fresh
test directory and pass `-gethcommandline=--syscoin.statebootstrap.disable`.

Sysgeth defaults to `--syncmode=snap` on an empty database. Both this mode
and the optional `-gethcommandline=--syncmode=full` use Core for NEVM block
delivery. Sysgeth disables independent block downloads from Ethereum peers.
Once the database has an executed head and its state, the downloader can
select full mode on restart. Neither option changes Core pruning. Default
state retention is sufficient for recent checkpoints.

After sync, check that Core reports the engine online. Compare its NEVM
height and block hash with the managed engine over IPC. The first NEVM block
is Core height 1,317,500 on mainnet or 840,000 on Tanenbaum. Compare the
NEVM header hash and both roots with the commitment in the corresponding
Core coinbase. The engine's stored Syscoin hash must also match that Core
block. Allow the initial import buffer to drain before comparing live tips.

Stop Core with the matching data directory and network. Wait for both
processes to exit and check both logs for write or flush failures before
copying a snapshot. Verify the same pairs after reopening and again after
sync advances. Exercise local rollbacks only in an isolated disposable
copy, respecting the node's finality rules.
