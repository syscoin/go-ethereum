# Syscoin data-hash index upgrade

The data-hash precompile is consensus-visible. This upgrade replaces its
one-byte presence entries with reference counts and makes the persisted index,
not an in-memory cache, authoritative. The membership window remains exactly
50,001 blocks.

Queries to `0x63` and `0x67` use the selected canonical block after Core pairing.
Transactions in a block see the parent pairing. A historical query outside
retained coverage returns an error. Startup rebuilds both height indexes from
the retained journals. DA and proof entries occupy separate key ranges.

The PQ cutover resets managed Geth and replays the retained Core blocks. That
replay creates a journal entry for each execution block, including an empty
list for a block with no publications. Automatic mainnet and Tanenbaum snapshot
downloads require a release pin for an archive with the same complete journal.
The PQ branch defaults to paired replay until those snapshots are qualified.
An operator can select a verified replacement with its SHA-256 and URL. Use full paired replay when an older
snapshot or standalone Geth database lacks these entries.

Startup rebuilds membership from the latest 50,001 blocks and reports the
first missing non-genesis journal without changing the previous index. The
retained journal supports up to another 50,001 blocks of rewind history as
the chain advances. Rewind also requires address undo and usable trie state.
The cutover rehearsal must use the matching Core and Geth builds. An operator
rollback to the old binaries requires their matching saved databases.

A paired Core disconnect preflights this history and requires available parent
state before moving the head. It commits head/canonical/transaction indexes and
DA/SYS/BTC/NEVM rollback metadata in one database batch under the chain lock,
then publishes caches, head markers and events. A rejected or failed batch leaves
the head and metadata unchanged. This does not recover missing journals or
unavailable parent state; ensure rollback history is available before activation.

Missing-state startup and local `BlockChain.SetHead` use bounded metadata
recovery. Each new canonical block atomically records the previous values of
only the NEVM addresses it touched, bound to its NEVM/SYS pair. Empty records
distinguish unchanged blocks from missing history. The last 50,001 undo records
are retained; the live address map is not pruned. Existing databases gain
coverage only as new blocks are committed: no historical address values are
invented at upgrade. Normal Core disconnects still use Core's inverse diff and
remove the corresponding local undo record in the same batch.

Syscoin imports establish a durable state and metadata checkpoint before the
first block after startup or a rewind, then refresh it every 25,000 blocks.
This bounds recovery even when repeated writes to the same trie paths keep the
dirty buffer below its physical flush threshold. The check runs for each block,
including blocks in a batch and known-block replay. A checkpoint or storage-sync
failure stops the import before publishing its head or pruning undo. Path-mode
checkpoints retain the diff hierarchy; later physical flushes preserve that
journal. Ethereum imports do not use this additional checkpoint schedule.

Recovery selects the actual state/snapshot target and preflights DA and address
history before any recovery writes. It commits the reconstructed DA window,
reverse address changes, SYS/BTC indexes and head markers together. Block
bodies and receipts remain for replay, which still requires Core's pairing
payloads. Direct header-only rewinds are rejected; RPC/configuration rewind
errors are propagated. Missing undo, out-of-window targets, inconsistent old
head markers, and rewinds into immutable ancient storage require explicit
rebuild instead of partial metadata repair.

Path-trie history recovery is allowed only during missing-state startup. Its
separate trie writes precede the final metadata batch; on failure the unchanged
head markers and undo records permit a later restart to retry. A live rewind
that would require those trie mutations is refused. No new Core/ZMQ protocol
or consensus rule is introduced by address undo. Core's existing finality and
startup alignment restrictions still apply; this is not a promise of automatic
recovery through finalized Core history.

Syscoin imports must extend the current canonical head through Core's paired
connect path. Execution-only side imports and direct sidechain promotion are
rejected; `SetCanonical` permits only the current head. Paired disconnects use
the atomic Core rollback path. Same-height DA writes are exact retries only,
not replacements; a different pairing requires disconnect followed by reconnect.

EVM RPC reads use an optimistic metadata-generation check: capture before
selecting the header/state and validate before returning results. Canonical
commit, cache updates and in-memory head publication share a short lock; RPC
reads hold only short lookup/check locks, not a lock for the execution duration.
Any connect, disconnect or recovery commit attempt during a call invalidates its
result with a retry error, even when that attempt reports a storage error.
Callers should retry the request.
This also covers gas estimation, simulation, access-list creation and tracing;
streamed traces terminate with an error if their generation changes, and
invalidated file traces discard their newly created output files.

Cached pending execution retains the generation checked during its construction.
Reuse requires that generation to remain valid, even if a disconnect/reconnect
returns to the same NEVM parent hash with different Core metadata. A build that
spans a publication returns pending state unavailable and can be retried. The
existing parent-hash check and two-second cache lifetime still apply.
Engine shutdown stops admission to pending construction and waits for admitted
builders, including their state copies, before closing execution dependencies.
Closing an RPC transport alone does not retire the miner.

A call at a canonical block sees its paired NEVM address registry (0x62),
PoDA (0x63) and typed receipt (0x67). Pending templates and transactions
replayed inside a block see the parent pair. Simulated blocks use the selected
base pair. A publication during a long read can require a retry.

An older 0x62 lookup walks the retained address undo records once per selected
view. The earliest change after the selection gives the previous value for
each changed address. Unchanged addresses use the live index. Missing,
mismatched or expired history returns an error. Reading the current head
requires no undo records.

When hash-mode tracing regenerates historical EVM state, it follows the
requested block's ancestry and checks each replayed state root against its
header. A mismatch returns a historical-state error to the caller.
