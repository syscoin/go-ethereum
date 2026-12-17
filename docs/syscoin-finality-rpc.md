# Syscoin finality RPC selectors

On Syscoin NEVM, `safe` and `finalized` identify the same executed NEVM block:
the block paired with Core's latest published, durably accepted ChainLock on the
active chain. Further execution alone cannot advance either selector. If
ChainLocks pause, the last accepted boundary remains available.

Core re-advertises `finality-v1:<nevmHeight>:<sysHash>` through the existing
`nevmcomms` channel during its five-second maintenance cycle, after enforcement
and recovery checks. `sysHash` uses Core's usual display order. Geth checks the
canonical executed header and its stored Syscoin pairing before acknowledging
the exact command. Unexecuted, mismatched, or regressing updates are refused;
the update does not flush buffered blocks or write a new durability record.

RPC finality lookup reads a local cached header and makes no Core RPC or IPC
call. Certificate verification and durable storage remain in Core. Geth keeps
this projection only in memory, ignoring generic engine finality markers for
these Syscoin selectors. After restart, Core must replay an accepted boundary.
Removing the projected block during paired rollback or recovery also clears the
projection until Core supplies a valid boundary again.

Before Core supplies a valid boundary, `eth_getHeaderByNumber` returns
`null` for `safe` and `finalized`. Block and balance requests return
`safe block not found` or `finalized block not found`. Wait for the boundary
and retry if the operation requires finality. Do not substitute `latest` or
an arbitrary numeric height. Both can refer to an executed block ahead
of the accepted ChainLock.
