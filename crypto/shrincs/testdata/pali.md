# Pali PROOF vectors

The four distinct witnesses come from the private 5757 Pali prepaid fixtures at
wallet revision `715f2a7b19045206e36d1d1360cdd8debe34334e`. Birth and ordinary
transfers each cover a compact signature and the stateless fallback. Each
short-credit or short-token control uses the same signed proof as its paid
counterpart.

Each fixture uses the first PROOF frame targeting `0x0102`. The data consists
of a 32-byte SHA-256 key commitment, 32 zero bytes selecting the transaction
signing hash, a 48-byte public key and the remaining signature bytes. The
digest field comes from the stored wallet signing hash. Hex fields omit
the prefix. Signed gas is the original frame execution limit, which can
exceed the minimum required for its path.
