# Post-quantum light client (EIP-8566 draft)

The leanXMSS known answers, verified by `myotis-consensus/tests/pq_xmss.rs`:

| File | Source | Licence |
|---|---|---|
| `xmss_kat.json` | `ethereum/consensus-specs` pull request 6055 at `20d16ad3f497659eea08e2bbdc651d4ff443c6a2`, `tests/core/pyspec/eth_consensus_specs/utils/xmss_kat.json`, unchanged | CC0 |
| `xmss_reference.hex` | `py_lean_pq-0.24.0.tar.gz` (PyPI), `crates/lean_xmss/tests/lean_xmss/reference.hex`, unchanged: the answers of the reference implementation, `ethereum/lean-xmss` at `58a2b86475946f5d0bce7545176193f5cce332e5` | MIT or Apache-2.0 |

`xmss_kat.json` carries the signature as consensus objects do, its leaf index first,
little-endian. `xmss_reference.hex` gives the leaf index as a separate field; its first
line describes the format.

`spec/` holds the output of the executable specification, consensus-specs pull request
6055 at the same commit, run through `make_spec_vectors.py`: a bootstrap, head
confirmations, a core set update, the duties of an epoch, and the store the specification
reached after each step (`expected.txt`). `myotis-consensus/tests/pq_spec_vectors.rs`
replays it. These are Myotis's own runs: the pull request publishes no vectors yet.
