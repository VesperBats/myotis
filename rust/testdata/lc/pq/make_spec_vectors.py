"""
Generates `spec/` beside this file from the executable EIP-8566 specification.

A test of consensus-specs, not a script: copy it to
`tests/core/pyspec/eth_consensus_specs/test/pq/light_client/test_myotis_vectors.py` in a
checkout of consensus-specs at 20d16ad3f497659eea08e2bbdc651d4ff443c6a2 (pull request
6055), generate the specs with `uv run python -m pysetup.generate_specs --all-forks`, then

    MYOTIS_OUT=<directory> uv run pytest --preset=mainnet --fork=pq <this file>

256 validators of mixed balances, 192 in the core and 48 in the orbit: the mainnet preset
otherwise, with real leanXMSS signatures.
"""

import os
from pathlib import Path

from eth_consensus_specs.test.context import (
    always_bls, default_activation_threshold, fork_epochs_at_genesis, single_phase, spec_test,
    with_config_overrides, with_custom_state, with_phases, with_presets, expect_assertion_error,
)
from eth_consensus_specs.test.helpers.constants import MAINNET, PQ
from eth_consensus_specs.test.helpers.state import next_epoch
from eth_consensus_specs.test.pq.light_client.test_core_sync import apply_block, votes_for_block

OUT = Path(os.environ["MYOTIS_OUT"])


def balances(spec):
    gwei = 10**9
    return [spec.Gwei((32 + (i * 37) % 2000) * gwei) for i in range(256)]


@with_phases([PQ])
@with_presets([MAINNET])
@spec_test
@with_config_overrides({**fork_epochs_at_genesis(PQ), "CORE_SIZE": 192, "ORBIT_SIZE": 48})
@with_custom_state(balances_fn=balances, threshold_fn=default_activation_threshold)
@single_phase
@always_bls
def test_myotis_vectors(spec, state):
    lines = []

    def out(name, obj):
        encoded = spec.serialize(obj) if hasattr(spec, "serialize") else obj.encode_bytes()
        (OUT / f"{name}.ssz").write_bytes(encoded)

    def members(epoch):
        s = spec.get_attesting_set(state, epoch)
        m = spec.compute_core_members(state, list(s.core))
        assert spec.hash_tree_root(m) == s.core_root
        return m

    def change(i, eth):
        state.balances[i] = eth * 10**9
        state.validators[i].effective_balance = eth * 10**9

    known = {}
    next_epoch(spec, state)
    e = int(spec.get_current_epoch(state))
    known[e + 1] = members(e + 1)
    in_core = [int(i) for i in spec.get_attesting_set(state, e + 1).core]
    change(in_core[3], 1000)
    change(in_core[-1], 40)
    next_epoch(spec, state)
    e = int(spec.get_current_epoch(state))
    known[e + 1] = members(e + 1)
    gvr = state.genesis_validators_root

    def confirm(store, block, participants=None):
        header = spec.block_to_light_client_core_header(block)
        return spec.create_light_client_head_confirmation(
            header, [], store.attesting_set, store.core_members,
            votes_for_block(spec, state, block, participants))

    b = apply_block(spec, state)
    root = spec.hash_tree_root(b.message)
    boot = spec.create_light_client_core_bootstrap(state, b, known[e])
    store = spec.initialize_light_client_core_store(root, boot)
    out("bootstrap", boot)

    b = apply_block(spec, state)
    good = confirm(store, b)
    on_duty = spec.get_slot_core_positions(store, b.message.slot)
    half = [store.core_members[p].validator_index for p in on_duty][: len(on_duty) // 2]
    low = confirm(store, b, half)
    expect_assertion_error(lambda: spec.validate_head_confirmation(store, low, state.slot, gvr))
    spec.process_head_confirmation(store, good, state.slot, gvr)
    out("confirmation", good)
    out("confirmation_half", low)

    def line(*a):
        lines.append(" ".join(str(x) for x in a))

    line("genesis_validators_root", bytes(gvr).hex())
    line("fork_version", bytes(spec.compute_fork_version(spec.Epoch(e))).hex())
    line("trusted_block_root", bytes(root).hex())

    def state_line(tag):
        line(tag, int(store.attesting_set.epoch), bytes(store.attesting_set.core_root).hex(),
             bytes(spec.hash_tree_root(store.head.beacon)).hex(), int(state.slot))
        for s in range(int(store.attesting_set.epoch) * 32, int(store.attesting_set.epoch) * 32 + 32):
            if tag == "after_bootstrap":
                line("duty", s, ",".join(str(int(p)) for p in spec.get_slot_core_positions(store, spec.Slot(s))))

    state_line("after_bootstrap")
    b = apply_block(spec, state)
    up = spec.create_light_client_core_set_update(state, b, confirm(store, b), known[e], known[e + 1])
    spec.process_core_set_update(store, up, state.slot, gvr)
    out("update", up)
    line("delta", len(up.delta.removed), len(up.delta.upserted))
    line("orbit", len(up.attesting_set.orbit), "core", len(up.attesting_set.core))
    state_line("after_update")

    next_epoch(spec, state)
    b = apply_block(spec, state)
    c = confirm(store, b)
    spec.process_head_confirmation(store, c, state.slot, gvr)
    out("confirmation_next", c)
    state_line("after_next")
    (OUT / "expected.txt").write_text("\n".join(lines) + "\n")
    yield "done", "meta", 1
