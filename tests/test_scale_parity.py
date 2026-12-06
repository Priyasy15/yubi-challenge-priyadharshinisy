"""Scale & deterministic replay parity tests across 10,000 simulated calls."""

from __future__ import annotations

from src.engine import run_simulation


def test_deterministic_replay_parity_and_ledger_integrity_10k() -> None:
    """Prove 100% deterministic replay parity, zero dropped events, and intact ledger across 10,000 calls."""
    summary_a, ledger_a = run_simulation(n_calls=10_000, seed=42)
    summary_b, ledger_b = run_simulation(n_calls=10_000, seed=42)

    # Zero dropped events and intact SHA-256 chain
    assert len(ledger_a) == 10_000
    assert len(ledger_b) == 10_000
    assert ledger_a.verify_chain() == (True, 10_000)
    assert ledger_b.verify_chain() == (True, 10_000)

    # 100% deterministic compliance parity (excluding wall-clock timings)
    assert summary_a.total_calls == summary_b.total_calls == 10_000
    assert summary_a.total_turns_evaluated == summary_b.total_turns_evaluated
    assert summary_a.allowed_calls == summary_b.allowed_calls
    assert summary_a.blocked_calls == summary_b.blocked_calls
    assert summary_a.halted_mid_call == summary_b.halted_mid_call
    assert summary_a.pii_masked_calls == summary_b.pii_masked_calls
    assert summary_a.injections_isolated == summary_b.injections_isolated
    assert summary_a.violations_by_invariant == summary_b.violations_by_invariant
    assert summary_a.scenario_counts == summary_b.scenario_counts

    # Every single block hash across all 10,000 blocks must match bit-for-bit
    assert ledger_a.tail_hash == ledger_b.tail_hash
    for blk_a, blk_b in zip(ledger_a.blocks, ledger_b.blocks):
        assert blk_a == blk_b
