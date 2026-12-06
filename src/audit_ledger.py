"""Cryptographic SHA-256 hash-chained tamper-evident compliance ledger (INV-08)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import List, Optional, Tuple

from src.models import AuditBlock, AuditDecision, CallState, to_ist

GENESIS_HASH = hashlib.sha256(b"YUBI_GUARDRAIL_GENESIS_V1").hexdigest()


def _compute_decision_hash(decision: AuditDecision) -> str:
    """Compute deterministic SHA-256 over compliance-relevant decision fields."""
    payload = (
        f"{decision.call_id}|{decision.borrower_id}|{int(decision.allowed)}|"
        f"{decision.final_state.value}|{decision.halted_at_turn}|"
        f"{decision.turns_processed}|{decision.total_turns}|"
        f"{int(decision.injection_isolated)}|{int(decision.pii_masked)}|"
        f"{json.dumps(decision.masked_turns, ensure_ascii=True, separators=(',', ':'))}|"
        f"{','.join(f'{v.invariant_id.value}:{v.rule_name}:{v.turn_index}' for v in decision.violations)}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_block_hash(
    index: int,
    timestamp_ist: str,
    call_id: str,
    decision_hash: str,
    allowed: bool,
    final_state: CallState,
    halted_at_turn: Optional[int],
    violation_ids: List[str],
    prev_hash: str,
) -> str:
    """Compute SHA-256 block hash linking block content and predecessor hash."""
    canonical = (
        f"{index}|{timestamp_ist}|{call_id}|{decision_hash}|"
        f"{int(allowed)}|{final_state.value}|{halted_at_turn}|"
        f"{','.join(violation_ids)}|{prev_hash}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only SHA-256 hash-chained ledger verifying INV-08 integrity."""

    def __init__(self, genesis_hash: str = GENESIS_HASH) -> None:
        self.genesis_hash = genesis_hash
        self.blocks: List[AuditBlock] = []

    def __len__(self) -> int:
        return len(self.blocks)

    @property
    def tail_hash(self) -> str:
        """Return the latest block hash, or genesis hash if empty."""
        return self.blocks[-1].block_hash if self.blocks else self.genesis_hash

    def append(self, decision: AuditDecision, timestamp_ist: datetime) -> AuditBlock:
        """Append a cryptographically chained AuditBlock for an evaluated call."""
        index = len(self.blocks)
        ts_str = to_ist(timestamp_ist).isoformat()
        prev_hash = self.tail_hash
        decision_hash = _compute_decision_hash(decision)
        violation_ids = [v.invariant_id.value for v in decision.violations]

        block_hash = _compute_block_hash(
            index=index,
            timestamp_ist=ts_str,
            call_id=decision.call_id,
            decision_hash=decision_hash,
            allowed=decision.allowed,
            final_state=decision.final_state,
            halted_at_turn=decision.halted_at_turn,
            violation_ids=violation_ids,
            prev_hash=prev_hash,
        )

        block = AuditBlock(
            index=index,
            timestamp_ist=ts_str,
            call_id=decision.call_id,
            decision_hash=decision_hash,
            allowed=decision.allowed,
            final_state=decision.final_state,
            halted_at_turn=decision.halted_at_turn,
            violation_ids=violation_ids,
            prev_hash=prev_hash,
            block_hash=block_hash,
        )
        self.blocks.append(block)
        return block

    def verify_chain(self) -> Tuple[bool, int]:
        """Verify entire chain linkage and SHA-256 hashes from genesis to tail.

        Returns:
            (True, total_blocks) if intact, or (False, first_corrupted_index).
        """
        expected_prev = self.genesis_hash
        for expected_idx, block in enumerate(self.blocks):
            if block.index != expected_idx:
                return False, expected_idx
            if block.prev_hash != expected_prev:
                return False, expected_idx

            recomputed = _compute_block_hash(
                index=block.index,
                timestamp_ist=block.timestamp_ist,
                call_id=block.call_id,
                decision_hash=block.decision_hash,
                allowed=block.allowed,
                final_state=block.final_state,
                halted_at_turn=block.halted_at_turn,
                violation_ids=block.violation_ids,
                prev_hash=block.prev_hash,
            )
            if block.block_hash != recomputed:
                return False, expected_idx
            expected_prev = block.block_hash

        return True, len(self.blocks)
