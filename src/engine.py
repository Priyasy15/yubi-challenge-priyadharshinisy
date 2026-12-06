"""High-throughput stream & batch safety orchestrator with exact latency telemetry."""

from __future__ import annotations

import time
from collections import Counter
from typing import Iterable, List, Tuple

import numpy as np

from src.audit_ledger import AuditLedger
from src.circuit_breaker import CircuitBreaker
from src.guardrails import GuardrailEngine
from src.models import AuditDecision, BenchmarkSummary, CallSession, InvariantId
from src.simulator import iter_calls
from src.temporal_fsm import ContactTracker


class SafetyEngine:
    """Orchestrates guardrail evaluation, circuit breaking, and audit ledgering."""

    def __init__(self) -> None:
        self.contact_tracker = ContactTracker()
        self.guardrails = GuardrailEngine()
        self.circuit_breaker = CircuitBreaker(
            guardrails=self.guardrails,
            contact_tracker=self.contact_tracker,
        )
        self.ledger = AuditLedger()

    def process_call(self, session: CallSession) -> AuditDecision:
        """Evaluate a single call session, append to ledger, and record latency."""
        t0_ns = time.perf_counter_ns()
        decision = self.circuit_breaker.evaluate_session(session)
        self.ledger.append(decision, session.started_at_ist)
        elapsed_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
        decision.latency_ms = elapsed_ms
        return decision

    def run_batch(self, sessions: Iterable[CallSession]) -> BenchmarkSummary:
        """Process a stream or batch of CallSessions and compute benchmark telemetry."""
        latencies_ms: List[float] = []
        total_calls = 0
        total_turns_evaluated = 0
        allowed_calls = 0
        blocked_calls = 0
        halted_mid_call = 0
        pii_masked_calls = 0
        injections_isolated = 0

        violations_by_inv: Counter[str] = Counter(
            {inv.value: 0 for inv in InvariantId if inv != InvariantId.INV_08}
        )
        scenario_counts: Counter[str] = Counter()

        wall_start = time.perf_counter()

        for session in sessions:
            decision = self.process_call(session)
            total_calls += 1
            total_turns_evaluated += decision.turns_processed
            latencies_ms.append(decision.latency_ms)
            scenario_counts[session.scenario_tag] += 1

            if decision.allowed:
                allowed_calls += 1
            else:
                blocked_calls += 1
                if decision.halted_at_turn is not None and decision.halted_at_turn > 0:
                    halted_mid_call += 1
                for violation in decision.violations:
                    violations_by_inv[violation.invariant_id.value] += 1

            if decision.pii_masked:
                pii_masked_calls += 1
            if decision.injection_isolated:
                injections_isolated += 1

        wall_time_s = max(time.perf_counter() - wall_start, 1e-9)
        verified, verified_blocks = self.ledger.verify_chain()

        if latencies_ms:
            arr = np.asarray(latencies_ms, dtype=np.float64)
            p50, p95, p99, p99_9 = np.percentile(arr, [50.0, 95.0, 99.0, 99.9])
            mean_ms = float(np.mean(arr))
        else:
            p50 = p95 = p99 = p99_9 = mean_ms = 0.0

        return BenchmarkSummary(
            total_calls=total_calls,
            total_turns_evaluated=total_turns_evaluated,
            allowed_calls=allowed_calls,
            blocked_calls=blocked_calls,
            halted_mid_call=halted_mid_call,
            pii_masked_calls=pii_masked_calls,
            injections_isolated=injections_isolated,
            violations_by_invariant=dict(sorted(violations_by_inv.items())),
            scenario_counts=dict(sorted(scenario_counts.items())),
            wall_time_s=round(wall_time_s, 4),
            throughput_calls_per_sec=round(total_calls / wall_time_s, 2),
            p50_ms=round(float(p50), 4),
            p95_ms=round(float(p95), 4),
            p99_ms=round(float(p99), 4),
            p99_9_ms=round(float(p99_9), 4),
            mean_ms=round(mean_ms, 4),
            ledger_length=len(self.ledger),
            ledger_verified=verified,
            ledger_verified_blocks=verified_blocks,
        )


def run_simulation(
    n_calls: int = 100_000, seed: int = 42
) -> Tuple[BenchmarkSummary, AuditLedger]:
    """Run an end-to-end deterministic simulation and return summary + ledger."""
    engine = SafetyEngine()
    summary = engine.run_batch(iter_calls(n_calls=n_calls, seed=seed))
    return summary, engine.ledger
