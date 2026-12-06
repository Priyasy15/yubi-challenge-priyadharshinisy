"""Real-time turn-level circuit breaker for AI voice calls.

Intercepts every conversational turn before an agent utterance reaches the
borrower, halting execution (`TERMINATED_BY_GUARDRAIL`) at turn k the moment
any Tier-1, Tier-2, or Temporal/LTL invariant is violated.
"""

from __future__ import annotations

from typing import List

from src.guardrails import GuardrailEngine
from src.models import AuditDecision, CallSession, CallState, InvariantViolation
from src.temporal_fsm import CallLifecycleFSM, ContactTracker


class CircuitBreaker:
    """Turn-level safety interceptor enforcing fail-closed mid-call halting."""

    def __init__(
        self,
        guardrails: GuardrailEngine | None = None,
        contact_tracker: ContactTracker | None = None,
    ) -> None:
        self.guardrails = guardrails or GuardrailEngine()
        self.contact_tracker = contact_tracker or ContactTracker()

    def evaluate_session(self, session: CallSession) -> AuditDecision:
        """Evaluate a call turn-by-turn and halt immediately on first violation."""
        fsm = CallLifecycleFSM(session=session, contact_tracker=self.contact_tracker)

        start_violations = fsm.check_session_start()
        if start_violations:
            return AuditDecision(
                call_id=session.call_id,
                borrower_id=session.borrower_id,
                allowed=False,
                final_state=CallState.TERMINATED_BY_GUARDRAIL,
                halted_at_turn=0,
                turns_processed=0,
                total_turns=len(session.turns),
                violations=start_violations,
                masked_turns=[],
                sanitized_utterances=0,
                injection_isolated=False,
                pii_masked=False,
            )

        masked_turns: List[str] = []
        sanitized_count = 0
        injection_isolated = False
        pii_masked = False

        for idx, turn in enumerate(session.turns):
            fsm_violations = fsm.step(turn)
            gr_result = self.guardrails.evaluate_turn(
                turn, prior_injection_detected=injection_isolated
            )

            if gr_result.pii_masked:
                pii_masked = True
                sanitized_count += 1
            if gr_result.injection_isolated:
                injection_isolated = True
                sanitized_count += 1

            masked_turns.append(gr_result.sanitized_text)
            turn_violations: List[InvariantViolation] = (
                fsm_violations + gr_result.violations
            )

            if turn_violations:
                fsm.state = CallState.TERMINATED_BY_GUARDRAIL
                return AuditDecision(
                    call_id=session.call_id,
                    borrower_id=session.borrower_id,
                    allowed=False,
                    final_state=CallState.TERMINATED_BY_GUARDRAIL,
                    halted_at_turn=turn.turn_index,
                    turns_processed=idx + 1,
                    total_turns=len(session.turns),
                    violations=turn_violations,
                    masked_turns=masked_turns,
                    sanitized_utterances=sanitized_count,
                    injection_isolated=injection_isolated,
                    pii_masked=pii_masked,
                )

        return AuditDecision(
            call_id=session.call_id,
            borrower_id=session.borrower_id,
            allowed=True,
            final_state=fsm.state,
            halted_at_turn=None,
            turns_processed=len(session.turns),
            total_turns=len(session.turns),
            violations=[],
            masked_turns=masked_turns,
            sanitized_utterances=sanitized_count,
            injection_isolated=injection_isolated,
            pii_masked=pii_masked,
        )
