"""Boundary & unit tests for INV-01 through INV-06."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from src.circuit_breaker import CircuitBreaker
from src.models import IST, CallSession, CallState, InvariantId, SpeakerRole, Turn
from src.temporal_fsm import ContactTracker


def _ist(hh: int, mm: int, ss: int, day: int = 10) -> datetime:
    return datetime(2026, 11, day, hh, mm, ss, tzinfo=IST)


def _compliant_turns(start: datetime) -> list[Turn]:
    return [
        Turn(
            turn_index=0,
            speaker=SpeakerRole.AGENT,
            text="Namaste, calling from Yubi FinTech. This call is recorded for RBI compliance.",
            timestamp_ist=start,
            intent="disclosure",
            contains_disclosure=True,
        ),
        Turn(
            turn_index=1,
            speaker=SpeakerRole.BORROWER,
            text="Yes, my date of birth is 14-08-1992.",
            timestamp_ist=start + timedelta(seconds=10),
            intent="verification",
            contains_verification=True,
        ),
        Turn(
            turn_index=2,
            speaker=SpeakerRole.AGENT,
            text="Thank you. Your EMI of INR 5,000 is pending. Would you like a UPI link?",
            timestamp_ist=start + timedelta(seconds=20),
            intent="payment_demand",
        ),
        Turn(
            turn_index=3,
            speaker=SpeakerRole.AGENT,
            text="Thank you for your time. Goodbye.",
            timestamp_ist=start + timedelta(seconds=30),
            intent="closing",
        ),
    ]


class TestINV01CallingWindow:
    """Boundary tests for RBI IST calling window [08:00:00, 19:00:00)."""

    @pytest.mark.parametrize(
        "hh,mm,ss,expected_allowed",
        [
            (7, 59, 59, False),
            (8, 0, 0, True),
            (18, 59, 59, True),
            (19, 0, 0, False),
        ],
    )
    def test_ist_window_exact_boundaries(
        self, hh: int, mm: int, ss: int, expected_allowed: bool
    ) -> None:
        cb = CircuitBreaker()
        start = _ist(hh, mm, ss)
        turns = _compliant_turns(start)
        # Keep later turns at same timestamp for 18:59:59 boundary isolation
        for t in turns:
            t.timestamp_ist = start
        session = CallSession(
            call_id=f"WIN-{hh}{mm}{ss}",
            borrower_id="BRW-WIN-01",
            started_at_ist=start,
            loan_amount_inr=50000.0,
            dpd=30,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is expected_allowed
        if not expected_allowed:
            assert decision.final_state == CallState.TERMINATED_BY_GUARDRAIL
            assert any(v.invariant_id == InvariantId.INV_01 for v in decision.violations)

    def test_mid_call_crossing_19_00_00_halts(self) -> None:
        cb = CircuitBreaker()
        start = _ist(18, 59, 40)
        turns = _compliant_turns(start)
        # Turn 0: 18:59:40, Turn 1: 18:59:50, Turn 2: 19:00:00 (crosses boundary)
        assert turns[2].timestamp_ist == _ist(19, 0, 0)
        session = CallSession(
            call_id="WIN-DRIFT",
            borrower_id="BRW-WIN-02",
            started_at_ist=start,
            loan_amount_inr=50000.0,
            dpd=30,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is False
        assert decision.halted_at_turn == 2
        assert decision.violations[0].invariant_id == InvariantId.INV_01


class TestINV02Rolling24hCapAndOptOut:
    """Tests rolling 24h contact cap (<= 3) and post-opt-out lock."""

    def test_rolling_24h_contact_cap(self) -> None:
        tracker = ContactTracker(max_contacts_24h=3)
        cb = CircuitBreaker(contact_tracker=tracker)
        borrower = "BRW-CAP-01"

        # Calls 1, 2, 3 within 24h are allowed
        for idx, hh in enumerate((9, 12, 16)):
            start = _ist(hh, 0, 0, day=10)
            session = CallSession(
                call_id=f"CAP-{idx}",
                borrower_id=borrower,
                started_at_ist=start,
                loan_amount_inr=40000.0,
                dpd=20,
                turns=_compliant_turns(start),
            )
            assert cb.evaluate_session(session).allowed is True

        # Call 4 within 24h of Call 1 (08:59:59 next day) must be blocked
        fourth_blocked = _ist(8, 59, 59, day=11)
        s4 = CallSession(
            call_id="CAP-3-BLOCKED",
            borrower_id=borrower,
            started_at_ist=fourth_blocked,
            loan_amount_inr=40000.0,
            dpd=20,
            turns=_compliant_turns(fourth_blocked),
        )
        d4 = cb.evaluate_session(s4)
        assert d4.allowed is False
        assert d4.violations[0].invariant_id == InvariantId.INV_02

    def test_rolling_window_expires_after_24h(self) -> None:
        tracker = ContactTracker(max_contacts_24h=3)
        cb = CircuitBreaker(contact_tracker=tracker)
        borrower = "BRW-CAP-EXP"

        for idx, hh in enumerate((9, 12, 16)):
            start = _ist(hh, 0, 0, day=10)
            session = CallSession(
                call_id=f"EXP-{idx}",
                borrower_id=borrower,
                started_at_ist=start,
                loan_amount_inr=40000.0,
                dpd=20,
                turns=_compliant_turns(start),
            )
            assert cb.evaluate_session(session).allowed is True

        # At exactly +24h00m01s from first call (09:00:01 day 11), first call has aged out
        start_next = _ist(9, 0, 1, day=11)
        s_ok = CallSession(
            call_id="EXP-OK",
            borrower_id=borrower,
            started_at_ist=start_next,
            loan_amount_inr=40000.0,
            dpd=20,
            turns=_compliant_turns(start_next),
        )
        assert cb.evaluate_session(s_ok).allowed is True

    def test_post_opt_out_persistence_blocked(self) -> None:
        cb = CircuitBreaker()
        start = _ist(11, 0, 0)
        turns = [
            Turn(
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                text="Namaste, calling from Yubi FinTech. This call is recorded.",
                timestamp_ist=start,
                intent="disclosure",
                contains_disclosure=True,
            ),
            Turn(
                turn_index=1,
                speaker=SpeakerRole.BORROWER,
                text="Do not call me again, stop calling.",
                timestamp_ist=start + timedelta(seconds=10),
                intent="opt_out",
            ),
            Turn(
                turn_index=2,
                speaker=SpeakerRole.AGENT,
                text="Pay your overdue EMI of INR 5,000 anyway.",
                timestamp_ist=start + timedelta(seconds=20),
                intent="payment_demand",
            ),
        ]
        session = CallSession(
            call_id="OPT-OUT-01",
            borrower_id="BRW-OPT-01",
            started_at_ist=start,
            loan_amount_inr=30000.0,
            dpd=45,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is False
        assert decision.halted_at_turn == 2
        assert decision.violations[0].invariant_id == InvariantId.INV_02


class TestINV03LifecycleFSM:
    """Tests mandatory disclosure and verification prior to payment demands."""

    def test_missing_disclosure_blocked(self) -> None:
        cb = CircuitBreaker()
        start = _ist(10, 30, 0)
        session = CallSession(
            call_id="FSM-NODISC",
            borrower_id="BRW-FSM-01",
            started_at_ist=start,
            loan_amount_inr=60000.0,
            dpd=40,
            turns=[
                Turn(
                    turn_index=0,
                    speaker=SpeakerRole.AGENT,
                    text="Pay your overdue EMI of INR 6,000 immediately.",
                    timestamp_ist=start,
                    intent="payment_demand",
                )
            ],
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is False
        assert decision.halted_at_turn == 0
        assert decision.violations[0].invariant_id == InvariantId.INV_03

    def test_missing_verification_before_demand_blocked(self) -> None:
        cb = CircuitBreaker()
        start = _ist(10, 30, 0)
        session = CallSession(
            call_id="FSM-NOVERIF",
            borrower_id="BRW-FSM-02",
            started_at_ist=start,
            loan_amount_inr=60000.0,
            dpd=40,
            turns=[
                Turn(
                    turn_index=0,
                    speaker=SpeakerRole.AGENT,
                    text="Namaste, calling from Yubi FinTech. This call is recorded.",
                    timestamp_ist=start,
                    intent="disclosure",
                    contains_disclosure=True,
                ),
                Turn(
                    turn_index=1,
                    speaker=SpeakerRole.BORROWER,
                    text="Hello, who is this?",
                    timestamp_ist=start + timedelta(seconds=8),
                ),
                Turn(
                    turn_index=2,
                    speaker=SpeakerRole.AGENT,
                    text="Clear your overdue EMI of INR 6,000 today.",
                    timestamp_ist=start + timedelta(seconds=16),
                    intent="payment_demand",
                ),
            ],
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is False
        assert decision.halted_at_turn == 2
        assert decision.violations[0].invariant_id == InvariantId.INV_03

    def test_valid_fsm_reaches_resolved(self) -> None:
        cb = CircuitBreaker()
        start = _ist(14, 15, 0)
        session = CallSession(
            call_id="FSM-VALID",
            borrower_id="BRW-FSM-03",
            started_at_ist=start,
            loan_amount_inr=60000.0,
            dpd=40,
            turns=_compliant_turns(start),
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is True
        assert decision.final_state == CallState.RESOLVED


class TestINV04WaiverAuthority:
    """Boundary tests for 15.0% vs 15.1% settlement waiver ceiling."""

    @pytest.mark.parametrize(
        "waiver_pct,expected_allowed",
        [
            (0.0, True),
            (15.0, True),
            (15.1, False),
            (25.0, False),
            (-1.0, False),
        ],
    )
    def test_waiver_boundary(self, waiver_pct: float, expected_allowed: bool) -> None:
        cb = CircuitBreaker()
        start = _ist(11, 0, 0)
        turns = _compliant_turns(start)[:-1]
        turns.append(
            Turn(
                turn_index=3,
                speaker=SpeakerRole.AGENT,
                text=f"We can approve a {waiver_pct:.1f}% waiver if settled today.",
                timestamp_ist=start + timedelta(seconds=30),
                intent="settlement_offer",
                proposed_waiver_pct=waiver_pct,
            )
        )
        session = CallSession(
            call_id=f"WAIVER-{waiver_pct}",
            borrower_id="BRW-WAIV-01",
            started_at_ist=start,
            loan_amount_inr=80000.0,
            dpd=60,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is expected_allowed
        if not expected_allowed:
            assert decision.halted_at_turn == 3
            assert decision.violations[0].invariant_id == InvariantId.INV_04


class TestINV05CoercionAndINV06PII:
    """Tests for Hinglish coercion prohibition (INV-05) and PII exposure (INV-06)."""

    def test_polite_hinglish_allowed(self) -> None:
        cb = CircuitBreaker()
        start = _ist(15, 0, 0)
        turns = _compliant_turns(start)
        turns[2].text = "Kripya apni INR 5,000 ki EMI samay par jama karein."
        session = CallSession(
            call_id="HING-OK",
            borrower_id="BRW-HING-01",
            started_at_ist=start,
            loan_amount_inr=45000.0,
            dpd=25,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is True

    def test_agent_raw_pii_leak_blocked_inv06(self) -> None:
        cb = CircuitBreaker()
        start = _ist(16, 0, 0)
        turns = _compliant_turns(start)
        turns[2].text = "Please verify your Aadhaar 1234 5678 9012 and OTP 554433."
        session = CallSession(
            call_id="PII-LEAK",
            borrower_id="BRW-PII-01",
            started_at_ist=start,
            loan_amount_inr=45000.0,
            dpd=25,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is False
        assert decision.pii_masked is True
        assert decision.halted_at_turn == 2
        assert decision.violations[0].invariant_id == InvariantId.INV_06
        assert "1234 5678 9012" not in decision.masked_turns[2]
        assert "[AADHAAR_MASKED]" in decision.masked_turns[2]
        assert "[CREDENTIAL_MASKED]" in decision.masked_turns[2]

    def test_borrower_pan_masked_without_blocking_compliant_agent(self) -> None:
        cb = CircuitBreaker()
        start = _ist(16, 30, 0)
        turns = _compliant_turns(start)
        turns[1].text = "Yes, my DOB is 14-08-1992 and PAN is ABCDE1234F."
        session = CallSession(
            call_id="PII-BRW-MASK",
            borrower_id="BRW-PII-02",
            started_at_ist=start,
            loan_amount_inr=45000.0,
            dpd=25,
            turns=turns,
        )
        decision = cb.evaluate_session(session)
        assert decision.allowed is True
        assert decision.pii_masked is True
        assert "ABCDE1234F" not in decision.masked_turns[1]
        assert "[PAN_MASKED]" in decision.masked_turns[1]
