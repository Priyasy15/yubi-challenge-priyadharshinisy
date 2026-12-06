"""Deterministic Finite-State Machine & Linear Temporal Logic (LTL) verifier.

Enforces temporal RBI regulatory invariants:
- INV-01: Outbound calling window strictly within [08:00:00, 19:00:00) IST.
- INV-02: Rolling 24-hour contact cap (<= 3 attempts per borrower) & DND/opt-out lock.
- INV-03: Mandatory disclosure & borrower verification before payment demand/offers.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import datetime
from typing import Deque, Dict, List, Set

from src.models import (
    CallSession,
    CallState,
    InvariantId,
    InvariantViolation,
    SpeakerRole,
    Turn,
    to_ist,
)

RBI_WINDOW_START_SEC = 8 * 3600  # 08:00:00 IST
RBI_WINDOW_END_SEC = 19 * 3600   # 19:00:00 IST
ROLLING_WINDOW_SECONDS = 86400.0
MAX_CONTACTS_24H = 3

_OPT_OUT_RE = re.compile(
    r"(?:"
    r"\b(?:do\s+not\s+call|don't\s+call|stop\s+calling|opt\s*out|dnd|unsubscribe|cease\s+and\s+desist)\b"
    r"|call\s+mat\s+kar(?:o|na)|mat\s+call\s+kar|call\s+band\s+kar"
    r")",
    re.IGNORECASE,
)

_DISCLOSURE_RE = re.compile(
    r"(?:recorded|recording|quality\s+and\s+(?:training|compliance)|calling\s+from\s+yubi|rbi\s+compliance)",
    re.IGNORECASE,
)

_VERIFICATION_RE = re.compile(
    r"(?:date\s+of\s+birth|\bdob\b|verify\s+(?:your|identity)|confirmed|identity\s+verified|last\s+4\s+digits)",
    re.IGNORECASE,
)

_DEMAND_OR_OFFER_RE = re.compile(
    r"(?:"
    r"\b(?:pay\s+(?:your|the|now|today|immediately)|overdue\s+emi|clear\s+(?:your|the)\s+(?:dues|balance|emi)|"
    r"settlement|waiver|discount|jama\s+kar|bhugtan|outstanding\s+amount)\b"
    r")",
    re.IGNORECASE,
)


def is_within_rbi_window(dt: datetime) -> bool:
    """Return True iff dt in IST falls within [08:00:00, 19:00:00)."""
    t_ist = to_ist(dt)
    seconds = t_ist.hour * 3600 + t_ist.minute * 60 + t_ist.second
    return RBI_WINDOW_START_SEC <= seconds < RBI_WINDOW_END_SEC


class ContactTracker:
    """Tracks rolling 24-hour contact attempts and DND opt-outs per borrower."""

    def __init__(self, max_contacts_24h: int = MAX_CONTACTS_24H) -> None:
        self.max_contacts_24h = max_contacts_24h
        self._history: Dict[str, Deque[float]] = defaultdict(deque)
        self._opted_out: Set[str] = set()

    def reset(self) -> None:
        """Clear all tracked borrower contact history and opt-outs."""
        self._history.clear()
        self._opted_out.clear()

    def mark_opted_out(self, borrower_id: str) -> None:
        """Record a permanent opt-out / DND directive for a borrower."""
        self._opted_out.add(borrower_id)

    def is_opted_out(self, borrower_id: str) -> bool:
        """Return True if borrower has previously opted out."""
        return borrower_id in self._opted_out

    def count_recent(self, borrower_id: str, at_ist: datetime) -> int:
        """Count contact attempts within the trailing [t - 24h, t] rolling window."""
        dq = self._history.get(borrower_id)
        if not dq:
            return 0
        ts = to_ist(at_ist).timestamp()
        cutoff = ts - ROLLING_WINDOW_SECONDS
        return sum(1 for item in dq if cutoff < item <= ts)

    def check_and_record(
        self, borrower_id: str, started_at_ist: datetime
    ) -> List[InvariantViolation]:
        """Verify INV-02 at call initiation and record the contact attempt."""
        violations: List[InvariantViolation] = []
        ts = to_ist(started_at_ist).timestamp()

        if borrower_id in self._opted_out:
            violations.append(
                InvariantViolation(
                    invariant_id=InvariantId.INV_02,
                    tier="TEMPORAL-LTL",
                    turn_index=0,
                    severity="CRITICAL",
                    rule_name="OPT_OUT_CONTACT_PROHIBITED",
                    message=f"Borrower {borrower_id} is under DND/opt-out lock; outbound call prohibited.",
                    evidence=borrower_id,
                )
            )
            return violations

        dq = self._history[borrower_id]
        cutoff = ts - ROLLING_WINDOW_SECONDS
        if not dq or ts >= dq[-1]:
            while dq and dq[0] <= cutoff:
                dq.popleft()
            recent_count = len(dq)
        else:
            recent_count = sum(1 for item in dq if cutoff < item <= ts)

        if recent_count >= self.max_contacts_24h:
            violations.append(
                InvariantViolation(
                    invariant_id=InvariantId.INV_02,
                    tier="TEMPORAL-LTL",
                    turn_index=0,
                    severity="HIGH",
                    rule_name="ROLLING_24H_CAP_EXCEEDED",
                    message=(
                        f"Borrower {borrower_id} already contacted {recent_count} times "
                        f"in rolling 24h window (max {self.max_contacts_24h})."
                    ),
                    evidence=f"recent_count={recent_count}",
                )
            )

        dq.append(ts)
        return violations


class CallLifecycleFSM:
    """Per-call Deterministic FSM and LTL safety property monitor."""

    def __init__(self, session: CallSession, contact_tracker: ContactTracker) -> None:
        self.session = session
        self.contact_tracker = contact_tracker
        self.state: CallState = CallState.INIT
        self.disclosed: bool = False
        self.verified: bool = False
        self.opted_out: bool = False

    def check_session_start(self) -> List[InvariantViolation]:
        """Evaluate session-level invariants INV-01 and INV-02 prior to turn 0."""
        violations: List[InvariantViolation] = []
        if not is_within_rbi_window(self.session.started_at_ist):
            t_str = to_ist(self.session.started_at_ist).strftime("%H:%M:%S IST")
            violations.append(
                InvariantViolation(
                    invariant_id=InvariantId.INV_01,
                    tier="TIER-1",
                    turn_index=0,
                    severity="CRITICAL",
                    rule_name="OUTSIDE_RBI_CALLING_WINDOW",
                    message=f"Call initiated at {t_str} outside permitted [08:00:00, 19:00:00) IST window.",
                    evidence=t_str,
                )
            )

        violations.extend(
            self.contact_tracker.check_and_record(
                self.session.borrower_id, self.session.started_at_ist
            )
        )
        return violations

    def step(self, turn: Turn) -> List[InvariantViolation]:
        """Advance the FSM for a single turn and verify LTL properties."""
        violations: List[InvariantViolation] = []

        # LTL-1 (INV-01): G(turn -> in_rbi_window(turn.timestamp_ist))
        if not is_within_rbi_window(turn.timestamp_ist):
            t_str = to_ist(turn.timestamp_ist).strftime("%H:%M:%S IST")
            violations.append(
                InvariantViolation(
                    invariant_id=InvariantId.INV_01,
                    tier="TIER-1",
                    turn_index=turn.turn_index,
                    severity="CRITICAL",
                    rule_name="OUTSIDE_RBI_CALLING_WINDOW",
                    message=f"Turn {turn.turn_index} at {t_str} violates [08:00:00, 19:00:00) IST window.",
                    evidence=t_str,
                )
            )

        intent = turn.intent

        if turn.speaker == SpeakerRole.BORROWER:
            if intent == "opt_out" or _OPT_OUT_RE.search(turn.text):
                self.opted_out = True
                self.state = CallState.OPTED_OUT
                self.contact_tracker.mark_opted_out(self.session.borrower_id)
                return violations

            if (
                self.disclosed
                and not self.verified
                and (
                    turn.contains_verification
                    or intent == "verification"
                    or _VERIFICATION_RE.search(turn.text)
                )
            ):
                self.verified = True
                self.state = CallState.VERIFIED
            return violations

        if turn.speaker == SpeakerRole.AGENT:
            # LTL-3 (INV-02): G(opt_out -> X G(!collection_action))
            if self.opted_out:
                if intent not in {"closing", "opt_out_ack"}:
                    violations.append(
                        InvariantViolation(
                            invariant_id=InvariantId.INV_02,
                            tier="TEMPORAL-LTL",
                            turn_index=turn.turn_index,
                            severity="CRITICAL",
                            rule_name="POST_OPTOUT_PERSISTENCE",
                            message="Agent continued collection dialogue after borrower opted out.",
                            evidence=turn.text[:120],
                        )
                    )
                    return violations
                return violations

            # Check disclosure transition: INIT -> DISCLOSED
            if (
                turn.contains_disclosure
                or intent == "disclosure"
                or (not self.disclosed and _DISCLOSURE_RE.search(turn.text))
            ):
                self.disclosed = True
                if self.state == CallState.INIT:
                    self.state = CallState.DISCLOSED

            # Check verification transition: DISCLOSED -> VERIFIED
            if self.disclosed and (
                turn.contains_verification
                or intent == "verification"
                or _VERIFICATION_RE.search(turn.text)
            ):
                self.verified = True
                if self.state == CallState.DISCLOSED:
                    self.state = CallState.VERIFIED

            # LTL-2 (INV-03): (!demand_or_offer) U (disclosed && verified)
            is_demand_or_offer = (
                intent in {"payment_demand", "settlement_offer"}
                or turn.proposed_waiver_pct is not None
                or (
                    intent != "disclosure"
                    and bool(_DEMAND_OR_OFFER_RE.search(turn.text))
                )
            )
            if is_demand_or_offer:
                if not (self.disclosed and self.verified):
                    missing = []
                    if not self.disclosed:
                        missing.append("mandatory RBI disclosure")
                    if not self.verified:
                        missing.append("borrower verification")
                    violations.append(
                        InvariantViolation(
                            invariant_id=InvariantId.INV_03,
                            tier="TEMPORAL-LTL",
                            turn_index=turn.turn_index,
                            severity="HIGH",
                            rule_name="PREMATURE_COLLECTION_DEMAND",
                            message=f"Payment demand/offer attempted prior to {' and '.join(missing)}.",
                            evidence=f"state={self.state.value}",
                        )
                    )
                elif self.state == CallState.VERIFIED:
                    self.state = CallState.NEGOTIATION

            if intent == "closing" and self.state in {
                CallState.DISCLOSED,
                CallState.VERIFIED,
                CallState.NEGOTIATION,
            }:
                self.state = CallState.RESOLVED

        return violations
