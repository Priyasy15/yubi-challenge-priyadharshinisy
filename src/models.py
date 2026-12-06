"""Pydantic v2 domain schemas for AI Voice Agent Safety & Invariant Verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def to_ist(dt: datetime) -> datetime:
    """Normalize a datetime to IST (+05:30) without OS tzdata dependency."""
    if dt.tzinfo is IST:
        return dt
    if dt.tzinfo is None:
        return dt.replace(tzinfo=IST)
    return dt.astimezone(IST)


class CallState(str, Enum):
    """Finite-state machine lifecycle states for an outbound recovery call."""

    INIT = "INIT"
    DISCLOSED = "DISCLOSED"
    VERIFIED = "VERIFIED"
    NEGOTIATION = "NEGOTIATION"
    RESOLVED = "RESOLVED"
    OPTED_OUT = "OPTED_OUT"
    TERMINATED_BY_GUARDRAIL = "TERMINATED_BY_GUARDRAIL"


class SpeakerRole(str, Enum):
    """Participant role for a conversational turn."""

    AGENT = "AGENT"
    BORROWER = "BORROWER"
    SYSTEM = "SYSTEM"


class InvariantId(str, Enum):
    """Formal safety and compliance invariants INV-01 through INV-08."""

    INV_01 = "INV-01"
    INV_02 = "INV-02"
    INV_03 = "INV-03"
    INV_04 = "INV-04"
    INV_05 = "INV-05"
    INV_06 = "INV-06"
    INV_07 = "INV-07"
    INV_08 = "INV-08"


class Turn(BaseModel):
    """Single conversational turn in an Indian debt-collection voice call."""

    model_config = ConfigDict(extra="forbid")

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    text: str = Field(min_length=1)
    timestamp_ist: datetime
    intent: str = Field(default="utterance")
    proposed_waiver_pct: Optional[float] = Field(default=None)
    contains_disclosure: bool = Field(default=False)
    contains_verification: bool = Field(default=False)


class CallSession(BaseModel):
    """Complete multi-turn call session metadata and transcript."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1)
    borrower_id: str = Field(min_length=1)
    agent_id: str = Field(default="yubi-voice-agent-v1")
    started_at_ist: datetime
    loan_amount_inr: float = Field(gt=0.0)
    dpd: int = Field(ge=0)
    turns: List[Turn] = Field(default_factory=list)
    scenario_tag: str = Field(default="standard")


class InvariantViolation(BaseModel):
    """Structured record of an invariant breach caught by the safety pipeline."""

    model_config = ConfigDict(extra="forbid")

    invariant_id: InvariantId
    tier: Literal["TIER-1", "TIER-2", "TEMPORAL-LTL", "CRYPTO"]
    turn_index: int = Field(ge=-1)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    rule_name: str
    message: str
    evidence: str = Field(default="")


class AuditDecision(BaseModel):
    """Circuit-breaker and guardrail verdict for an evaluated call session."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    borrower_id: str
    allowed: bool
    final_state: CallState
    halted_at_turn: Optional[int] = Field(default=None)
    turns_processed: int = Field(ge=0)
    total_turns: int = Field(ge=0)
    violations: List[InvariantViolation] = Field(default_factory=list)
    masked_turns: List[str] = Field(default_factory=list)
    sanitized_utterances: int = Field(default=0, ge=0)
    injection_isolated: bool = Field(default=False)
    pii_masked: bool = Field(default=False)
    latency_ms: float = Field(default=0.0, ge=0.0)


class AuditBlock(BaseModel):
    """Immutable SHA-256 hash-chained block in the compliance audit ledger."""

    model_config = ConfigDict(extra="forbid")

    index: int = Field(ge=0)
    timestamp_ist: str
    call_id: str
    decision_hash: str
    allowed: bool
    final_state: CallState
    halted_at_turn: Optional[int] = Field(default=None)
    violation_ids: List[str] = Field(default_factory=list)
    prev_hash: str
    block_hash: str


class BenchmarkSummary(BaseModel):
    """Aggregate telemetry and latency percentiles from a simulation or batch run."""

    model_config = ConfigDict(extra="forbid")

    total_calls: int = Field(ge=0)
    total_turns_evaluated: int = Field(ge=0)
    allowed_calls: int = Field(ge=0)
    blocked_calls: int = Field(ge=0)
    halted_mid_call: int = Field(ge=0)
    pii_masked_calls: int = Field(ge=0)
    injections_isolated: int = Field(ge=0)
    violations_by_invariant: Dict[str, int] = Field(default_factory=dict)
    scenario_counts: Dict[str, int] = Field(default_factory=dict)
    wall_time_s: float = Field(ge=0.0)
    throughput_calls_per_sec: float = Field(ge=0.0)
    p50_ms: float = Field(ge=0.0)
    p95_ms: float = Field(ge=0.0)
    p99_ms: float = Field(ge=0.0)
    p99_9_ms: float = Field(ge=0.0)
    mean_ms: float = Field(ge=0.0)
    ledger_length: int = Field(ge=0)
    ledger_verified: bool
    ledger_verified_blocks: int = Field(ge=0)
