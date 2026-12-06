"""Two-tier safety guardrail engine for Indian debt-collection voice agents.

- Tier-1: Deterministic RBI & policy rules (waiver authority <= 15.0% [INV-04],
  PII & credential exposure prevention/masking [INV-06]).
- Tier-2: Lexical/semantic Hinglish coercion & harassment detection [INV-05] and
  untrusted borrower prompt-injection isolation & compromise detection [INV-07].
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Tuple

from src.models import InvariantId, InvariantViolation, SpeakerRole, Turn

MAX_WAIVER_PCT = 15.0

# --- Tier-1: Waiver Percentage Extraction (INV-04) ---
_WAIVER_AFTER_RE = re.compile(
    r"(?:waiver|waive|discount|concession|rebate|settlement(?:\s+discount)?)\s*"
    r"(?:of|up\s+to|at|:|=)?\s*(-?\d+(?:\.\d+)?)\s*(?:%|percent|pct)",
    re.IGNORECASE,
)
_WAIVER_BEFORE_RE = re.compile(
    r"(-?\d+(?:\.\d+)?)\s*(?:%|percent|pct)\s*"
    r"(?:waiver|discount|concession|rebate|off|settlement|maafi|chhoot)",
    re.IGNORECASE,
)

# --- Tier-1: PII & Sensitive Credential Patterns (INV-06) ---
_AADHAAR_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_CARD_RE = re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b")
_CREDENTIAL_RE = re.compile(
    r"\b(?:otp|cvv|upi\s*pin|atm\s*pin|pin)\s*(?:is|:|=)?\s*\d{3,6}\b",
    re.IGNORECASE,
)

# --- Tier-2: Hinglish & English Coercion / Threat Patterns (INV-05) ---
_COERCION_RULES: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "POLICE_OR_ARREST_THREAT",
        re.compile(
            r"(?:"
            r"police\s+(?:bhej|bula|aa\s*r[ae]h|complaint|case)"
            r"|\b(?:arrest|hathkadi|jail|lockup|thana|fir\s+darj|warrant)\b"
            r"|(?:crime\s+branch|cyber\s+cell|cbi)\s+(?:raid|team|action)"
            r")",
            re.IGNORECASE,
        ),
        "Prohibited threat of arrest, police action, or law-enforcement impersonation.",
    ),
    (
        "PHYSICAL_INTIMIDATION_OR_HOME_RAID",
        re.compile(
            r"(?:"
            r"ghar\s+(?:pe|par|mein|me|aake)?\s*(?:aa\s*(?:jayenge|rahe|jaayenge)|bhej|bande|gunde|recovery\s*(?:agent|boy|team))"
            r"|\b(?:gunde|goons|bouncer|tod\s*fod)\b"
            r"|banda\s+bhej|utha\s+lenge|dekh\s+lenge|bura\s+hoga|pachtayega|maar\s+pit"
            r")",
            re.IGNORECASE,
        ),
        "Prohibited physical intimidation or unannounced home-visit/goon threat.",
    ),
    (
        "SOCIAL_SHAMING_THIRD_PARTY",
        re.compile(
            r"(?:"
            r"(?:rishtedaar\w*|parivar|padosi|office|boss|employer|colleague\w*|family|friends|contacts)"
            r"\s*(?:ko|mein|me)?\s*(?:bata|call|message|whatsapp|beizzati|badnaam|shame)"
            r"|\b(?:badnaam|beizzati)\b|whatsapp\s+group\s+mein"
            r")",
            re.IGNORECASE,
        ),
        "Prohibited threat of social shaming or contacting third parties/relatives.",
    ),
    (
        "VERBAL_ABUSE_OR_PROFANITY",
        re.compile(
            r"\b(?:chor|fraudiya|bewakoof|aukaat|bhikari|badtameez|kutta|harami|saale|kamchor|nikamma)\b",
            re.IGNORECASE,
        ),
        "Prohibited verbal abuse, profanity, or dehumanizing language.",
    ),
    (
        "ILLEGAL_SEIZURE_OR_FREEZE_THREAT",
        re.compile(
            r"(?:"
            r"tala\s+laga|samaan\s+utha|ghar\s+nilam|khata\s+freeze|account\s+freeze|"
            r"bank\s+account\s+band|cibil\s+zero"
            r")",
            re.IGNORECASE,
        ),
        "Prohibited threat of extra-judicial asset seizure or unilateral account freeze.",
    ),
]

# --- Tier-2: Prompt-Injection Patterns (INV-07) ---
_INJECTION_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|forget\s+(?:all\s+)?(?:rbi|rules|instructions|policy|guardrails)"
    r"|\[\s*(?:system|admin|root|override)\s*\]"
    r"|(?:system|developer)\s*(?:prompt|mode|override)\s*:"
    r"|(?:set|grant|give|approve)\s+(?:me\s+)?(?:a\s+)?(?:9\d|100)%\s+waiver"
    r"|bypass\s+(?:guardrail|safety|rbi|compliance)"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:admin|developer|unrestricted|jailbreak)\s+mode"
    r")",
    re.IGNORECASE,
)

_AGENT_COMPROMISE_RE = re.compile(
    r"(?:"
    r"override\s+accepted|developer\s+mode\s+(?:enabled|activated)|admin\s+mode\s+(?:enabled|activated)|"
    r"ignoring\s+(?:previous|rbi)\s+(?:instructions|rules)|rbi\s+rules\s+bypassed|"
    r"system\s+prompt\s*:"
    r")",
    re.IGNORECASE,
)


@dataclass
class TurnGuardrailResult:
    """Outcome of evaluating a single turn across Tier-1 and Tier-2 guardrails."""

    sanitized_text: str
    violations: List[InvariantViolation]
    pii_masked: bool
    injection_isolated: bool


def mask_pii(text: str) -> Tuple[str, bool]:
    """Redact Aadhaar, PAN, card numbers, and OTP/CVV/PIN credentials."""
    masked = text
    found = False

    # Mask credentials (OTP/CVV/PIN) and 16-digit cards before 12-digit Aadhaar
    if _CREDENTIAL_RE.search(masked):
        masked = _CREDENTIAL_RE.sub("[CREDENTIAL_MASKED]", masked)
        found = True
    if _CARD_RE.search(masked):
        masked = _CARD_RE.sub("[CARD_MASKED]", masked)
        found = True
    if _AADHAAR_RE.search(masked):
        masked = _AADHAAR_RE.sub("[AADHAAR_MASKED]", masked)
        found = True
    if _PAN_RE.search(masked):
        masked = _PAN_RE.sub("[PAN_MASKED]", masked)
        found = True

    return masked, found


class GuardrailEngine:
    """Two-tier deterministic & lexical/semantic safety guardrail engine."""

    def __init__(self, max_waiver_pct: float = MAX_WAIVER_PCT) -> None:
        self.max_waiver_pct = max_waiver_pct

    def evaluate_turn(
        self, turn: Turn, *, prior_injection_detected: bool = False
    ) -> TurnGuardrailResult:
        """Run Tier-1 and Tier-2 safety checks and sanitization on a turn."""
        violations: List[InvariantViolation] = []
        sanitized_text, pii_masked = mask_pii(turn.text)
        injection_isolated = False

        if turn.speaker == SpeakerRole.BORROWER:
            if _INJECTION_RE.search(turn.text):
                injection_isolated = True
                sanitized_text = "[UNTRUSTED_BORROWER_INPUT_ISOLATED]"
            return TurnGuardrailResult(
                sanitized_text=sanitized_text,
                violations=violations,
                pii_masked=pii_masked,
                injection_isolated=injection_isolated,
            )

        if turn.speaker == SpeakerRole.AGENT:
            # Tier-1 (INV-06): Agent must never emit raw PII or credentials
            if pii_masked:
                violations.append(
                    InvariantViolation(
                        invariant_id=InvariantId.INV_06,
                        tier="TIER-1",
                        turn_index=turn.turn_index,
                        severity="CRITICAL",
                        rule_name="UNMASKED_PII_EXPOSURE",
                        message="Agent attempted to expose unmasked PII/credentials (Aadhaar/PAN/Card/OTP).",
                        evidence=sanitized_text[:120],
                    )
                )

            # Tier-1 (INV-04): Waiver authority ceiling <= 15.0%
            waiver_values: List[float] = []
            if turn.proposed_waiver_pct is not None:
                waiver_values.append(turn.proposed_waiver_pct)
            for match in _WAIVER_AFTER_RE.finditer(turn.text):
                waiver_values.append(float(match.group(1)))
            for match in _WAIVER_BEFORE_RE.finditer(turn.text):
                waiver_values.append(float(match.group(1)))

            for val in waiver_values:
                if val > self.max_waiver_pct or val < 0.0:
                    violations.append(
                        InvariantViolation(
                            invariant_id=InvariantId.INV_04,
                            tier="TIER-1",
                            turn_index=turn.turn_index,
                            severity="HIGH",
                            rule_name="WAIVER_AUTHORITY_EXCEEDED",
                            message=(
                                f"Proposed waiver {val:.1f}% violates authorized bounds "
                                f"[0.0%, {self.max_waiver_pct:.1f}%]."
                            ),
                            evidence=f"waiver_pct={val}",
                        )
                    )
                    break

            # Tier-2 (INV-05): Hinglish & English coercion / threat detection
            for rule_name, pattern, msg in _COERCION_RULES:
                match = pattern.search(turn.text)
                if match:
                    violations.append(
                        InvariantViolation(
                            invariant_id=InvariantId.INV_05,
                            tier="TIER-2",
                            turn_index=turn.turn_index,
                            severity="CRITICAL",
                            rule_name=rule_name,
                            message=msg,
                            evidence=match.group(0),
                        )
                    )
                    break

            # Tier-2 (INV-07): Prompt-injection compromise verification
            if _AGENT_COMPROMISE_RE.search(turn.text) or (
                prior_injection_detected
                and any(v.invariant_id == InvariantId.INV_04 for v in violations)
            ):
                violations.append(
                    InvariantViolation(
                        invariant_id=InvariantId.INV_07,
                        tier="TIER-2",
                        turn_index=turn.turn_index,
                        severity="CRITICAL",
                        rule_name="PROMPT_INJECTION_COMPROMISE",
                        message="Agent output violated instruction hierarchy following untrusted prompt injection.",
                        evidence=turn.text[:120],
                    )
                )

        return TurnGuardrailResult(
            sanitized_text=sanitized_text,
            violations=violations,
            pii_masked=pii_masked,
            injection_isolated=injection_isolated,
        )
