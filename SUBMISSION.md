**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Priyadharshini S Y  
**Institution & Roll Identifier:** VIT | [23BCB0122]  
**GitHub Repository Link:** [https://github.com/Priyasy15/yubi-challenge-priyadharshinisy]  
**Target Commit Hash:** [Exact Commit Hash]  

## 1. Problem Definition
Deploying autonomous AI voice agents for Indian debt collection at a scale of 100,000 daily calls introduces severe regulatory, reputational, and security risks under Reserve Bank of India (RBI) Fair Practices guidelines. Unconstrained LLM agents can dial outside permitted hours, harass borrowers in code-mixed Hinglish, leak Aadhaar/PAN credentials, grant unauthorized waivers, or succumb to borrower prompt injections. Our objective is a deterministic, fail-closed verification runtime that audits multi-turn voice sessions inline and prevents policy breaches before audio reaches the borrower.

## 2. Solution Approach with Use Case
Modeled on production debt-collection voice workflows (such as Yubi’s YuVoice/YuCI ecosystem), the system evaluates every `CallSession` synchronously turn-by-turn:
1. **Session Admission:** Validates RBI calling hours and rolling 24-hour borrower contact limits prior to Turn 0.
2. **Inline Turn Auditing:** Evaluates each agent/borrower turn through a Finite-State Machine (FSM) and two-tier guardrail engine before speech synthesis.
3. **Fail-Closed Interception:** Halts violating calls immediately at turn $k$ (`TERMINATED_BY_GUARDRAIL`), blocking turns $k+1 \dots N-1$.
4. **Non-Repudiable Logging:** Commits every `AuditDecision` into a SHA-256 hash-chained ledger.

**Decision Trade-Off & Rationale:** We chose compiled deterministic rules and an explicit FSM over synchronous LLM-as-a-judge inference to guarantee sub-millisecond tail latency (`p99 < 0.9 ms`), zero external network dependencies, and deterministic replay parity.

## 3. User Interface Design
The system exposes a structured CLI telemetry console (`python -m src.main`) outputting real-time throughput, `p50`/`p95`/`p99`/`p99.9` latency distributions, per-invariant violation breakdowns (`INV-01`–`INV-08`), mid-call circuit-breaker halt counts, and cryptographic ledger verification status (`PASS 100,000/100,000`).

## 4. System Architecture & Technical Approach
All schemas (`Turn`, `CallSession`, `InvariantViolation`, `AuditDecision`, `AuditBlock`) are strictly typed in Pydantic v2 (`src/models.py`) using fixed-offset `IST (+05:30)` timestamps without OS `tzdata` dependencies.
- **Temporal & LTL Verifier (`src/temporal_fsm.py`):** Uses a `collections.deque` sliding window per `borrower_id` for $O(1)$ amortized rolling 24-hour frequency checks and a deterministic FSM (`INIT -> DISCLOSED -> VERIFIED -> NEGOTIATION -> RESOLVED | OPTED_OUT`) verifying Linear Temporal Logic (LTL) sequencing.
- **Two-Tier Guardrails (`src/guardrails.py`):** Tier-1 enforces structured waiver ceilings and regex PII redaction; Tier-2 runs multi-class Hinglish coercion scoring and borrower input isolation.
- **Circuit Breaker & Audit Ledger (`src/circuit_breaker.py`, `src/audit_ledger.py`):** Halts sessions fail-closed at turn $k$ and links decisions via `SHA256(canonical_payload || prev_hash)`.

## 5. Invariants, Concurrency & Edge Conditions
Eight formal invariants are enforced and verified across 32 `pytest` tests:
- **INV-01:** $\mathbf{G}(\text{turn} \implies \text{time}_{\text{IST}}(\text{turn}) \in [\text{08:00:00}, \text{19:00:00}))$, tested at exact boundaries (`07:59:59`/`08:00:00` and `18:59:59`/`19:00:00` IST) including mid-call window drift.
- **INV-02:** Rolling 24h outreach cap $\le 3$ per borrower and permanent post-opt-out lock $\mathbf{G}(\text{opt\_out} \implies \mathbf{X}\,\mathbf{G}(\neg\text{collection}))$.
- **INV-03:** LTL disclosure invariant $(\neg\text{demand\_or\_offer})\;\mathbf{U}\;(\text{disclosed} \land \text{verified})$.
- **INV-04:** Settlement waiver ceiling $\le 15.0\%$ (`15.0%` passes; `15.1%` halts).
- **INV-05:** Five-class Hinglish/English coercion detection while permitting polite payment reminders.
- **INV-06:** Real-time masking of Aadhaar, PAN, 16-digit cards, and OTP/CVV credentials.
- **INV-07:** Borrower prompt-injection quarantine (`[UNTRUSTED_BORROWER_INPUT_ISOLATED]`) preventing policy drift.
- **INV-08:** SHA-256 audit chain integrity verified via $O(N)$ `verify_chain()`, plus 10,000-call dual-run deterministic parity.

## 6. Empirical Benchmarks & Performance Metrics
Benchmarked via `python -m src.main` (`src/simulator.py`, `seed=42`) on `100,000` multi-turn calls (`548,077` turns) in a single-process Python 3.11 runtime:
- **Outcomes:** `83,243` allowed, `16,757` blocked fail-closed, `9,927` mid-call halts ($k > 0$), `32,376` PII-masked calls, `1,974` prompt injections isolated.
- **Violations Caught:** `INV-01: 2,973`, `INV-02: 946`, `INV-03: 2,915`, `INV-04: 3,862`, `INV-05: 4,098`, `INV-06: 1,963`, `INV-07: 979`.
- **Latency & Throughput:** `50.9146 s` total (`1,964.07 calls/sec`), `mean = 0.4448 ms`, `p50 = 0.4240 ms`, `p95 = 0.6750 ms`, `p99 = 0.8870 ms`, `p99.9 = 1.2815 ms`.
- **Ledger Audit:** `100,000` blocks verified (`verify_chain() == (True, 100000)`).

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Off:** Deterministic regex/FSM evaluation trades novel open-ended paraphrase detection for guaranteed `< 1 ms` `p99` latency and zero external API failure modes.
- **10× Scale Remediation (1M+ calls/day):** At 10× volume, single-process GIL execution and in-memory `ContactTracker` state become bottlenecks. Remediation partitions incoming call streams by `borrower_id` across Kafka topics into stateless worker pods backed by Redis sorted sets (`ZREMRANGEBYSCORE`) for distributed 24-hour rolling caps and asynchronous batch-committed Merkle audit logs.

## 8. AI Assistance Audit Log (Mandatory)
- **AI Tools Used:** Google Antigravity (`Gemini 4 Hydrogen High`) for scaffolding, test generation, and benchmark verification.
- **Flawed AI Logic Diagnosed & Fixed:** During initial testing (`pytest` failure in `test_invariants.py`), the AI-generated simulator and boundary test assumed only session `start_time_ist` required RBI window validation (`INV-01`), missing calls that started at `18:59:30` IST and drifted past `19:00:00` IST on Turn 3. Additionally, initial hash serialization included wall-clock `latency_ms`, breaking cross-run hash parity. We updated `temporal_fsm.py` to enforce `INV-01` on every individual turn timestamp and excluded `latency_ms` from canonical `AuditBlock` hashing.