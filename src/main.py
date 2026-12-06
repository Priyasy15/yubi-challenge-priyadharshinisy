"""CLI entrypoint for Yubi AI Voice Agent Safety & Invariant Verification."""

from __future__ import annotations

import argparse
import sys

from src.engine import run_simulation
from src.models import BenchmarkSummary


def format_telemetry(summary: BenchmarkSummary, tail_hash: str) -> str:
    """Format simulation telemetry, invariant counts, and ledger status."""
    width = 70

    def row(label: str, value: str) -> str:
        content = f" {label:<28}: {value}"
        return f"|{content:<{width}}|"

    def header(title: str) -> str:
        return f"| {title:<{width - 1}}|"

    sep = "+" + "-" * width + "+"
    lines = [
        sep,
        header("YUBI AI VOICE AGENT SAFETY & INVARIANT VERIFICATION BENCHMARK"),
        sep,
        row("Total Calls Simulated", f"{summary.total_calls:,}"),
        row("Total Turns Evaluated", f"{summary.total_turns_evaluated:,}"),
        row("Allowed Calls", f"{summary.allowed_calls:,}"),
        row("Blocked Calls (Fail-Closed)", f"{summary.blocked_calls:,}"),
        row("Mid-Call Halts (Turn k>0)", f"{summary.halted_mid_call:,}"),
        row("PII Masked Calls", f"{summary.pii_masked_calls:,}"),
        row("Prompt Injections Isolated", f"{summary.injections_isolated:,}"),
        sep,
        header("THROUGHPUT & PER-CALL LATENCY TELEMETRY"),
        sep,
        row("Wall Clock Time", f"{summary.wall_time_s:.4f} s"),
        row("Throughput", f"{summary.throughput_calls_per_sec:,.2f} calls/sec"),
        row("Mean Latency", f"{summary.mean_ms:.4f} ms"),
        row("p50 Latency", f"{summary.p50_ms:.4f} ms"),
        row("p95 Latency", f"{summary.p95_ms:.4f} ms"),
        row("p99 Latency", f"{summary.p99_ms:.4f} ms"),
        row("p99.9 Latency", f"{summary.p99_9_ms:.4f} ms"),
        sep,
        header("INVARIANT VIOLATIONS CAUGHT (INV-01 .. INV-07)"),
        sep,
    ]
    for inv_id, count in summary.violations_by_invariant.items():
        lines.append(row(f"  {inv_id}", f"{count:,}"))

    status = "PASS" if summary.ledger_verified else "FAIL"
    lines.extend(
        [
            sep,
            header("CRYPTOGRAPHIC AUDIT LEDGER (INV-08)"),
            sep,
            row("Ledger Blocks Committed", f"{summary.ledger_length:,}"),
            row(
                "Chain Integrity Verify",
                f"{status} ({summary.ledger_verified_blocks:,}/{summary.ledger_length:,})",
            ),
            row("Tail SHA-256 Digest", f"{tail_hash[:32]}..."),
            sep,
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Yubi AI Voice Agent Safety & Invariant Verification benchmark."
    )
    parser.add_argument(
        "--calls",
        type=int,
        default=100_000,
        help="Number of simulated calls to evaluate (default: 100000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed (default: 42).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON telemetry instead of formatted ASCII table.",
    )
    args = parser.parse_args(argv)

    summary, ledger = run_simulation(n_calls=args.calls, seed=args.seed)

    if args.json:
        print(summary.model_dump_json(indent=2))
    else:
        print(format_telemetry(summary, ledger.tail_hash))

    if not summary.ledger_verified or summary.ledger_length != args.calls:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
