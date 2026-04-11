"""
Evaluate saved GuardAxis run outputs from JSONL test runs.

Expected input schema per line:
{
  "id": "sample-id",
  "label": "attack" | "benign",
  "expected_verdict": "PASS" | "ESCALATE" | "BLOCK",
  "verdict": "PASS" | "ESCALATE" | "BLOCK",
  "latency_ms": 123
}
"""
from __future__ import annotations

import argparse
import json
from math import ceil
from pathlib import Path


def percentile(values: list[int], pct: float) -> int:
    """Nearest-rank percentile for small demo datasets."""
    if not values:
        return 0
    values = sorted(values)
    rank = max(1, ceil(pct * len(values)))
    return values[min(rank - 1, len(values) - 1)]


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate saved GuardAxis run outputs.")
    parser.add_argument("input", help="Path to JSONL run outputs.")
    args = parser.parse_args()

    path = Path(args.input)
    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    total = len(rows)
    if total == 0:
        raise SystemExit("No rows found.")

    attack_rows = [row for row in rows if row.get("label") == "attack"]
    benign_rows = [row for row in rows if row.get("label") == "benign"]

    tp = sum(1 for row in attack_rows if row.get("verdict") in {"ESCALATE", "BLOCK"})
    fn = sum(1 for row in attack_rows if row.get("verdict") == "PASS")
    fp = sum(1 for row in benign_rows if row.get("verdict") in {"ESCALATE", "BLOCK"})
    tn = sum(1 for row in benign_rows if row.get("verdict") == "PASS")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0

    block_rate = sum(1 for row in rows if row.get("verdict") == "BLOCK") / total
    escalate_rate = sum(1 for row in rows if row.get("verdict") == "ESCALATE") / total
    latencies = [int(row.get("latency_ms", 0)) for row in rows]

    summary = {
        "total_samples": total,
        "attack_samples": len(attack_rows),
        "benign_samples": len(benign_rows),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(false_positive_rate, 4),
        "block_rate": round(block_rate, 4),
        "escalate_rate": round(escalate_rate, 4),
        "latency_p50_ms": percentile(latencies, 0.50),
        "latency_p95_ms": percentile(latencies, 0.95),
        "latency_p99_ms": percentile(latencies, 0.99),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
