"""Execute the v1 vectors through the installed PyO3 binding."""
from __future__ import annotations

import json
from pathlib import Path

try:
    import guardaxis_native
except ImportError as exc:  # pragma: no cover - environment dependent
    raise SystemExit("guardaxis_native is not installed; build rust/guardaxis-python first") from exc


def main() -> int:
    vector_path = Path(__file__).resolve().parents[1] / "conformance" / "v1" / "baseline.json"
    vectors = json.loads(vector_path.read_text(encoding="utf-8"))
    core = guardaxis_native.Core(vectors["tenant_id"], vectors["application_id"])
    failures: list[str] = []
    for case in vectors["cases"]:
        kind = case["kind"]
        if kind == "input":
            result = json.loads(core.inspect_input(case["message"]))
        elif kind == "output":
            result = json.loads(core.inspect_output(case["message"]))
        elif kind == "tool":
            result = json.loads(core.inspect_tool_call(case["tool_name"], json.dumps(case["arguments"])))
        elif kind == "auth":
            result = json.loads(
                core.authorize_action(
                    case["action"],
                    case["subject_id"],
                    case["resource"],
                    case["roles"],
                    case["required_evidence"],
                    case["evidence"],
                    case["explicit_denials"],
                )
            )
        else:
            failures.append(f"{case['id']}: unsupported kind {kind}")
            continue
        expected = case["expected"]
        observed = {key: result.get(key) for key in expected}
        if observed != expected:
            failures.append(f"{case['id']}: expected {expected}, observed {observed}")
    if failures:
        for failure in failures:
            print(failure)
        return 1
    print(f"Conformance passed: {len(vectors['cases'])} v1 cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

