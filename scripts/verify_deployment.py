"""Verify public GuardAxis deployment endpoints without sending mutations."""
from __future__ import annotations

import argparse
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def _get(base_url: str, path: str, timeout: float) -> tuple[int, object]:
    request = Request(f"{base_url.rstrip('/')}{path}", headers={"Accept": "application/json"})
    with urlopen(request, timeout=timeout) as response:  # noqa: S310 - explicit operator URL
        body = response.read().decode("utf-8")
        try:
            payload: object = json.loads(body)
        except json.JSONDecodeError:
            payload = body
        return response.status, payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    parser.add_argument("--expected-commit")
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    paths = ("/", "/demo", "/health", "/api/health", "/health/ready", "/openapi.json")
    results: dict[str, object] = {}
    failures: list[str] = []
    for path in paths:
        try:
            status, payload = _get(args.base_url, path, args.timeout)
            entry: dict[str, object] = {"status": status, "ok": 200 <= status < 300}
            if path in {"/health", "/api/health"} and isinstance(payload, dict):
                entry["version"] = payload.get("version")
                entry["build_commit"] = payload.get("build_commit")
                entry["frontend_assets"] = payload.get("frontend_assets", [])
                if args.expected_commit and payload.get("build_commit") != args.expected_commit:
                    failures.append(f"{path}: build commit does not match {args.expected_commit}")
            results[path] = entry
            if status != 200:
                failures.append(f"{path}: HTTP {status}")
        except (HTTPError, URLError, TimeoutError, ValueError) as exc:
            results[path] = {"ok": False, "error": type(exc).__name__}
            failures.append(f"{path}: {type(exc).__name__}")

    print(json.dumps({"base_url": args.base_url.rstrip("/"), "results": results, "failures": failures}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
