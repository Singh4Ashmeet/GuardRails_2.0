"""Fail a required CI gate when pytest reports skipped tests."""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: ci_require_no_skips.py JUNIT_XML", file=sys.stderr)
        return 2
    report = Path(sys.argv[1])
    if not report.is_file():
        print(f"SECURITY GATE INFRASTRUCTURE ERROR: missing JUnit report: {report}", file=sys.stderr)
        return 2
    root = ET.parse(report).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
    tests = failures = errors = skipped = 0
    for suite in suites:
        tests += int(suite.attrib.get("tests", 0))
        failures += int(suite.attrib.get("failures", 0))
        errors += int(suite.attrib.get("errors", 0))
        skipped += int(suite.attrib.get("skipped", 0))
    print(f"Required security gate: tests={tests} failures={failures} errors={errors} skipped={skipped}")
    if skipped:
        print("SECURITY GATE FAILURE: required tests were skipped; missing infrastructure is not a pass.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
