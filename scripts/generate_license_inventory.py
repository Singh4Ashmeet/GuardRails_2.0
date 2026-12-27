"""Generate a dependency/license inventory for release review.

The script reads declared Python requirements, installed JavaScript package
metadata, and Cargo metadata. Missing license metadata is retained as
``UNKNOWN`` so the release cannot silently assume MIT or Apache-2.0.
"""
from __future__ import annotations

import json
import re
import subprocess
from importlib import metadata
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def python_inventory() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for raw_line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)(?:\[[^]]+\])?([<>=!~].*)?$", line)
        if not match:
            items.append({"name": line, "version": "DECLARED", "license": "UNKNOWN"})
            continue
        name = match.group(1)
        try:
            distribution = metadata.distribution(name)
            version = distribution.version
            raw_license = distribution.metadata.get("License", "")
            classifiers = [
                value.removeprefix("License :: ")
                for value in distribution.metadata.get_all("Classifier", [])
                if value.startswith("License :: ")
            ]
            license_name = raw_license.strip() or "; ".join(classifiers) or "UNKNOWN"
        except metadata.PackageNotFoundError:
            version = "NOT_INSTALLED"
            license_name = "UNKNOWN"
        items.append({"name": name, "version": version, "license": license_name})
    return items


def javascript_inventory() -> list[dict[str, str]]:
    node_modules = ROOT / "frontend" / "node_modules"
    items: dict[tuple[str, str], dict[str, str]] = {}
    if not node_modules.is_dir():
        return [{"name": "frontend dependencies", "version": "NOT_INSTALLED", "license": "UNKNOWN"}]
    for package_json in node_modules.glob("*/package.json"):
        _add_node_package(package_json, items)
    for package_json in node_modules.glob("@*/*/package.json"):
        _add_node_package(package_json, items)
    return sorted(items.values(), key=lambda item: item["name"])


def _add_node_package(package_json: Path, items: dict[tuple[str, str], dict[str, str]]) -> None:
    try:
        data = json.loads(package_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    name = data.get("name")
    version = data.get("version")
    if not name or not version:
        return
    license_value = data.get("license") or data.get("licenses") or "UNKNOWN"
    if isinstance(license_value, (dict, list)):
        license_value = json.dumps(license_value, sort_keys=True)
    items[(str(name), str(version))] = {
        "name": str(name),
        "version": str(version),
        "license": str(license_value),
    }


def rust_inventory() -> list[dict[str, str]]:
    cargo = "cargo.exe" if Path("C:/Users/Ashmeet Singh AI/.cargo/bin/cargo.exe").exists() else "cargo"
    try:
        result = subprocess.run(
            [cargo, "metadata", "--format-version", "1"],
            cwd=ROOT / "rust",
            check=True,
            capture_output=True,
            text=True,
        )
        packages: list[dict[str, Any]] = json.loads(result.stdout)["packages"]
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, KeyError):
        return [{"name": "Rust crates", "version": "UNAVAILABLE", "license": "UNKNOWN"}]
    return sorted(
        [
            {
                "name": str(package.get("name", "")),
                "version": str(package.get("version", "")),
                "license": str(package.get("license") or "UNKNOWN"),
            }
            for package in packages
        ],
        key=lambda item: item["name"],
    )


def main() -> int:
    payload = {
        "generated_by": "scripts/generate_license_inventory.py",
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "warning": "UNKNOWN license values require release review; no license is inferred.",
        "python": python_inventory(),
        "javascript": javascript_inventory(),
        "rust": rust_inventory(),
    }
    output = ROOT / "docs" / "THIRD_PARTY_LICENSES.json"
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {output} ({sum(len(value) for key, value in payload.items() if key in {'python', 'javascript', 'rust'})} packages)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

