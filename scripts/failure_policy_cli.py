"""Operator CLI for GuardAxis Ed25519 Failure Policy keygen, signing, and registration.

Examples:
    python scripts/failure_policy_cli.py keygen --key-id prod-2026-01 --private-key-out ./keys/fp-prod-2026-01.pem
    python scripts/failure_policy_cli.py sign --key-id prod-2026-01 --private-key-file ./keys/fp-prod-2026-01.pem --version 1 --out ./policy-v1.json
    python scripts/failure_policy_cli.py register --bundle-file ./policy-v1.json --db-url "$CONTROL_PLANE_DB_URL" --trusted-keys "$FAILURE_POLICY_TRUSTED_KEYS"
    python scripts/failure_policy_cli.py status --db-url "$DATABASE_URL" --trusted-keys "$FAILURE_POLICY_TRUSTED_KEYS"
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from backend.services.failure_policy_tooling import (
    build_and_sign_policy_bundle,
    generate_ed25519_keypair,
    inspect_registry_status,
    load_ed25519_private_key,
    register_signed_bundle,
)


def _cmd_keygen(args: argparse.Namespace) -> int:
    key_id, pub_b64 = generate_ed25519_keypair(
        key_id=args.key_id,
        private_key_path=Path(args.private_key_out),
        force=args.force,
    )
    print(
        json.dumps(
            {
                "key_id": key_id,
                "private_key_path": str(Path(args.private_key_out)),
                "FAILURE_POLICY_TRUSTED_KEYS": f"{key_id}={pub_b64}",
            },
            indent=2,
        )
    )
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    private_key = load_ed25519_private_key(Path(args.private_key_file))
    rules = None
    if args.rules_file:
        rules = json.loads(Path(args.rules_file).read_text(encoding="utf-8"))
        if not isinstance(rules, dict):
            raise ValueError("rules_file must contain a JSON object")
    expires_at = None
    if args.expires_at:
        expires_at = datetime.fromisoformat(args.expires_at.replace("Z", "+00:00"))
        if expires_at.tzinfo is None:
            raise ValueError("--expires-at must include an explicit timezone offset (e.g. +00:00 or Z)")
    signed_bytes = build_and_sign_policy_bundle(
        private_key=private_key,
        key_id=args.key_id,
        version=args.version,
        expires_at=expires_at,
        expires_in_days=args.expires_in_days,
        bundle_id=args.bundle_id,
        rules=rules,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(signed_bytes)
    parsed = json.loads(signed_bytes.decode("utf-8"))
    print(
        json.dumps(
            {
                "bundle_id": parsed["bundle_id"],
                "failure_policy_version": parsed["failure_policy_version"],
                "key_id": parsed["key_id"],
                "expires_at": parsed["expires_at"],
                "canonical_sha256": parsed["canonical_sha256"],
                "out": str(out_path),
            },
            indent=2,
        )
    )
    return 0


def _cmd_register(args: argparse.Namespace) -> int:
    db_url = (args.db_url or os.environ.get("DATABASE_URL", "")).strip()
    if not db_url:
        raise ValueError("Pass --db-url (using guardaxis_control_plane) or set DATABASE_URL.")
    trusted = (args.trusted_keys or os.environ.get("FAILURE_POLICY_TRUSTED_KEYS", "")).strip()
    revoked = (args.revoked_keys or os.environ.get("FAILURE_POLICY_REVOKED_KEYS", "")).strip()
    signed_bytes = Path(args.bundle_file).read_bytes()

    result = asyncio.run(
        register_signed_bundle(
            db_url=db_url,
            signed_bytes=signed_bytes,
            trusted_keys_raw=trusted,
            revoked_keys_raw=revoked,
            source="operator_cli",
            expected_database=(args.expected_database.strip() or None),
        )
    )
    print(
        json.dumps(
            {
                "activated": result.activated,
                "used_fallback": result.used_fallback,
                "active_version": result.active_version,
                "durable": result.durable,
                "reason": result.reason,
            },
            indent=2,
        )
    )
    return 0 if (result.activated and result.durable) else 1


def _cmd_status(args: argparse.Namespace) -> int:
    db_url = (args.db_url or os.environ.get("DATABASE_URL", "")).strip()
    if not db_url:
        raise ValueError("Pass --db-url or set DATABASE_URL.")
    trusted = (args.trusted_keys or os.environ.get("FAILURE_POLICY_TRUSTED_KEYS", "")).strip()
    revoked = (args.revoked_keys or os.environ.get("FAILURE_POLICY_REVOKED_KEYS", "")).strip()

    state, recovery = asyncio.run(
        inspect_registry_status(
            db_url=db_url,
            trusted_keys_raw=trusted,
            revoked_keys_raw=revoked,
        )
    )
    payload: dict[str, object] = {"state": state}
    if recovery is not None:
        payload["recovery"] = {
            "recovered": recovery.recovered,
            "used_fallback": recovery.used_fallback,
            "active_version": recovery.active_version,
            "reason": recovery.reason,
        }
    print(json.dumps(payload, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GuardAxis Failure Policy CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 signing keypair")
    p_kg.add_argument("--key-id", required=True)
    p_kg.add_argument("--private-key-out", required=True)
    p_kg.add_argument("--force", action="store_true")
    p_kg.set_defaults(func=_cmd_keygen)

    p_sign = sub.add_parser("sign", help="Create and sign a canonical FailurePolicyBundle")
    p_sign.add_argument("--key-id", required=True)
    p_sign.add_argument("--private-key-file", required=True)
    p_sign.add_argument("--version", type=int, required=True)
    p_sign.add_argument("--expires-in-days", type=int, default=90)
    p_sign.add_argument("--expires-at", default=None)
    p_sign.add_argument("--bundle-id", default=None)
    p_sign.add_argument("--rules-file", default=None)
    p_sign.add_argument("--out", required=True)
    p_sign.set_defaults(func=_cmd_sign)

    p_reg = sub.add_parser("register", help="Verify and persist a signed bundle as guardaxis_control_plane")
    p_reg.add_argument("--bundle-file", required=True)
    p_reg.add_argument("--db-url", default="")
    p_reg.add_argument("--trusted-keys", default="")
    p_reg.add_argument("--revoked-keys", default="")
    p_reg.add_argument("--expected-database", default="")
    p_reg.set_defaults(func=_cmd_register)

    p_st = sub.add_parser("status", help="Inspect durable failure_policy_state and recovery")
    p_st.add_argument("--db-url", default="")
    p_st.add_argument("--trusted-keys", default="")
    p_st.add_argument("--revoked-keys", default="")
    p_st.set_defaults(func=_cmd_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
