from __future__ import annotations

import os

from guardaxis import GuardAxisClient, GuardAxisError


def main() -> None:
    api_key = os.environ["GUARDAXIS_API_KEY"]
    application_id = os.environ["GUARDAXIS_APPLICATION_ID"]
    base_url = os.getenv("GUARDAXIS_BASE_URL", "https://guardrails-2-0.onrender.com")
    user_id = os.getenv("GUARDAXIS_USER_ID", "example-user")

    try:
        with GuardAxisClient(
            api_key=api_key,
            application_id=application_id,
            base_url=base_url,
        ) as guardaxis:
            result = guardaxis.inspect(
                user_id=user_id,
                input="User-provided content",
            )
            print(f"decision={result.decision} score={result.score:.1f} audit_id={result.audit_id}")
            if result.blocked:
                raise PermissionError(result.reason)
            print("Continue to the model/tool path only after an ALLOW decision.")
    except GuardAxisError as exc:
        # Fail closed when the platform cannot produce a trustworthy decision.
        raise SystemExit(f"GuardAxis unavailable; stop protected processing: {exc}") from exc


if __name__ == "__main__":
    main()
