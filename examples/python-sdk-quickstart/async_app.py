from __future__ import annotations

import asyncio
import os

from guardaxis import AsyncGuardAxisClient, GuardAxisError


async def main() -> None:
    async with AsyncGuardAxisClient(
        api_key=os.environ["GUARDAXIS_API_KEY"],
        application_id=os.environ["GUARDAXIS_APPLICATION_ID"],
        base_url=os.getenv("GUARDAXIS_BASE_URL", "https://guardrails-2-0.onrender.com"),
    ) as guardaxis:
        try:
            result = await guardaxis.inspect(user_id="async-user", input="User-provided content")
        except GuardAxisError as exc:
            raise RuntimeError("Stop protected processing: GuardAxis did not return a decision") from exc
        print(result.decision, result.audit_id)


if __name__ == "__main__":
    asyncio.run(main())
