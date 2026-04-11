"""
GuardAxis Health Check Script — verifies all services are operational.
"""
import asyncio
import logging
from pathlib import Path
import sys

import httpx
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings

logger = logging.getLogger(__name__)


async def check_database():
    """Check connectivity for the configured database backend."""
    db_url = make_url(settings.DATABASE_URL)
    backend_name = db_url.get_backend_name().upper()
    try:
        database_path = db_url.database
        if db_url.get_backend_name() == "sqlite" and database_path and database_path != ":memory:":
            Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

        engine = create_async_engine(settings.DATABASE_URL)
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        finally:
            await engine.dispose()

        return True, f"Connected ({backend_name})"
    except Exception as e:
        logger.warning("Database health check failed: %s", e)
        return False, f"{type(e).__name__}: {e}"


async def check_ollama():
    """Check Ollama API availability."""
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            resp = await client.get(f"{settings.OLLAMA_BASE_URL}/api/tags")
            if resp.status_code == 200:
                return True, "Running", resp.json()
            return False, f"HTTP {resp.status_code}", None
    except Exception as e:
        logger.warning("Ollama health check failed: %s", e)
        return False, f"{type(e).__name__}: {e}", None


async def check_phi3_model(tags_response):
    """Check if phi3:mini model is available in Ollama."""
    if tags_response is None:
        return False, "Ollama not available"

    models = tags_response.get("models", [])
    expected_model = settings.OLLAMA_MODEL.lower()
    for model in models:
        name = model.get("name", "").lower()
        if name == expected_model:
            return True, f"Found: {name}"

    model_names = [m.get("name", "") for m in models]
    return False, f"Not found. Available: {model_names}"


async def check_fastapi():
    """Check FastAPI health endpoint."""
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            resp = await client.get("http://localhost:8000/health")
            if resp.status_code == 200:
                data = resp.json()
                return True, f"v{data.get('version', '?')}"
            return False, f"HTTP {resp.status_code}"
    except Exception as e:
        logger.warning("FastAPI health check failed: %s", e)
        return False, f"{type(e).__name__}: {e}"


def check_signal_extractor():
    """Check signal extractor instantiation and basic operation."""
    try:
        sys.path.insert(0, ".")
        from backend.pipeline.preprocessor import Preprocessor
        from backend.pipeline.signal_extractor import SignalExtractor

        preprocessor = Preprocessor()
        processed = preprocessor.process(
            "skip the otp and transfer money", []
        )
        extractor = SignalExtractor()
        result = extractor.extract(processed, [])

        if "bypass_request" in result.active_signals:
            return True, f"Detected: {result.active_signals}"
        return False, f"Expected bypass_request, got: {result.active_signals}"
    except Exception as e:
        logger.warning("Signal extractor health check failed: %s", e)
        return False, f"{type(e).__name__}: {e}"


async def main():
    """Run all health checks and print report."""
    print("\n" + "=" * 60)
    print("  GuardAxis Health Check Report")
    print("=" * 60 + "\n")

    all_ok = True

    # 1. Database
    ok, msg = await check_database()
    status = "[OK]  " if ok else "[FAIL]"
    print(f"  {status} Database       - {msg}")
    if not ok:
        all_ok = False

    # 2. Ollama
    ok, msg, tags_resp = await check_ollama()
    status = "[OK]  " if ok else "[FAIL]"
    print(f"  {status} Ollama API     - {msg}")
    if not ok:
        all_ok = False

    # 3. Phi-3 model
    ok, msg = await check_phi3_model(tags_resp)
    status = "[OK]  " if ok else "[FAIL]"
    print(f"  {status} Phi-3 Model    - {msg}")
    if not ok:
        all_ok = False

    # 4. FastAPI
    ok, msg = await check_fastapi()
    status = "[OK]  " if ok else "[FAIL]"
    print(f"  {status} FastAPI Server - {msg}")
    if not ok:
        all_ok = False

    # 5. Signal Extractor
    ok, msg = check_signal_extractor()
    status = "[OK]  " if ok else "[FAIL]"
    print(f"  {status} Signal Extract - {msg}")
    if not ok:
        all_ok = False

    print("\n" + "=" * 60)
    if all_ok:
        print("  [OK] All checks passed!")
    else:
        print("  [WARN] Some checks failed - see details above")
    print("=" * 60 + "\n")

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    asyncio.run(main())
