from backend.routers.analyze import router as analyze_router
from backend.routers.alerts import router as alerts_router
from backend.routers.analyst import router as analyst_router
from backend.routers.auth import router as auth_router
from backend.routers.admin import router as admin_router
from backend.routers.conversation import router as conversation_router

__all__ = [
    "analyze_router",
    "alerts_router",
    "analyst_router",
    "auth_router",
    "admin_router",
    "conversation_router",
]
