"""FastAPI app object `app` and GET /health."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.config import get_settings

settings = get_settings()  # refuses to start if a secret is missing


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


docs_off = settings.is_production
app = FastAPI(
    title="Incident Case Management",
    lifespan=lifespan,
    docs_url=None if docs_off else "/docs",
    redoc_url=None if docs_off else "/redoc",
    openapi_url=None if docs_off else "/openapi.json",
)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.SECRET_KEY.get_secret_value(),
    session_cookie="session",
    max_age=8 * 60 * 60,           # 8 hours
    same_site="lax",
    https_only=settings.is_production,
)

app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")


@app.get("/health")
def health():
    return {"status": "ok"}
