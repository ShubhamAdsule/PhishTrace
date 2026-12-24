"""FastAPI application factory."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from phishtrace import __version__
from phishtrace.api import cases, health
from phishtrace.cases import CaseNotFound, CaseService, InvalidChange
from phishtrace.config import LOOPBACK_HOST, Settings
from phishtrace.ingestion import MAX_MESSAGE_BYTES, RejectedMessage
from phishtrace.security import RequestGuard
from phishtrace.storage import Storage


def _error_handler(status: int) -> Callable[[Request, Exception], JSONResponse]:
    def handle(_request: Request, error: Exception) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=status)

    return handle


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    storage = Storage(settings.data_dir)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        storage.initialize()
        app.state.cases = CaseService(storage, settings)
        app.state.cases.backfill()
        yield

    app = FastAPI(
        title="PhishTrace API",
        version=__version__,
        openapi_url="/api/openapi.json",
        # The bundled docs pages load scripts from a public CDN, which breaks
        # the local-first guarantee. The schema itself stays available.
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )

    app.add_middleware(
        RequestGuard, allowed_origin=settings.frontend_origin, max_body=MAX_MESSAGE_BYTES
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.frontend_origin],
        allow_methods=["GET", "POST", "PUT", "PATCH"],
        allow_headers=["Content-Type", "X-Filename"],
        allow_credentials=False,
    )
    # Added last so it runs first: rejects DNS-rebinding requests, which reach
    # loopback carrying an attacker-controlled Host header.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[LOOPBACK_HOST, "localhost"])

    for error, status in ((CaseNotFound, 404), (InvalidChange, 409), (RejectedMessage, 422)):
        app.add_exception_handler(error, _error_handler(status))
    app.include_router(health.router, prefix="/api")
    app.include_router(cases.router, prefix="/api")
    return app


app = create_app()
