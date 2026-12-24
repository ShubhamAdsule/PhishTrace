"""Liveness endpoint."""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from phishtrace import __version__

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: Literal["phishtrace-backend"]
    version: str


@router.get("/health")
def get_health() -> HealthResponse:
    return HealthResponse(status="ok", service="phishtrace-backend", version=__version__)
