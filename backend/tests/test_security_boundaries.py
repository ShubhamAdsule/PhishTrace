import pytest
from fastapi.testclient import TestClient

from phishtrace.config import Settings


def test_cors_allows_the_frontend_origin(client: TestClient, settings: Settings) -> None:
    response = client.get("/api/health", headers={"Origin": settings.frontend_origin})

    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


@pytest.mark.parametrize(
    "origin",
    ["https://evil.example", "http://127.0.0.1:9999", "http://localhost:5173", "null"],
)
def test_cors_rejects_every_other_origin(client: TestClient, origin: str) -> None:
    response = client.get("/api/health", headers={"Origin": origin})

    assert "access-control-allow-origin" not in response.headers


def test_cors_preflight_rejects_methods_that_are_not_needed(
    client: TestClient, settings: Settings
) -> None:
    response = client.options(
        "/api/health",
        headers={"Origin": settings.frontend_origin, "Access-Control-Request-Method": "DELETE"},
    )

    assert response.status_code == 400


def test_unexpected_host_header_is_rejected(client: TestClient) -> None:
    response = client.get("/api/health", headers={"Host": "rebind.example"})

    assert response.status_code == 400


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_cdn_backed_docs_pages_are_disabled(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 404
