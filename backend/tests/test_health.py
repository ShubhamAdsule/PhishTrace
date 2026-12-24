from fastapi.testclient import TestClient

from phishtrace import __version__


def test_health_reports_ok(client: TestClient) -> None:
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "phishtrace-backend",
        "version": __version__,
    }
