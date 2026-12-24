from fastapi.testclient import TestClient

from phishtrace.config import Settings


def test_sample_to_report(client: TestClient, settings: Settings) -> None:
    origin = {"Origin": settings.frontend_origin}

    case = client.post("/api/samples/credential-phish", headers=origin).json()
    assert case["verdict"] == "likely_phishing"
    assert case["assessment"]["total"] == min(
        100, sum(i["points"] for i in case["assessment"]["items"])
    )
    assert client.post("/api/samples/credential-phish", headers=origin).json()["duplicate"]

    ioc = next(i for i in case["analysis"]["iocs"] if i["type"] == "sha256")
    enriched = client.post(
        f"/api/cases/{case['id']}/enrich",
        headers=origin,
        json={"ioc_id": ioc["id"], "providers": ["virustotal"], "confirm": True},
    ).json()
    assert enriched["enrichments"][0]["status"] == "missing_credentials"

    pdf = client.post(f"/api/cases/{case['id']}/reports/pdf", headers=origin)
    assert pdf.content.startswith(b"%PDF")
    benign = client.post("/api/samples/newsletter", headers=origin).json()
    assert benign["verdict"] == "no_strong_indicators"


def test_writes_need_the_frontend_origin(client: TestClient) -> None:
    assert client.post("/api/samples/newsletter").status_code == 403
    evil = {"Origin": "https://evil.example"}
    assert client.post("/api/cases", content=b"From: a@b.test", headers=evil).status_code == 403


def test_non_email_is_rejected(client: TestClient, settings: Settings) -> None:
    response = client.post(
        "/api/cases", content=b"not an email", headers={"Origin": settings.frontend_origin}
    )

    assert response.status_code == 422
