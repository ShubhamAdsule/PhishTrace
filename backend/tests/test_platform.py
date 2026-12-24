"""Migration, lifecycle, correlation, scoring 2.0, document inspection and exports."""

import io
import json
import sqlite3
import zipfile
import zlib
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest
import zxingcpp
from fastapi.testclient import TestClient
from httpx2 import Response
from PIL import Image
from pydantic import SecretStr

from phishtrace import documents, ingestion, msg, rulebook, scoring, splunk, storage
from phishtrace.config import Settings
from phishtrace.headers import lookalike_brand


def mail(sender: str = "it@secure-login.test", body: str = "See http://198.51.100.7/a") -> bytes:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = "user@example.org"
    message["Subject"] = "Synthetic test"
    message["Message-ID"] = "<abc@secure-login.test>"
    message.set_content(body)
    return message.as_bytes()


def post(client: TestClient, settings: Settings, path: str, **kwargs: Any) -> Response:  # noqa: ANN401
    return client.post(path, headers={"Origin": settings.frontend_origin}, **kwargs)


def upload(client: TestClient, settings: Settings, data: bytes) -> dict:  # type: ignore[type-arg]
    response = post(client, settings, "/api/cases", content=data)
    assert response.status_code == 200, response.text
    return response.json()  # type: ignore[no-any-return]


def patch(client: TestClient, settings: Settings, case_id: int, **change: object) -> Response:
    return client.patch(
        f"/api/cases/{case_id}", json=change, headers={"Origin": settings.frontend_origin}
    )


def test_version_1_database_is_upgraded_without_losing_data(tmp_path: Path) -> None:
    analysis = ingestion.analyze(mail())
    old = scoring.score(analysis, [], scoring.LEGACY_VERSION)
    db = sqlite3.connect(tmp_path / "phishtrace.db")
    db.executescript(storage._SCHEMA)
    db.execute(
        "INSERT INTO cases (title, sender, status, filename, sha256, analysis, score, verdict,"
        " created_at, updated_at) VALUES ('old', 'a@b.test', 'closed', 'a.eml', ?, ?, ?, ?,"
        " '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
        (analysis.sha256, analysis.model_dump_json(), old.total, old.verdict),
    )
    db.execute(
        "INSERT INTO notes (case_id, author, text, created_at) VALUES (1, 'a', 'keep me', 'x')"
    )
    db.execute("PRAGMA user_version = 1")
    db.commit()
    db.close()

    settings = Settings(_env_file=None, data_dir=tmp_path)
    from phishtrace.main import create_app

    with TestClient(create_app(settings), base_url="http://127.0.0.1:8000") as client:
        case = client.get("/api/cases/1").json()

    assert (case["title"], case["status"], case["score"]) == ("old", "closed", old.total)
    assert case["assessment"]["rule_version"] == "1.0"
    assert case["notes"][0]["text"] == "keep me"
    assert (tmp_path / "phishtrace.v1.backup.db").is_file()


def test_lifecycle_pagination_and_audited_deletion(client: TestClient, settings: Settings) -> None:
    first = upload(client, settings, mail())
    second = upload(client, settings, mail("boss@secure-login.test"))
    case_id = first["id"]

    assert patch(client, settings, case_id, status="reopened").status_code == 409
    for status in ("in_progress", "pending_review", "resolved", "closed", "reopened"):
        assert patch(client, settings, case_id, status=status).status_code == 200
    done = patch(
        client, settings, case_id, assignee="Asha", checklist=["link:1", "not-a-step"]
    ).json()
    assert (done["assignee"], done["checklist"]) == ("Asha", ["link:1"])

    page = client.get("/api/cases?page_size=1&page=2&sort=created&order=asc").json()
    assert (page["total"], [c["id"] for c in page["items"]]) == (2, [second["id"]])
    assert client.get("/api/cases?assignee=Asha").json()["total"] == 1
    assert client.get("/api/stats").json()["total"] == 2

    post(client, settings, f"/api/cases/{case_id}/notes", json={"text": "n"})
    evidence = settings.data_dir / "evidence" / f"{first['analysis']['sha256']}.eml"
    assert evidence.is_file()
    body = {"reason": "test cleanup", "confirm": True}
    assert post(client, settings, f"/api/cases/{case_id}/delete", json=body).status_code == 200
    assert client.get(f"/api/cases/{case_id}").status_code == 404
    assert not evidence.exists()
    assert client.get("/api/audit").json()[0]["event"] == "case_deleted"
    assert client.get(f"/api/cases/{second['id']}").json()["related"] == []


def test_history_stays_append_only(client: TestClient, settings: Settings) -> None:
    upload(client, settings, mail())
    db = sqlite3.connect(settings.data_dir / "phishtrace.db")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM timeline")
    db.close()


def test_shared_indicators_link_cases_and_graph(client: TestClient, settings: Settings) -> None:
    first = upload(client, settings, mail())
    second = upload(client, settings, mail("boss@secure-login.test"))

    case = client.get(f"/api/cases/{second['id']}").json()
    assert case["related"][0]["id"] == first["id"]
    rows = client.get("/api/iocs?type=ipv4").json()
    assert (rows["total"], rows["items"][0]["count"]) == (1, 2)

    drawn = client.get(f"/api/cases/{second['id']}/graph").json()
    ids = {n["id"] for n in drawn["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in drawn["edges"])
    assert {n["kind"] for n in drawn["nodes"]} == {"observed", "inferred"}


def test_exports_are_defanged_and_safe_for_spreadsheets(
    client: TestClient, settings: Settings
) -> None:
    case = upload(client, settings, mail(body="=HYPERLINK http://198.51.100.7/a"))
    base = f"/api/cases/{case['id']}/reports"
    safe = post(client, settings, f"{base}/json").text
    exact = post(client, settings, f"{base}/json?exact=true").text
    assert "http://198.51.100.7" not in safe
    assert "http://198.51.100.7" in exact
    assert "hxxp" in post(client, settings, f"{base}/csv").text
    assert post(client, settings, f"{base}/pdf").content.startswith(b"%PDF")

    from phishtrace.reports import _csv_cell

    assert _csv_cell("=1+1") == "'=1+1"
    assert _csv_cell("  @cmd") == "'  @cmd"


def test_every_rule_is_documented() -> None:
    assert set(scoring.POINTS) <= set(rulebook.RULES)


def test_correlated_evidence_is_not_counted_twice() -> None:
    message = EmailMessage()
    message["From"] = "a@example.org"
    message.set_content("x")
    message.add_alternative('<form><input type="password"></form>', subtype="html")
    analysis = ingestion.analyze(message.as_bytes())

    items = {i.rule_id: i for i in scoring.score(analysis, []).items}
    legacy = {i.rule_id: i for i in scoring.score(analysis, [], "1.0").items}

    assert items["HTM-002"].points == 0
    assert "HTM-001" in items["HTM-002"].adjustment
    assert legacy["HTM-002"].points > 0


def test_missing_intelligence_lowers_coverage() -> None:
    result = scoring.score(ingestion.analyze(mail("a@example.org", "hello")), [])
    states = {a.name: a.state for a in result.coverage_areas}
    assert states["Authentication"] == states["Routing"] == "missing"
    assert result.coverage is not None
    assert result.coverage < 100


def test_lookalike_domains() -> None:
    assert lookalike_brand("micros0ft.com") == "microsoft.com"
    assert lookalike_brand("paypa1.com") == "paypal.com"
    assert lookalike_brand("microsoft.com") is None
    assert lookalike_brand("example.org") is None


def test_pdf_and_office_inspection() -> None:
    hidden = zlib.compress(b"<< /URI (http://pdf.test/login) >> /JavaScript (x)")
    pdf = (
        b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\n"
        + hidden
        + b"\nendstream\nendobj\n"
    )
    found = documents.extract("pdf", "pdf", pdf)
    assert found.urls == ["http://pdf.test/login"]
    assert "pdf_active_content" in found.flags

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "word/_rels/settings.xml.rels",
            '<Relationship Id="1" Type="x/attachedTemplate" Target="http://tpl.test/a.dotm"'
            ' TargetMode="External"/>',
        )
    office = documents.extract("zip", "docx", buffer.getvalue())
    assert office.urls == ["http://tpl.test/a.dotm"]
    assert office.flags == ["external_relationship"]


def test_qr_code_destination_is_extracted_not_visited() -> None:
    code = zxingcpp.create_barcode("https://qr.test/pay", zxingcpp.BarcodeFormat.QRCode)
    image = Image.fromarray(zxingcpp.write_barcode_to_image(code, scale=6))
    buffer = io.BytesIO()
    image.save(buffer, "PNG")

    found = documents.extract("png", "png", buffer.getvalue())

    assert (found.urls, found.flags) == (["https://qr.test/pay"], ["qr_link"])


class FakeMsg:
    def __init__(self, streams: dict[str, bytes]) -> None:
        self.streams = streams

    def listdir(self) -> list[list[str]]:
        return [name.split("/") for name in self.streams]

    def exists(self, path: str) -> bool:
        return path in self.streams

    def get_size(self, path: str) -> int:
        return len(self.streams[path])

    def openstream(self, path: str) -> io.BytesIO:
        return io.BytesIO(self.streams[path])


def test_msg_conversion_keeps_headers_body_and_attachments() -> None:
    def wide(text: str) -> bytes:
        return text.encode("utf-16-le")

    built = msg.build(
        FakeMsg(
            {
                "__substg1.0_007D001F": wide("From: a@evil.test\r\nSubject: From msg\r\n"),
                "__substg1.0_1000001F": wide("Body http://evil.test/x"),
                "__attach_version1.0_#00000000/__substg1.0_37010102": b"MZ\x90\x00",
                "__attach_version1.0_#00000000/__substg1.0_3707001F": wide("run.exe"),
            }
        )
    )
    analysis = ingestion.analyze(built)
    assert analysis.metadata.subject == "From msg"
    assert [a.filename for a in analysis.attachments] == ["run.exe"]


def test_broken_msg_is_rejected_cleanly() -> None:
    with pytest.raises(ingestion.RejectedMessage):
        ingestion.analyze(msg.MAGIC + b"\x00" * 100)


def test_splunk_event_omits_addresses_and_requires_https(
    client: TestClient, settings: Settings
) -> None:
    case = upload(client, settings, mail())
    preview = client.get(f"/api/cases/{case['id']}/insights").json()["splunk_preview"]
    assert "@" not in json.dumps(preview["indicators"])
    assert "secure-login.test>" not in json.dumps(preview)

    plain = Settings(
        _env_file=None, splunk_hec_url="http://splunk.test:8088", splunk_hec_token=SecretStr("t")
    )
    with pytest.raises(splunk.SplunkError, match="https"):
        splunk.post(plain, {})

    sent: list[str] = []
    secure = Settings(
        _env_file=None, splunk_hec_url="https://splunk.test:8088", splunk_hec_token=SecretStr("t")
    )

    def accept(url: str, *_: object) -> tuple[int, bytes]:
        sent.append(url)
        return 200, b'{"code":0}'

    splunk.post(secure, {}, accept)
    assert sent == ["https://splunk.test:8088/services/collector/event"]
    body = {"confirm": True}
    refused = post(client, settings, f"/api/cases/{case['id']}/splunk", json=body)
    assert refused.status_code == 409


def test_splunk_connection_test_reports_failure_without_configuration(
    client: TestClient, settings: Settings
) -> None:
    result = post(client, settings, "/api/splunk/test", json={"confirm": True})
    assert result.json() == {"status": "failed", "summary": "Splunk is not configured."}


def test_starting_priority_follows_evidence_and_keeps_analyst_choice(
    client: TestClient, settings: Settings
) -> None:
    quiet = EmailMessage()
    quiet["From"] = "news@example.org"
    quiet["Subject"] = "Hello"
    quiet["Date"] = "Tue, 01 Dec 2026 10:00:00 +0000"
    quiet["Message-ID"] = "<q@example.org>"
    quiet["Authentication-Results"] = "mx; spf=pass; dkim=pass; dmarc=pass"
    quiet["Received"] = "from a.example.org by b.example.org; Tue, 01 Dec 2026 10:00:01 +0000"
    quiet.set_content("Nothing to do.")
    case = upload(client, settings, quiet.as_bytes())
    assert (case["assessment"]["total"], case["priority"]) == (0, "low")

    quiet.add_attachment(
        b"MZ harmless", maintype="application", subtype="octet-stream", filename="a.exe"
    )
    quiet.replace_header("Subject", "With a program")
    risky = upload(client, settings, quiet.as_bytes())
    assert risky["priority"] == "high"

    changed = client.patch(
        f"/api/cases/{risky['id']}",
        json={"priority": "low"},
        headers={"Origin": settings.frontend_origin},
    )
    assert changed.status_code == 200, changed.text
    again = post(client, settings, f"/api/cases/{risky['id']}/reassess", json={"confirm": True})
    assert again.json()["priority"] == "low"
