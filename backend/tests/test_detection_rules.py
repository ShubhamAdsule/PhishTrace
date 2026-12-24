"""Version 3.0 combination rules, and proof that earlier versions still score as they did."""

import json
from email.message import EmailMessage
from pathlib import Path

import pytest

from benchmark.holdout import holdout
from benchmark.run import fingerprint, run
from phishtrace import ingestion, scoring
from phishtrace.detection import NEW_RULES
from phishtrace.models import Analysis, Score

BENCHMARK = Path(__file__).resolve().parents[1] / "benchmark"
FROZEN_HOLDOUT = "f9899c63f13259e45e715c2dd57d69fb9f7c5bbce24490950bb14cf74492665d"


def analyzed(sender: str, text: str) -> tuple[Analysis, Score]:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = "alex@corp.example.org"
    message["Subject"] = "Note"
    message.set_content(text)
    analysis = ingestion.analyze(message.as_bytes())
    return analysis, scoring.score(analysis, [])


def counted(score: Score) -> dict[str, int]:
    return {i.rule_id: i.points for i in score.items}


@pytest.mark.parametrize(
    ("sender", "text", "rule"),
    [
        (
            "a@mail-host.example",
            "Please log in to your account: https://other-host.example.net/x",
            "CRD-001",
        ),
        ("a@amazon-desk.example", "Hello.", "IMP-001"),
        ("a@examp1e.org", "Hello.", "IMP-001"),
        ("a@supplier.example", "Our IBAN has changed. Pay the next invoice there.", "BEC-001"),
        ("a@free.example", "Purchase three gift cards and text me the codes.", "BEC-002"),
        ("a@free.example", "Wire 9,500 today. This is confidential.", "BEC-003"),
    ],
)
def test_a_combination_is_detected(sender: str, text: str, rule: str) -> None:
    assert counted(analyzed(sender, text)[1]).get(rule, 0) > 0


@pytest.mark.parametrize(
    ("sender", "text"),
    [
        ("a@shop.example", "Log in at https://shop.example/account"),
        ("a@corp.example.org", "Log in at https://sso.corp.example.org/"),
        ("a@shop.example", "We will never ask you to log in via https://other.example.net/"),
        ("a@supplier.example", "Our bank account has not changed. Pay the invoice as usual."),
        ("a@shop.example", "Buy a gift card for a friend."),
        ("a@corp.example.org", "Please transfer the funds today."),
        ("a@amazon.com", "Hello."),
        ("a@partner.example.com", "Hello."),
    ],
)
def test_a_near_match_is_not_flagged_by_new_rules(sender: str, text: str) -> None:
    assert not NEW_RULES & counted(analyzed(sender, text)[1]).keys()


def test_wording_inside_a_combination_is_not_counted_twice() -> None:
    _, score = analyzed("a@x.example", "Log in to your account: https://y.example.net/z")
    points = counted(score)
    assert points["CRD-001"] == 35
    assert points.get("TXT-002", 0) == 0


def test_two_fraud_requests_count_once() -> None:
    text = "Our IBAN has changed, pay there. Also buy gift cards and send the codes."
    points = counted(analyzed("a@x.example", text)[1])
    assert sum(points.get(r, 0) for r in ("BEC-001", "BEC-002", "BEC-003")) == 35


def test_an_earlier_version_ignores_new_findings() -> None:
    analysis, current = analyzed("a@free.example", "Buy gift cards and send me the codes.")
    previous = scoring.score(analysis, [], "2.0")
    assert current.rule_version == "3.0"
    assert previous.rule_version == "2.0"
    assert not NEW_RULES & counted(previous).keys()
    assert previous.total < current.total


@pytest.mark.parametrize(
    ("name", "use_holdout"), [("baseline_v2.json", False), ("holdout_baseline_v2.json", True)]
)
def test_version_2_reproduces_its_recorded_results(name: str, use_holdout: bool) -> None:
    recorded = json.loads((BENCHMARK / name).read_text(encoding="utf-8"))
    assert run("2.0", holdout() if use_holdout else None) == recorded


def test_holdout_is_unchanged_and_matches_its_baseline() -> None:
    recorded = json.loads((BENCHMARK / "holdout_baseline.json").read_text(encoding="utf-8"))
    assert fingerprint(holdout()) == FROZEN_HOLDOUT
    assert run(corpus=holdout()) == recorded
