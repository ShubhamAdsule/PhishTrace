"""Small synthetic benchmark for the scoring rules.

These messages were written alongside the rules, so they guard against regressions.
They say nothing about accuracy on real mail.
"""

from email.message import EmailMessage

import pytest

from phishtrace import ingestion, scoring

OK_AUTH = "mx.example.org; spf=pass smtp.mailfrom=example.org; dkim=pass; dmarc=pass"
BAD_AUTH = "mx.example.org; spf=fail; dkim=fail; dmarc=fail"


def mail(
    sender: str, subject: str, body: str, *, auth: str = OK_AUTH, html: str = "", **headers: str
) -> bytes:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = "user@example.org"
    message["Subject"] = subject
    message["Date"] = "Tue, 01 Dec 2026 10:00:00 +0000"
    message["Message-ID"] = "<m1@example.org>"
    message["Authentication-Results"] = auth
    message["Received"] = (
        "from mail.example.org (mail.example.org [192.0.2.10]) by mx.example.org;"
        " Tue, 01 Dec 2026 10:00:05 +0000"
    )
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    return message.as_bytes()


BENIGN = {
    "plain": mail("Ana <ana@example.org>", "Lunch", "Lunch at noon on Friday?"),
    "newsletter": mail(
        "News <news@example.org>",
        "Monthly newsletter",
        "Read more at https://example.org/news",
        List_Unsubscribe="<https://example.org/unsubscribe>",
    ),
    "forwarded": mail(
        "Sam <sam@example.org>",
        "Fwd: agenda",
        "Forwarding the agenda for next week.",
        auth="mx.example.org; spf=fail; dkim=pass; dmarc=pass",
    ),
}
SUSPICIOUS = {
    "reply_to_mismatch": mail(
        "Accounts <accounts@example.org>",
        "Overdue invoice",
        "Urgent: your invoice is overdue. Pay today to avoid suspension.",
        auth=BAD_AUTH,
        Reply_To="payments@example.net",
    ),
    "ip_link": mail(
        "it@example.net",
        "Verify your account",
        "Verify your password immediately: http://198.51.100.7/login",
        auth=BAD_AUTH,
    ),
}
PHISHING = {
    "credential_form": mail(
        "Microsoft Support <security@micros0ft-login.test>",
        "Unusual sign-in activity",
        "Your account will be suspended. Verify your password now.",
        auth=BAD_AUTH,
        html='<a href="http://198.51.100.7/x">https://login.microsoft.com</a>'
        '<form action="http://198.51.100.7/c"><input type="password" name="p"></form>',
        Reply_To="help@example.net",
    ),
}


def verdict(data: bytes) -> tuple[int, str]:
    result = scoring.score(ingestion.analyze(data), [])
    return result.total, result.verdict


@pytest.mark.parametrize("name", BENIGN)
def test_benign_is_not_flagged(name: str) -> None:
    total, label = verdict(BENIGN[name])
    assert total < scoring.SUSPICIOUS, (total, label)


@pytest.mark.parametrize("name", SUSPICIOUS)
def test_suspicious_is_flagged(name: str) -> None:
    total, label = verdict(SUSPICIOUS[name])
    assert total >= scoring.SUSPICIOUS, (total, label)


@pytest.mark.parametrize("name", PHISHING)
def test_phishing_is_likely(name: str) -> None:
    total, label = verdict(PHISHING[name])
    assert total >= scoring.LIKELY_PHISHING, (total, label)


def test_authentication_failure_alone_is_suspicious_but_not_phishing() -> None:
    """A deliberate choice: SPF, DKIM and DMARC all failing is worth a look, no more."""
    data = mail("ops@example.org", "Backup finished", "It finished.", auth=BAD_AUTH)
    total, label = verdict(data)
    assert (total, label) == (scoring.CATEGORY_CAPS["authentication"], "suspicious")
