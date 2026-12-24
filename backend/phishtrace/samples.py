"""Synthetic demonstration messages. Reserved names and documentation addresses only."""

import io
import zipfile
from email.message import EmailMessage


def _serialize(message: EmailMessage) -> bytes:
    # Fixed boundaries and timestamps: the same sample always has the same hash.
    for index, part in enumerate(p for p in message.walk() if p.is_multipart()):
        part.set_boundary(f"phishtrace-sample-{index}")
    return message.as_bytes()


def _phishing() -> bytes:
    m = EmailMessage()
    m["Received"] = (
        "from mail-out.account-notice.test (unknown [203.0.113.45]) by mx.example.com "
        "with ESMTP; Mon, 14 Dec 2026 09:14:22 +0000"
    )
    m["Received"] = (
        "from localhost (unknown [198.51.100.23]) by mail-out.account-notice.test "
        "with ESMTPA; Mon, 14 Dec 2026 09:14:05 +0000"
    )
    m["Authentication-Results"] = (
        "mx.example.com; spf=softfail smtp.mailfrom=bounce@account-notice.test; "
        "dkim=none; dmarc=fail header.from=account-notice.test"
    )
    m["Return-Path"] = "<bounce@mailer.account-notice.test>"
    m["From"] = '"Microsoft Account Team" <security@account-notice.test>'
    m["Reply-To"] = "helpdesk@reply-desk.example.net"
    m["To"] = "analyst.demo@example.com"
    m["Subject"] = "Urgent: unusual activity on your account"
    m["Date"] = "Mon, 14 Dec 2026 09:14:03 +0000"
    m["Message-ID"] = "<20261214091403.1@account-notice.test>"
    m.set_content(
        "We detected unusual activity. Verify your account within 24 hours or your "
        "account will be suspended.\nhttp://203.0.113.45/login\n"
    )
    m.add_alternative(
        "<html><body><p>We detected <b>unusual activity</b>. Verify your account "
        "immediately.</p>"
        '<p><a href="http://microsoft.secure-login.account-notice.test/verify?id=DEMO">'
        "https://account.microsoft.com/security</a></p>"
        '<form action="http://203.0.113.45/collect"><input type="password" name="p"></form>'
        '<span style="display:none">ref 8821</span>'
        '<img src="http://tracker.account-notice.test/open.gif"></body></html>',
        subtype="html",
    )
    m.add_attachment(
        b"<!doctype html><html><body>Synthetic sample. Not a real page.</body></html>",
        maintype="text",
        subtype="html",
        filename="Statement.pdf.html",
    )
    return _serialize(m)


def _invoice() -> bytes:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr(
            zipfile.ZipInfo("Invoice_4471.js", (2026, 12, 15, 0, 0, 0)),
            "// synthetic placeholder, does nothing\n",
        )
    m = EmailMessage()
    m["From"] = "Accounts <billing@vendor-invoices.example.net>"
    m["To"] = "ap@example.com"
    m["Subject"] = "Overdue invoice 4471"
    m["Date"] = "Tue, 15 Dec 2026 11:02:00 +0000"
    m["Message-ID"] = "<4471@vendor-invoices.example.net>"
    m["Received-SPF"] = "pass (synthetic) receiver=mx.example.com"
    m["Received"] = (
        "from smtp.vendor-invoices.example.net ([192.0.2.77]) by mx.example.com "
        "with ESMTPS; Tue, 15 Dec 2026 11:02:09 +0000"
    )
    m.set_content("Please settle the overdue invoice attached. Bank details have changed.\n")
    m.add_attachment(
        archive.getvalue(), maintype="application", subtype="zip", filename="Invoice_4471.zip"
    )
    return _serialize(m)


def _newsletter() -> bytes:
    m = EmailMessage()
    m["Received"] = (
        "from mail.example.org ([192.0.2.10]) by mx.example.com with ESMTPS; "
        "Wed, 16 Dec 2026 08:00:06 +0000"
    )
    m["Authentication-Results"] = (
        "mx.example.com; spf=pass smtp.mailfrom=news@example.org; "
        "dkim=pass header.d=example.org; dmarc=pass header.from=example.org"
    )
    m["Return-Path"] = "<news@example.org>"
    m["From"] = "Example Library <news@example.org>"
    m["To"] = "analyst.demo@example.com"
    m["Subject"] = "December opening hours"
    m["Date"] = "Wed, 16 Dec 2026 08:00:00 +0000"
    m["Message-ID"] = "<december@example.org>"
    m.set_content("The reading room opens at 10:00 this month.\nhttps://example.org/hours\n")
    return _serialize(m)


SAMPLES = {
    "credential-phish": ("Account security lure", _phishing),
    "invoice-attachment": ("Invoice with a script in a ZIP", _invoice),
    "newsletter": ("Ordinary newsletter", _newsletter),
}


def build(name: str) -> bytes:
    return b"X-PhishTrace-Sample: synthetic\n" + SAMPLES[name][1]()
