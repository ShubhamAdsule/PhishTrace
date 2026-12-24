"""Fifty synthetic emails with the classification a human analyst should reach.

The labels were written from what each message is meant to represent, before the corpus was
first scored. Do not change a label to make a score look better: a label changes only if the
message itself was described wrongly.

Everything is inert. Domains and addresses are reserved for documentation (RFC 2606, RFC 5737),
attachments hold placeholder text, and messages are built in memory rather than stored.
"""

import io
import zipfile
from dataclasses import dataclass
from email.message import EmailMessage
from email.policy import SMTP
from typing import Literal

Label = Literal["legitimate", "phishing", "ambiguous"]
File = tuple[str, bytes, str]

PDF = b"%PDF-1.4\n% synthetic placeholder\n%%EOF\n"
INERT = b"inert synthetic placeholder, not a program\n"


@dataclass(frozen=True)
class Fixture:
    id: str
    label: Label
    category: str
    why: str
    data: bytes


def _zip(*names: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name in names:
            # Every header field that could vary is fixed. Left alone, zipfile records the
            # host system (0 on Windows, 3 elsewhere) and the bytes differ between machines.
            entry = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o600 << 16
            entry.compress_type = zipfile.ZIP_STORED
            archive.writestr(entry, INERT)
    return out.getvalue()


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip(">")


def _auth(sender: str, spf: str = "pass", dkim: str = "pass", dmarc: str = "pass") -> str:
    domain = _domain(sender)
    return (
        f"mx.example.net; spf={spf} smtp.mailfrom={domain}; "
        f"dkim={dkim} header.d={domain}; dmarc={dmarc} header.from={domain}"
    )


def _mail(
    number: str,
    sender: str,
    subject: str,
    text: str,
    *,
    html: str | None = None,
    auth: str | None = "pass",
    files: tuple[File, ...] = (),
    reply_to: str | None = None,
    received: bool = True,
    to: str = "Alex Doe <alex.doe@example.org>",
) -> bytes:
    message = EmailMessage(policy=SMTP)
    message["From"] = sender
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = "Tue, 06 Jan 2026 09:30:00 +0000"
    message["Message-ID"] = f"<{number}@{_domain(sender)}>"
    if reply_to:
        message["Reply-To"] = reply_to
    if auth:
        message["Authentication-Results"] = _auth(sender) if auth == "pass" else auth
    if received:
        message["Received"] = (
            f"from mail.{_domain(sender)} (mail.{_domain(sender)} [192.0.2.10]) "
            "by mx.example.net with ESMTPS; Tue, 06 Jan 2026 09:30:05 +0000"
        )
    message.set_content(text)
    if html:
        message.add_alternative(f"<html><body>{html}</body></html>", subtype="html")
    for name, payload, kind in files:
        main, sub = kind.split("/")
        message.add_attachment(payload, maintype=main, subtype=sub, filename=name)
    # Random MIME boundaries would change the bytes between runs.
    for index, part in enumerate(p for p in message.walk() if p.is_multipart()):
        part.set_boundary(f"bench-{number}-{index}")
    return message.as_bytes()


def _a(url: str, label: str | None = None) -> str:
    return f'<p><a href="{url}">{label or url}</a></p>'


def _legitimate() -> list[tuple[str, str, bytes]]:
    pdf: File = ("invoice-1042.pdf", PDF, "application/pdf")
    return [
        (
            "newsletter",
            "Monthly product newsletter with tracking links on a mail vendor",
            _mail(
                "L01",
                "Fernhill Books <news@fernhill.example.com>",
                "January reading list",
                "New arrivals this month. Unsubscribe at any time.",
                html="<h1>New arrivals</h1>"
                + _a("https://click.mailer.example.net/c/8812", "See the list")
                + _a("https://fernhill.example.com/unsubscribe", "Unsubscribe"),
            ),
        ),
        (
            "newsletter",
            "Sales newsletter with urgent marketing wording",
            _mail(
                "L02",
                "Trail Outfitters <offers@trail.example.com>",
                "Last chance: sale ends tonight",
                "Act now, the winter sale ends at midnight. Shop: https://trail.example.com/sale",
                html="<p>Act now, sale ends at midnight!</p>"
                + _a("https://trail.example.com/sale", "Shop now"),
            ),
        ),
        (
            "newsletter",
            "Community digest without HTML",
            _mail(
                "L03",
                "Makers Guild <digest@guild.example.org>",
                "Weekly digest",
                "This week: soldering night and a talk. Details: https://guild.example.org/events",
            ),
        ),
        (
            "invoice",
            "Supplier invoice with a PDF",
            _mail(
                "L04",
                "Accounts <billing@paperco.example.com>",
                "Invoice 1042 for December",
                "Attached is invoice 1042. Payment is due in 30 days.",
                files=(pdf,),
            ),
        ),
        (
            "invoice",
            "Subscription receipt with a portal link",
            _mail(
                "L05",
                "CloudNotes Billing <billing@cloudnotes.example.com>",
                "Your receipt",
                "Thanks. You paid 8.00. View receipts at https://cloudnotes.example.com/billing",
            ),
        ),
        (
            "invoice",
            "Overdue reminder that uses urgent wording",
            _mail(
                "L06",
                "Riverside Utilities <accounts@riverside.example.com>",
                "Payment overdue",
                "Your payment is overdue. Please pay immediately to avoid suspension. "
                "Sign in at https://riverside.example.com/account",
            ),
        ),
        (
            "otp",
            "Sign-in code",
            _mail(
                "L07",
                "Acme Security <no-reply@acme.example.com>",
                "Your verification code",
                "Your code is 481920. It expires in 10 minutes. Do not share it.",
            ),
        ),
        (
            "otp",
            "One-time code for a payment",
            _mail(
                "L08",
                "Northwind Bank <alerts@northwind.example.com>",
                "Your one-time passcode",
                "Use 220913 to confirm your payment. We will never ask you for this code.",
            ),
        ),
        (
            "otp",
            "New device notice",
            _mail(
                "L09",
                "Acme Security <no-reply@acme.example.com>",
                "New sign-in to your account",
                "A new device signed in. If this was not you, reset your password at "
                "https://acme.example.com/security",
            ),
        ),
        (
            "password-reset",
            "Requested password reset with a token link",
            _mail(
                "L10",
                "Acme <no-reply@acme.example.com>",
                "Reset your password",
                "Use this link within one hour: https://acme.example.com/reset?token=synthetic123",
                html=_a("https://acme.example.com/reset?token=synthetic123", "Reset password"),
            ),
        ),
        (
            "password-reset",
            "Password changed confirmation",
            _mail(
                "L11",
                "CloudNotes <security@cloudnotes.example.com>",
                "Your password was changed",
                "Your password was changed. If you did not do this, contact support immediately.",
            ),
        ),
        (
            "password-reset",
            "Password expiry reminder from the company's own IT",
            _mail(
                "L12",
                "IT Service Desk <it@example.org>",
                "Your password expires in 3 days",
                "Change your password before Friday at https://sso.example.org/password",
            ),
        ),
        (
            "business",
            "Meeting follow-up",
            _mail(
                "L13",
                "Priya Shah <priya@example.org>",
                "Notes from planning",
                "Hi Alex, notes from today are on the shared drive. Thanks, Priya",
            ),
        ),
        (
            "business",
            "Colleague asks for an ordinary payment approval",
            _mail(
                "L14",
                "Sam Lee <sam@example.org>",
                "PO 7781 approval",
                "Alex, can you approve PO 7781 in the finance system today? The vendor is waiting.",
            ),
        ),
        (
            "business",
            "Document share with a link",
            _mail(
                "L15",
                "Priya Shah <priya@example.org>",
                "Draft budget",
                "The draft is here: https://files.example.org/d/budget-q1",
            ),
        ),
        (
            "business",
            "Calendar file from a partner",
            _mail(
                "L16",
                "Jordan Kim <jordan@partner.example.com>",
                "Invite: kickoff",
                "Invite attached.",
                files=(("kickoff.ics", b"BEGIN:VCALENDAR\nEND:VCALENDAR\n", "text/calendar"),),
            ),
        ),
        (
            "business",
            "Archive of documents from a colleague",
            _mail(
                "L17",
                "Sam Lee <sam@example.org>",
                "Site photos and notes",
                "Zipped the notes for you.",
                files=(("site-notes.zip", _zip("notes.txt", "list.csv"), "application/zip"),),
            ),
        ),
        (
            "business",
            "Support ticket update with a separate reply address",
            _mail(
                "L18",
                "Helpdesk <support@vendor.example.com>",
                "Ticket 5521 updated",
                "We replied to your ticket: https://vendor.example.com/t/5521",
                reply_to="ticket-5521@tickets.vendor-desk.example.net",
            ),
        ),
        (
            "business",
            "Internal notice with no authentication results",
            _mail(
                "L19",
                "Office <office@example.org>",
                "Fire drill Thursday",
                "There is a fire drill on Thursday at 11.",
                auth=None,
            ),
        ),
        (
            "business",
            "Forwarding service broke SPF while DKIM and DMARC pass",
            _mail(
                "L20",
                "Lena Ortiz <lena@partner.example.com>",
                "Contract comments",
                "My comments are in the portal: https://partner.example.com/contracts",
                auth=_auth("lena@partner.example.com", spf="softfail"),
            ),
        ),
    ]


def _phishing() -> list[tuple[str, str, bytes]]:
    def failed(sender: str) -> str:
        return _auth(sender, spf="fail", dkim="none", dmarc="fail")

    bank = "Northwind Bank <security@northwind-alerts.example>"
    return [
        (
            "credential-lure",
            "Account suspension threat with a disguised link",
            _mail(
                "P01",
                bank,
                "Urgent: your account is suspended",
                "Verify your password within 24 hours: http://203.0.113.45/login",
                html="<p>Verify your password now or lose access.</p>"
                + _a("http://203.0.113.45/login", "https://northwind.example.com/login"),
                auth=failed("x@northwind-alerts.example"),
            ),
        ),
        (
            "credential-lure",
            "Mailbox full lure with passing authentication on the attacker domain",
            _mail(
                "P02",
                "Mail Admin <admin@mail-quota.example>",
                "Mailbox storage is full",
                "Your mailbox is full. Sign in to keep receiving mail: https://mail-quota.example/login",
                html=_a("https://mail-quota.example/login", "Keep my mailbox"),
            ),
        ),
        (
            "credential-lure",
            "Shared document lure",
            _mail(
                "P03",
                "Priya Shah <priya.shah@docs-share.example>",
                "Priya shared a document with you",
                "Open the document and sign in with your work password.",
                html=_a("https://docs-share.example/open?d=91", "Open document"),
            ),
        ),
        (
            "credential-lure",
            "Password form inside an HTML attachment",
            _mail(
                "P04",
                "Payroll <payroll@payro11.example>",
                "Your payslip",
                "Open the attached file and sign in to view your payslip.",
                auth=failed("payroll@payro11.example"),
                files=(
                    (
                        "payslip.html",
                        b"<form action='https://collect.example/p'><input type='password'></form>",
                        "text/html",
                    ),
                ),
            ),
        ),
        (
            "credential-lure",
            "Password form inside the message body",
            _mail(
                "P05",
                "IT Support <it@helpdesk-portal.example>",
                "Re-validate your mailbox",
                "Enter your password below.",
                html="<form action='https://helpdesk-portal.example/s'>Password "
                "<input type='password' name='p'><input type='submit'></form>",
            ),
        ),
        (
            "impersonation",
            "Known brand in the display name from an unrelated domain",
            _mail(
                "P06",
                "Microsoft Account Team <no-reply@account-review.example>",
                "Unusual sign-in activity",
                "We detected unusual activity. Secure your account: https://account-review.example/secure",
            ),
        ),
        (
            "impersonation",
            "Lookalike of the recipient's own domain",
            _mail(
                "P07",
                "IT Department <it@examp1e-org.test>",
                "Action required: new security policy",
                "All staff must confirm their login today: https://examp1e-org.test/confirm",
                auth=None,
            ),
        ),
        (
            "impersonation",
            "Delivery company lure asking for a small fee",
            _mail(
                "P08",
                "Parcel Service <delivery@parcel-redeliver.example>",
                "Your parcel is held",
                "Pay the 1.99 redelivery fee to release your parcel: http://198.51.100.7/pay",
            ),
        ),
        (
            "impersonation",
            "Tax refund lure",
            _mail(
                "P09",
                "Tax Office <refunds@tax-refund.example>",
                "You are owed a refund",
                "Claim your refund of 312.40 by entering your card details: "
                "https://tax-refund.example/claim",
                auth=failed("refunds@tax-refund.example"),
            ),
        ),
        (
            "misleading-link",
            "Link text shows one domain and goes to another",
            _mail(
                "P10",
                "Acme <support@acme-mail.example>",
                "Please review your profile",
                "Please review your profile.",
                html=_a("https://collector.example.net/a", "https://acme.example.com/profile"),
            ),
        ),
        (
            "misleading-link",
            "Credentials placed before the at sign in a URL",
            _mail(
                "P11",
                "Rewards <win@rewards.example>",
                "Your reward is waiting",
                "Claim it: http://northwind.example.com@203.0.113.9/claim",
            ),
        ),
        (
            "misleading-link",
            "Punycode lookalike domain",
            _mail(
                "P12",
                "Acme <help@xn--acm-dla.example>",
                "Confirm your details",
                "Confirm your account: https://xn--acm-dla.example/verify",
            ),
        ),
        (
            "attachment",
            "Script inside a ZIP presented as an invoice",
            _mail(
                "P13",
                "Accounts <accounts@invoices-desk.example>",
                "Overdue invoice",
                "Open the attached invoice immediately to avoid penalties.",
                auth=failed("accounts@invoices-desk.example"),
                files=(("invoice.zip", _zip("invoice.pdf.js"), "application/zip"),),
            ),
        ),
        (
            "attachment",
            "Macro-enabled document",
            _mail(
                "P14",
                "HR <hr@people-portal.example>",
                "Updated bonus schedule",
                "Enable editing and content to view the schedule.",
                files=(
                    (
                        "bonus.docm",
                        _zip("word/vbaProject.bin", "[Content_Types].xml"),
                        "application/vnd.ms-word.document.macroenabled.12",
                    ),
                ),
            ),
        ),
        (
            "attachment",
            "Executable with a double extension",
            _mail(
                "P15",
                "Scanner <scan@office-scan.example>",
                "Scanned document",
                "Your scan is attached.",
                files=(("scan.pdf.exe", INERT, "application/octet-stream"),),
            ),
        ),
        (
            "payment-fraud",
            "Executive asks for an urgent secret transfer from free mail",
            _mail(
                "P16",
                "Chief Executive <ceo.office@freemail.example>",
                "Are you at your desk?",
                "I need you to send a wire transfer of 18,500 today. Keep this confidential. "
                "Reply here, I cannot take calls.",
            ),
        ),
        (
            "payment-fraud",
            "Supplier changes bank details from a lookalike domain",
            _mail(
                "P17",
                "PaperCo Accounts <billing@paperc0.example.com>",
                "New bank details",
                "Our bank account has changed. Send all future payments to the new account. "
                "Reply for the details.",
                reply_to="paperco.billing@freemail.example",
            ),
        ),
        (
            "payment-fraud",
            "Gift card request",
            _mail(
                "P18",
                "Sam Lee <sam.lee.boss@freemail.example>",
                "Quick favour",
                "Buy five gift cards for a client today and send me photos of the codes. "
                "Do not tell anyone, it is a surprise.",
            ),
        ),
        (
            "payment-fraud",
            "Payroll diversion with a mismatched reply address",
            _mail(
                "P19",
                "Priya Shah <priya@example.org>",
                "Change my salary account",
                "Please update my payroll bank account before this month's run. Send me the form.",
                reply_to="priya.shah@freemail.example",
                auth=_auth("priya@example.org", spf="fail", dkim="fail", dmarc="fail"),
            ),
        ),
        (
            "payment-fraud",
            "Fake purchase confirmation asking the reader to phone",
            _mail(
                "P20",
                "Order Desk <orders@shop-confirm.example>",
                "Order confirmed: 499.99",
                "Your card was charged 499.99. If you did not order, call +1 555 0100 "
                "immediately to cancel.",
            ),
        ),
    ]


def _ambiguous() -> list[tuple[str, str, bytes]]:
    quoted = "---------- Forwarded message ---------\nFrom: security@northwind-alerts.example\n"
    base = b"To: alex.doe@example.org\r\nDate: Tue, 06 Jan 2026 09:30:00 +0000\r\n"
    return [
        (
            "forwarded",
            "Colleague forwards a suspicious message and asks about it",
            _mail(
                "A01",
                "Sam Lee <sam@example.org>",
                "Fwd: is this real?",
                "Is this real?\n\n" + quoted + "Verify your password: http://203.0.113.45/login",
            ),
        ),
        (
            "forwarded",
            "Forwarded newsletter",
            _mail(
                "A02",
                "Priya Shah <priya@example.org>",
                "Fwd: January reading list",
                "You might like this.\n\n---------- Forwarded message ---------\n"
                "https://fernhill.example.com/list",
            ),
        ),
        (
            "forwarded",
            "Suspicious message attached as an email file",
            _mail(
                "A03",
                "Sam Lee <sam@example.org>",
                "Fwd: please check",
                "Attached for the security team.",
                files=(
                    (
                        "original.eml",
                        b"From: x@mail-quota.example\r\nSubject: full\r\n\r\n"
                        b"https://mail-quota.example/login\r\n",
                        "application/octet-stream",
                    ),
                ),
            ),
        ),
        (
            "missing-authentication",
            "Unknown sender, no authentication, one link",
            _mail(
                "A04",
                "Events <events@meetup-list.example>",
                "You are invited",
                "Register here: https://meetup-list.example/r",
                auth=None,
                received=False,
            ),
        ),
        (
            "missing-authentication",
            "Short message with a shortened link",
            _mail(
                "A05", "J <j@contact.example>", "see this", "https://short.example/x9Qa", auth=None
            ),
        ),
        (
            "missing-authentication",
            "Cold sales approach asking for a reply",
            _mail(
                "A06",
                "Dana <dana@growth-partners.example>",
                "Quick question",
                "Could we talk this week about your infrastructure costs?",
                auth=None,
            ),
        ),
        (
            "malformed-headers",
            "From header is not an address",
            b"From: <<<not an address\r\n" + base + b"Subject: hello\r\n\r\nPlease call me.\r\n",
        ),
        (
            "malformed-headers",
            "No From or Subject header",
            base + b"\r\nYour document is ready: https://files.example.net/d\r\n",
        ),
        (
            "malformed-headers",
            "Multipart message cut off before its closing boundary",
            b"From: reports@vendor.example.com\r\n" + base + b"Subject: Report\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=cut\r\n\r\n"
            b"--cut\r\nContent-Type: text/plain\r\n\r\nThe report follows",
        ),
        (
            "incomplete",
            "Empty body from a known colleague",
            _mail("A10", "Priya Shah <priya@example.org>", "(no subject)", ""),
        ),
    ]


def fixtures() -> list[Fixture]:
    groups: list[tuple[Label, str, list[tuple[str, str, bytes]]]] = [
        ("legitimate", "L", _legitimate()),
        ("phishing", "P", _phishing()),
        ("ambiguous", "A", _ambiguous()),
    ]
    return [
        Fixture(f"{prefix}{index:02}", label, category, why, data)
        for label, prefix, rows in groups
        for index, (category, why, data) in enumerate(rows, 1)
    ]
