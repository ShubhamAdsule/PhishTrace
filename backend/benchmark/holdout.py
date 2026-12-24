"""Holdout set: written and frozen before the version 3.0 detection rules.

Twenty phishing messages and twenty legitimate near-matches that share their vocabulary.
Do not tune rules against individual entries, and do not edit entries to change a result.
The same author wrote the rules, so this is a check against overfitting the original corpus,
not an independent measure of real-world accuracy. All content is synthetic and inert.
"""

from benchmark.corpus import INERT, PDF, Fixture, _a, _auth, _mail, _zip

_DOC = "application/octet-stream"


def _p(
    n: int, category: str, why: str, sender: str, subject: str, text: str, **kw: object
) -> Fixture:
    number = f"HP{n:02d}"
    return Fixture(number, "phishing", category, why, _mail(number, sender, subject, text, **kw))  # type: ignore[arg-type]


def _l(
    n: int, category: str, why: str, sender: str, subject: str, text: str, **kw: object
) -> Fixture:
    number = f"HL{n:02d}"
    return Fixture(number, "legitimate", category, why, _mail(number, sender, subject, text, **kw))  # type: ignore[arg-type]


def holdout() -> list[Fixture]:
    boss = "Dana Cole <dana.cole@freemail.example>"
    return [
        _p(
            1,
            "credential",
            "Login lure",
            "Support <help@secure-mailbox.example>",
            "Action needed",
            "Log in to restore your mailbox: https://secure-mailbox.example.net/r",
        ),
        _p(
            2,
            "credential",
            "Password expiry lure",
            "IT <it@corp-desk.example>",
            "Password expiry",
            "Your password will expire today. Keep your password here: https://sso-renew.example.net/k",
        ),
        _p(
            3,
            "credential",
            "Identity check",
            "Billing <pay@streamco.example>",
            "Account on hold",
            "Please confirm your identity to continue.",
            html=_a("https://verify-center.example.net/id", "Confirm"),
        ),
        _p(
            4,
            "credential",
            "Voicemail lure",
            "Voicemail <vm@pbx-notify.example>",
            "New voicemail",
            "Sign in to listen to your message.",
            html=_a("https://media-play.example.net/v", "Play"),
        ),
        _p(
            5,
            "impersonation",
            "Digit swap sender",
            "PayPal <service@paypa1.example>",
            "Receipt",
            "Review the charge in your wallet.",
        ),
        _p(
            6,
            "impersonation",
            "Brand in domain",
            "Team <team@microsoft-support.example>",
            "Notice",
            "Your mailbox needs attention. Open https://microsoft-support.example/fix",
        ),
        _p(
            7,
            "impersonation",
            "Own domain lookalike",
            "HR <hr@examp1e.org>",
            "Updated policy",
            "Read the new policy: https://examp1e.org/policy",
        ),
        _p(
            8,
            "bec",
            "Payment diversion",
            "Accounts <ar@supplier-desk.example>",
            "New account details",
            "We have changed our bank account. Please send this month's "
            "payment to the new account below.",
        ),
        _p(
            9,
            "bec",
            "Gift cards",
            boss,
            "Quick favour",
            "I am in a meeting. Buy five gift cards today and email me photos of the codes.",
        ),
        _p(
            10,
            "bec",
            "Secret transfer",
            boss,
            "Confidential",
            "I need you to wire 18,000 urgently today. Keep this confidential, "
            "I cannot take calls.",
        ),
        _p(
            11,
            "bec",
            "Payroll diversion",
            "Sam Lee <sam.lee@freemail.example>",
            "Payroll update",
            "Please update my direct deposit to my new bank account before the next pay run.",
        ),
        _p(
            12,
            "link",
            "Disguised link",
            "Docs <docs@filehub.example>",
            "Signature required",
            "Please sign in to review.",
            html=_a("https://collector.example.net/a", "https://portal.example.org/sign"),
        ),
        _p(
            13,
            "attachment",
            "Macro lure",
            "Vendor <ap@parts.example>",
            "Invoice",
            "Open the invoice and click Enable Content to view it.",
            files=(("invoice.xlsm", b"PK\x03\x04 inert", _DOC),),
        ),
        _p(
            14,
            "attachment",
            "Password archive",
            "Courier <track@ship.example>",
            "Parcel documents",
            "Documents attached. The archive password is 4471.",
            files=(("docs.zip", _zip("label.js"), "application/zip"),),
        ),
        _p(
            15,
            "attachment",
            "Script file",
            "Jobs <cv@talent.example>",
            "Application",
            "My resume is attached.",
            files=(("resume.pdf.js", INERT, _DOC),),
        ),
        _p(
            16,
            "credential",
            "Plain callback lure",
            "Desk <desk@help-now.example>",
            "Refund",
            "Call 000-000 to claim your refund.",
        ),
        _p(
            17,
            "credential",
            "Unlock lure",
            "Cloud <no-reply@storage-alert.example>",
            "Locked",
            "Unlock your account now: http://198.51.100.9/u",
            auth=_auth("no-reply@storage-alert.example", dmarc="fail", spf="fail"),
        ),
        _p(
            18,
            "bec",
            "Invoice redirect",
            "Finance <finance@vendor-pay.example>",
            "Remittance change",
            "Our beneficiary account has changed. Use the new IBAN for all outstanding invoices.",
            reply_to="collect@other-mail.example",
        ),
        _p(
            19,
            "credential",
            "Reply phishing",
            "Admin <admin@tickets.example>",
            "Verification",
            "Reply with your username and password to avoid closure.",
        ),
        _p(
            20,
            "impersonation",
            "Brand link",
            "Alerts <a@notify.example>",
            "Delivery",
            "Track it: https://fedex-tracking.example.net/p",
        ),
        _l(
            1,
            "credential",
            "Own domain sign in",
            "IT <it@example.org>",
            "Password expiry",
            "Your password will expire today. Sign in at https://sso.example.org/password",
        ),
        _l(
            2,
            "credential",
            "Own reset",
            "Acme <no-reply@acme.example.com>",
            "Reset your password",
            "Reset your password here: https://acme.example.com/r/1",
        ),
        _l(
            3,
            "credential",
            "Mail vendor link too",
            "Shop <hi@shop.example.com>",
            "Your account",
            "Sign in to see your orders: https://shop.example.com/o",
            html=_a("https://shop.example.com/o", "Orders")
            + _a("https://click.mail.example.net/u", "Unsubscribe"),
        ),
        _l(
            4,
            "credential",
            "No link advice",
            "Bank <a@northwind.example.com>",
            "Stay safe",
            "We will never ask you to confirm your password by email.",
        ),
        _l(
            5,
            "bec",
            "Unchanged details",
            "Accounts <ar@paperco.example.com>",
            "Invoice",
            "Our bank account details have not changed. Please pay invoice 88 as usual.",
            files=(("invoice.pdf", PDF, "application/pdf"),),
        ),
        _l(
            6,
            "bec",
            "Gift card promo",
            "Store <news@trail.example.com>",
            "Gift cards",
            "Gift cards are now on sale. Buy one for a friend today.",
        ),
        _l(
            7,
            "bec",
            "Fraud warning",
            "Security <sec@example.org>",
            "Scam warning",
            "Never buy gift cards or wire money urgently because an email asks you to.",
        ),
        _l(
            8,
            "bec",
            "Routine transfer",
            "Sam Lee <sam@example.org>",
            "Transfer today",
            "Please process the scheduled transfer to the landlord today, "
            "it is in the finance system.",
        ),
        _l(
            9,
            "bec",
            "Own details form",
            "HR <hr@example.org>",
            "Payroll",
            "If your bank details changed, update them in the HR portal: https://hr.example.org/me",
        ),
        _l(
            10,
            "link",
            "Tracking link text",
            "News <n@fernhill.example.com>",
            "Offers",
            "Our offers this week.",
            html=_a("https://click.mail.example.net/o", "fernhill.example.com"),
        ),
        _l(
            11,
            "attachment",
            "Internal macro file",
            "Priya <priya@example.org>",
            "Model",
            "The budget model is attached.",
            files=(("model.xlsm", b"PK\x03\x04 inert", _DOC),),
        ),
        _l(
            12,
            "attachment",
            "Protected payslip",
            "Payroll <payroll@example.org>",
            "Payslip",
            "The password for your payslip is your staff number.",
            files=(("payslip.pdf", PDF, "application/pdf"),),
        ),
        _l(
            13,
            "attachment",
            "Source zip",
            "Dev <dev@partner.example.com>",
            "Build",
            "Scripts attached as discussed.",
            files=(("tools.zip", _zip("build.sh"), "application/zip"),),
        ),
        _l(
            14,
            "impersonation",
            "Real brand",
            "PayPal <service@paypal.com>",
            "Receipt",
            "You sent a payment. Details: https://paypal.com/activity",
        ),
        _l(
            15,
            "impersonation",
            "Partner domain",
            "Jo <jo@partner.example.com>",
            "Agenda",
            "Agenda: https://partner.example.com/a",
        ),
        _l(
            16,
            "credential",
            "SSO from vendor",
            "Notify <n@workspace.example.com>",
            "Comment",
            "Sam commented on your file: https://workspace.example.com/c/1",
        ),
        _l(
            17,
            "credential",
            "Event signup",
            "Events <e@guild.example.org>",
            "Register",
            "Confirm your place: https://tickets.example.net/e/9",
        ),
        _l(
            18,
            "bec",
            "Expense query",
            "Finance <fin@example.org>",
            "Urgent: expenses",
            "Submit your expense receipts today, payment runs tomorrow.",
        ),
        _l(
            19,
            "credential",
            "Security tips",
            "IT <it@example.org>",
            "Tips",
            "Do not reply with your password. Report odd mail to the desk.",
        ),
        _l(20, "bec", "Meeting", boss, "Lunch", "I am in a meeting until two, lunch after?"),
    ]
