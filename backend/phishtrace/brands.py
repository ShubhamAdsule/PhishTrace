"""A deliberately small list of commonly impersonated brands and their own domains."""

BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com"}),
    "microsoft": frozenset({"microsoft.com", "microsoftonline.com", "office.com", "live.com"}),
    "office365": frozenset({"office.com", "microsoft.com", "microsoftonline.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "google": frozenset({"google.com", "gmail.com", "googlemail.com"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amazon.co.uk", "amazonses.com"}),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "facebookmail.com", "meta.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "dropbox": frozenset({"dropbox.com", "dropboxmail.com"}),
    "adobe": frozenset({"adobe.com"}),
    "fedex": frozenset({"fedex.com"}),
}
