"""Certificate trust for outbound HTTPS. Verification and hostname checks are always on."""

import ssl

import certifi


def context(ca_file: str | None = None) -> ssl.SSLContext:
    """The operating system's trusted roots plus Certifi's bundle.

    Windows fetches some root certificates only when its own TLS stack asks for them, so
    Python can miss a root that other programs trust. A custom CA file replaces both
    sources, so a connection that names one trusts nothing else.
    """
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    trusted = ssl.create_default_context()
    trusted.load_verify_locations(cafile=certifi.where())
    return trusted


def certificate_problem(error: BaseException) -> str | None:
    """A safe explanation if the error is a failed certificate check, else None.

    Only OpenSSL's fixed reason text is used: never headers, URLs or keys.
    """
    # urllib wraps the error in URLError.reason; SSLError has its own unrelated "reason".
    reason = error if isinstance(error, ssl.SSLError) else getattr(error, "reason", None)
    if not isinstance(reason, ssl.SSLCertVerificationError):
        return None
    detail = str(getattr(reason, "verify_message", "") or "unknown reason")[:120]
    return f"TLS certificate verification failed ({detail}). No request or key was sent."
