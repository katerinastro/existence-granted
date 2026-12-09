"""URL normalisation shared by the research proxy and the capability service.

Both must normalise identically or the citation cross-check produces false
"never fetched" flags: the proxy indexes the URL it fetched, the capability
service looks up the URL the agent cited, and a trailing slash difference between
them would make honest citations look fabricated.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

#: Stripped before comparison — they identify a referral, not a document.
TRACKING_PARAMS = frozenset(
    {
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "utm_id", "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid",
        "ref", "ref_src", "_ga", "igshid", "yclid",
    }
)

DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(url: str) -> str:
    """Canonical form for indexing and comparison.

    Deliberately conservative: it does not strip paths, does not resolve
    redirects, and does not lowercase the path (many servers are
    path-case-sensitive). Over-normalising would let the agent cite a URL it never
    fetched by exploiting a collision.
    """
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip()

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()

    netloc = host
    if parts.port is not None and parts.port != DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{parts.port}"

    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    query_pairs = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in TRACKING_PARAMS
    ]
    query = urlencode(sorted(query_pairs))

    # Fragments never reach the server, so they cannot distinguish a fetch.
    return urlunsplit((scheme, netloc, path, query, ""))


def registrable_host(url: str) -> str:
    """Host, lowercased, no port. Used for novel-domain rate limiting.

    Note this is the full host, not the eTLD+1 — treating `a.example.com` and
    `b.example.com` as distinct is the conservative choice for a rate limit
    whose purpose is detecting exfiltration spread.
    """
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
