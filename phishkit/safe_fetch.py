"""SSRF protection helpers for user-supplied URLs.

phishkit deals with suspected-phishing URLs, so any fetch must be guarded:
we only allow http/https and reject hosts that resolve to private,
loopback, link-local (e.g. the 169.254.169.254 cloud metadata endpoint),
reserved, multicast or unspecified addresses.
"""
import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = ("http", "https")


class UnsafeURLError(ValueError):
    """Raised when a URL targets a disallowed scheme or private/loopback host."""


def _ip_is_blocked(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def validate_url(url: str) -> str:
    """Validate a URL against SSRF, returning it unchanged if safe.

    Raises UnsafeURLError for disallowed schemes or hosts whose (literal or
    DNS-resolved) addresses fall in a non-public range.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError(f"scheme not allowed: {scheme or '(none)'}")

    host = parts.hostname
    if not host:
        raise UnsafeURLError("URL has no host")

    try:
        candidates = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parts.port or (443 if scheme == "https" else 80))
        except socket.gaierror as e:
            raise UnsafeURLError(f"could not resolve host: {host} ({e})")
        candidates = [ipaddress.ip_address(info[4][0].split("%", 1)[0]) for info in infos]

    for ip in candidates:
        if _ip_is_blocked(ip):
            raise UnsafeURLError(f"host resolves to disallowed address: {ip}")

    return url
