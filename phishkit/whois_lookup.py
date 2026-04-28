"""Thin wrapper around python-whois with sane defaults and graceful failure."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

try:
    import whois  # python-whois
except ImportError:  # pragma: no cover
    whois = None


@dataclass
class WhoisInfo:
    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[datetime] = None
    age_days: Optional[int] = None
    error: Optional[str] = None


def lookup(domain: str) -> WhoisInfo:
    """Look up WHOIS info for a domain. Returns a WhoisInfo with error set on failure."""
    if whois is None:
        return WhoisInfo(domain=domain, error="python-whois not installed")
    try:
        record = whois.whois(domain)
    except Exception as e:
        return WhoisInfo(domain=domain, error=f"whois lookup failed: {e}")

    creation = record.creation_date
    if isinstance(creation, list):
        creation = creation[0] if creation else None

    age_days: Optional[int] = None
    if isinstance(creation, datetime):
        now = datetime.now(creation.tzinfo or timezone.utc)
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        age_days = (now - creation).days

    registrar = record.registrar if hasattr(record, "registrar") else None
    if isinstance(registrar, list):
        registrar = registrar[0] if registrar else None

    return WhoisInfo(
        domain=domain,
        registrar=registrar,
        creation_date=creation if isinstance(creation, datetime) else None,
        age_days=age_days,
    )
