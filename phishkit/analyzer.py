"""Static analysis of a phishing-page HTML document."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from phishkit.brands import BRANDS
from phishkit.fingerprints import KIT_FINGERPRINTS

URL_RE = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)


@dataclass
class RiskFactor:
    name: str
    weight: int
    detail: str


@dataclass
class IOCs:
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    source: str
    score: int
    severity: str
    risk_factors: list[RiskFactor] = field(default_factory=list)
    iocs: IOCs = field(default_factory=IOCs)
    title: Optional[str] = None
    page_domain: Optional[str] = None
    impersonated_brands: list[str] = field(default_factory=list)


def _severity_for(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _detect_kits(text: str) -> list[RiskFactor]:
    out: list[RiskFactor] = []
    for name, pattern, weight, note in KIT_FINGERPRINTS:
        if pattern.search(text):
            out.append(
                RiskFactor(
                    name=f"kit_fingerprint:{name}",
                    weight=weight,
                    detail=note,
                )
            )
    return out


def _detect_credential_form(soup: BeautifulSoup, page_domain: Optional[str]) -> list[RiskFactor]:
    factors: list[RiskFactor] = []
    forms = soup.find_all("form")
    for form in forms:
        passwords = form.find_all("input", {"type": "password"})
        if not passwords:
            continue
        action = form.get("action", "") or ""
        method = (form.get("method", "get") or "get").lower()
        factors.append(
            RiskFactor(
                name="credential_form_present",
                weight=10,
                detail=f"form contains password input ({len(passwords)} field(s))",
            )
        )
        if method != "post":
            continue
        if not action or action.startswith("#") or action.startswith("javascript:"):
            continue
        action_host = urlparse(action).hostname
        if action_host and page_domain and action_host != page_domain:
            factors.append(
                RiskFactor(
                    name="credential_form_external_post",
                    weight=25,
                    detail=f"password POSTed to external host: {action_host}",
                )
            )
    return factors


def _detect_iframes(soup: BeautifulSoup) -> list[RiskFactor]:
    factors: list[RiskFactor] = []
    for iframe in soup.find_all("iframe"):
        style = (iframe.get("style") or "").lower()
        width = (iframe.get("width") or "").strip()
        height = (iframe.get("height") or "").strip()
        is_hidden = (
            "display:none" in style.replace(" ", "")
            or "visibility:hidden" in style.replace(" ", "")
            or width in ("0", "1")
            or height in ("0", "1")
        )
        if is_hidden:
            factors.append(
                RiskFactor(
                    name="hidden_iframe",
                    weight=15,
                    detail=f"hidden iframe src={iframe.get('src', '(none)')}",
                )
            )
    return factors


def _detect_brand_impersonation(
    title: str, page_domain: Optional[str]
) -> tuple[list[RiskFactor], list[str]]:
    factors: list[RiskFactor] = []
    brands_found: list[str] = []
    title_lower = (title or "").lower()
    domain_lower = (page_domain or "").lower()
    for brand in BRANDS:
        if brand in title_lower:
            brands_found.append(brand)
            if brand not in domain_lower:
                factors.append(
                    RiskFactor(
                        name="brand_in_title_not_domain",
                        weight=30,
                        detail=f"page title references '{brand}' but the page domain ({page_domain or 'unknown'}) does not",
                    )
                )
    return factors, brands_found


def _extract_iocs(text: str, page_domain: Optional[str]) -> IOCs:
    urls = sorted({u.rstrip(".,);'\"") for u in URL_RE.findall(text)})
    ips = sorted({ip for ip in IPV4_RE.findall(text) if not ip.startswith(("0.", "127.", "255."))})
    domains_raw = {d.lower() for d in DOMAIN_RE.findall(text)}
    if page_domain:
        domains_raw.discard(page_domain.lower())
    # Filter out obvious junk like file extensions caught as TLDs
    domains = sorted(
        d
        for d in domains_raw
        if not d.endswith((".png", ".jpg", ".gif", ".css", ".js", ".ico"))
    )
    return IOCs(urls=urls, ips=ips, domains=domains)


def analyze_html(
    html: str, source: str = "(stdin)", page_url: Optional[str] = None
) -> AnalysisReport:
    """Analyze a single HTML document and return a risk report."""
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if (soup.title and soup.title.string) else None
    page_domain = urlparse(page_url).hostname if page_url else None

    factors: list[RiskFactor] = []
    factors.extend(_detect_kits(html))
    factors.extend(_detect_credential_form(soup, page_domain))
    factors.extend(_detect_iframes(soup))
    brand_factors, brands_found = _detect_brand_impersonation(title or "", page_domain)
    factors.extend(brand_factors)

    score = min(100, sum(f.weight for f in factors))
    iocs = _extract_iocs(html, page_domain)

    return AnalysisReport(
        source=source,
        score=score,
        severity=_severity_for(score),
        risk_factors=factors,
        iocs=iocs,
        title=title,
        page_domain=page_domain,
        impersonated_brands=brands_found,
    )
