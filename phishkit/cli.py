"""Command-line interface for PhishKit Analyzer."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from phishkit import __version__
from phishkit.analyzer import analyze_html
from phishkit.safe_fetch import UnsafeURLError, validate_url
from phishkit.whois_lookup import lookup as whois_lookup


def _read_input(args: argparse.Namespace) -> tuple[str, str, str | None]:
    """Return (html, source_label, page_url)."""
    if args.url:
        if not args.fetch:
            print(
                "error: --url provided but --fetch not given. "
                "Refusing to fetch a possibly-malicious URL without explicit opt-in.",
                file=sys.stderr,
            )
            sys.exit(2)
        import requests  # imported lazily to avoid a hard runtime dep on requests for file mode

        try:
            validate_url(args.url)
        except UnsafeURLError as e:
            print(f"error: refusing to fetch unsafe URL: {e}", file=sys.stderr)
            sys.exit(2)

        try:
            r = requests.get(args.url, timeout=10, allow_redirects=False)
            r.raise_for_status()
        except Exception as e:
            print(f"error: fetch failed: {e}", file=sys.stderr)
            sys.exit(2)
        return r.text, args.url, args.url

    if args.file == "-":
        return sys.stdin.read(), "(stdin)", args.page_url
    p = Path(args.file)
    if not p.exists():
        print(f"error: file not found: {p}", file=sys.stderr)
        sys.exit(2)
    return p.read_text(errors="replace"), str(p), args.page_url


def _print_text(report, whois_results) -> None:
    print(f"Source:     {report.source}")
    if report.title:
        print(f"Title:      {report.title}")
    print(f"Domain:     {report.page_domain or '(unknown — pass --page-url to set)'}")
    print(f"Score:      {report.score}/100  ({report.severity.upper()})")
    if report.impersonated_brands:
        print(f"Brands:     {', '.join(report.impersonated_brands)}")
    print()
    if report.risk_factors:
        print("Risk factors:")
        for f in report.risk_factors:
            print(f"  +{f.weight:>3}  {f.name}")
            print(f"        {f.detail}")
    else:
        print("No phishing risk factors detected.")
    print()
    if report.iocs.urls:
        print(f"URLs ({len(report.iocs.urls)}):")
        for u in report.iocs.urls[:20]:
            print(f"  {u}")
    if report.iocs.ips:
        print(f"IPs ({len(report.iocs.ips)}):")
        for ip in report.iocs.ips:
            print(f"  {ip}")
    if report.iocs.domains:
        print(f"Domains ({len(report.iocs.domains)}):")
        for d in report.iocs.domains[:20]:
            print(f"  {d}")
    if whois_results:
        print()
        print("WHOIS:")
        for w in whois_results:
            if w.error:
                print(f"  {w.domain}: error — {w.error}")
                continue
            age = f"{w.age_days}d old" if w.age_days is not None else "age unknown"
            print(f"  {w.domain}: {age}, registrar={w.registrar or '(unknown)'}")


def _print_json(report, whois_results) -> None:
    payload = {
        "source": report.source,
        "title": report.title,
        "page_domain": report.page_domain,
        "score": report.score,
        "severity": report.severity,
        "impersonated_brands": report.impersonated_brands,
        "risk_factors": [asdict(f) for f in report.risk_factors],
        "iocs": asdict(report.iocs),
    }
    if whois_results:
        payload["whois"] = [
            {
                "domain": w.domain,
                "registrar": w.registrar,
                "creation_date": w.creation_date.isoformat() if w.creation_date else None,
                "age_days": w.age_days,
                "error": w.error,
            }
            for w in whois_results
        ]
    print(json.dumps(payload, indent=2, default=str))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="phishkit",
        description="Static analyzer for suspected phishing HTML pages.",
    )
    p.add_argument("--version", action="version", version=f"phishkit {__version__}")

    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", help="Path to a saved HTML file (or - for stdin)")
    src.add_argument("--url", help="URL to fetch and analyze (requires --fetch)")

    p.add_argument(
        "--fetch",
        action="store_true",
        help="Required confirmation when using --url. We refuse to fetch by default.",
    )
    p.add_argument(
        "--page-url",
        help="Original URL the page was downloaded from (used for domain context "
        "when --file is given)",
    )
    p.add_argument(
        "--whois",
        action="store_true",
        help="Run WHOIS on the page domain and any external form-action domains",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output instead of human-readable",
    )
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    html, source, page_url = _read_input(args)
    report = analyze_html(html, source=source, page_url=page_url)

    whois_results = []
    if args.whois:
        seen = set()
        targets: list[str] = []
        if report.page_domain:
            targets.append(report.page_domain)
            seen.add(report.page_domain)
        for d in report.iocs.domains:
            if d not in seen:
                targets.append(d)
                seen.add(d)
        for d in targets[:5]:  # cap to avoid runaway lookups
            whois_results.append(whois_lookup(d))

    if args.json:
        _print_json(report, whois_results)
    else:
        _print_text(report, whois_results)

    return 1 if report.severity == "high" else 0


if __name__ == "__main__":
    sys.exit(main())
