from pathlib import Path

import pytest

from phishkit.analyzer import analyze_html

SAMPLES = Path(__file__).parent.parent / "examples" / "samples"


@pytest.fixture
def benign_html():
    return (SAMPLES / "benign_login.html").read_text()


@pytest.fixture
def phish_html():
    return (SAMPLES / "phish_template.html").read_text()


def test_benign_low_score(benign_html):
    report = analyze_html(benign_html, page_url="https://myapp.example.com/login")
    assert report.severity in ("low", "medium")
    assert report.score < 60


def test_phish_high_score(phish_html):
    report = analyze_html(phish_html, page_url="https://example-attacker.tld/login")
    assert report.severity == "high"
    assert report.score >= 60


def test_phish_detects_external_form_post(phish_html):
    report = analyze_html(phish_html, page_url="https://example-attacker.tld/login")
    factor_names = [f.name for f in report.risk_factors]
    assert "credential_form_external_post" in factor_names


def test_phish_detects_brand_impersonation(phish_html):
    report = analyze_html(phish_html, page_url="https://example-attacker.tld/login")
    assert "microsoft" in report.impersonated_brands
    assert any(f.name == "brand_in_title_not_domain" for f in report.risk_factors)


def test_phish_detects_kit_fingerprints(phish_html):
    report = analyze_html(phish_html, page_url="https://example-attacker.tld/login")
    factor_names = [f.name for f in report.risk_factors]
    assert any("kit_fingerprint:obfuscated_eval" == n for n in factor_names)
    assert any("kit_fingerprint:telegram_exfil" == n for n in factor_names)
    assert any("kit_fingerprint:redirect_to_legit" == n for n in factor_names)


def test_phish_detects_hidden_iframe(phish_html):
    report = analyze_html(phish_html, page_url="https://example-attacker.tld/login")
    factor_names = [f.name for f in report.risk_factors]
    assert "hidden_iframe" in factor_names


def test_iocs_extracted(phish_html):
    report = analyze_html(phish_html, page_url="https://example-attacker.tld/login")
    assert any("collect.example-attacker.tld" in u for u in report.iocs.urls)
    # The page domain itself should not appear in extracted domains
    assert "example-attacker.tld" not in report.iocs.domains


def test_score_capped_at_100():
    # Stack many heavy fingerprints into one document
    big = (
        "<html><head><title>Microsoft Apple Google</title></head>"
        "<body>16shop "
        "<script>eval(atob('aGVsbG8='));"
        "fetch('https://api.telegram.org/bot1:abc/sendMessage');"
        "fetch('https://discord.com/api/webhooks/123/abcdefghijkl');"
        "</script></body></html>"
    )
    report = analyze_html(big, page_url="https://attack.example/")
    assert report.score == 100
