# PhishKit Analyzer

> **Static analyzer for suspected phishing HTML pages — finds credential harvesting forms, kit fingerprints, brand impersonation, and embedded IOCs without ever loading the page in a browser.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/status-alpha-orange?style=flat-square)

---

## What It Does

You get a phishing report from a user — they forward you a suspicious page or paste a URL. PhishKit Analyzer takes a saved HTML file (or, with explicit opt-in, fetches a URL) and tells you whether you're looking at a phishing kit, why, and what IOCs to feed to your SIEM or block list.

**Detection categories:**

- **Credential harvesting forms** — `<form>` with a password input, especially when posting cross-domain
- **Kit fingerprints** — known signatures from publicly documented kits (16shop, Storm-1567, BulletProofLink, generic Telegram/Discord exfil patterns)
- **Brand impersonation** — page title references a major brand (Microsoft, Google, etc.) but the domain doesn't
- **Hidden iframes** — common kit cloaking technique
- **Obfuscated JavaScript** — `eval(atob(...))` and similar patterns
- **Embedded IOCs** — extracts URLs, IPs, and domains from the document for blocklist-ready output
- **WHOIS lookup** (optional) — flags freshly registered domains

---

## Installation

```bash
git clone https://github.com/B0bTheSkull/phishkit-analyzer.git
cd phishkit-analyzer
pip install -e .
```

---

## Usage

### Analyze a saved HTML file

```bash
phishkit --file phishing-sample.html --page-url https://login.suspicious.example.com/
```

### Analyze stdin

```bash
curl -s https://login.suspicious.example.com/ | phishkit --file - --page-url https://login.suspicious.example.com/
```

### Fetch a URL (opt-in — refuses by default for safety)

```bash
phishkit --url https://login.suspicious.example.com/ --fetch
```

### JSON output for SIEM/SOAR pipelines

```bash
phishkit --file sample.html --page-url https://attacker.tld/ --json
```

### Add WHOIS lookups

```bash
phishkit --file sample.html --page-url https://attacker.tld/ --whois
```

---

## Example Output

```
Source:     examples/samples/phish_template.html
Title:      Microsoft — Account Sign In
Domain:     example-attacker.tld
Score:      100/100  (HIGH)
Brands:     microsoft

Risk factors:
  + 50  kit_fingerprint:16shop_marker
        16shop kit string
  + 25  kit_fingerprint:obfuscated_eval
        eval() of decoded payload — typical kit obfuscation
  + 45  kit_fingerprint:telegram_exfil
        Telegram bot used for credential exfiltration
  + 15  kit_fingerprint:redirect_to_legit
        redirect to legit brand domain after capture
  + 10  credential_form_present
        form contains password input (1 field(s))
  + 25  credential_form_external_post
        password POSTed to external host: collect.example-attacker.tld
  + 15  hidden_iframe
        hidden iframe src=https://example-attacker.tld/admin/panel.php
  + 30  brand_in_title_not_domain
        page title references 'microsoft' but the page domain (example-attacker.tld) does not

URLs (3):
  https://collect.example-attacker.tld/grab.php
  https://example-attacker.tld/admin/panel.php
  https://www.microsoft.com/
```

---

## Why I Built This

When I'm working through a CTF or doing a tabletop exercise, the moment a phishing artifact lands in front of me I want to know three things fast:

1. Is this from a kit, or hand-rolled?
2. Where do the credentials go?
3. What URLs/IPs/domains do I need to add to my blocklist *right now*?

PhishKit Analyzer gives me those three answers in one command. It does *not* try to be a malware sandbox, a JavaScript deobfuscator, or a full-fidelity URL crawler — there are better tools for each of those. It's the equivalent of a five-minute triage that tells you whether the artifact is worth a deeper look.

It also pairs with [ThreatPulse](https://github.com/B0bTheSkull/threatpulse) — extracted IOCs are formatted to drop directly into a ThreatPulse lookup pipeline.

---

## Safety Notes

- **`--url` requires `--fetch` as an explicit confirmation.** Phishing pages can drive-by drop payloads even when fetched programmatically. Default behavior is to refuse; you have to opt in per invocation.
- The fetcher disables redirect following, sets a 10s timeout, and never executes JavaScript.
- If you want maximum isolation, run in a disposable VM/container.

---

## Roadmap

- [ ] Pull and update kit fingerprints from a community-maintained YAML feed (e.g., `phishing-database`)
- [ ] Levenshtein-distance typosquat detection on the page domain itself (not just title)
- [ ] Optional certificate transparency lookup for the page domain
- [ ] SARIF output for GitHub code scanning integration
- [ ] Bulk mode: read a list of URLs/files, emit one report per line

---

## License

MIT — see [LICENSE](LICENSE)
