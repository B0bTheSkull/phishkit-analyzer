# Reading a phishing kit without loading it in a browser

> A static analyzer that tells you — in one command — whether you're looking at a kit, where the credentials go, and which IOCs to feed to your blocklist.

## TL;DR

PhishKit Analyzer is a Python CLI that tears apart a phishing HTML file using only BeautifulSoup and regex: no JavaScript engine, no headless browser, no network connection required. Point it at a saved page and it tells you the risk score, which known kit family left fingerprints, what brand is being impersonated, and the full set of URLs and IPs ready to drop into a blocklist or SIEM pipeline.

---

## Why static analysis

The obvious alternative to static analysis is to load the page in a sandboxed browser and watch what it does. That's the right call for some problems. It's the wrong call for triage.

Phishing pages are increasingly adversarial at the network layer: they geo-block researchers, fingerprint headless Chrome, and redirect VPN exit nodes to a 404. A browser-based sandbox has to work around all of that. Static analysis sidesteps the problem entirely — there's nothing for the anti-bot checks to detect because the page never runs at all.

The second reason is speed. A browser sandbox that faithfully captures credential exfil behavior takes seconds to spin up and typically requires a VM or container. Triaging 50 reported phishing URLs a day in that environment is painful. `phishkit --file sample.html` finishes in milliseconds and can be wired directly into a SOAR playbook.

The third reason is safety. Static analysis never evaluates the JavaScript, never triggers a redirect, never phones home for a second-stage payload. The worst thing this tool does is parse HTML and run a regex over it.

---

## How the detection works

The analyzer runs four passes over the document, all at parse time:

### 1. Kit fingerprints

`fingerprints.py` holds a table of compiled regex patterns drawn from publicly documented kit families. Each entry has a name, a pattern, a severity weight, and a source note:

```
("antibot_marker",   re.compile(r"function\s+antibot|var\s+antibot\s*="),   30, "anti-bot function commonly bundled with kits")
("telegram_exfil",   re.compile(r"api\.telegram\.org/bot[0-9A-Za-z:_-]+/sendMessage"), 45, "Telegram bot exfil")
("obfuscated_eval",  re.compile(r"eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)"), 25, "eval-of-decoded payload")
```

The weights are additive and capped at 100. A Telegram exfil endpoint (`+45`) plus a brand title mismatch (`+30`) plus a credential POST to a PHP file (`+15`) is already `HIGH` before touching any other signal. The scoring was deliberately conservative: I'd rather you look at a medium-risk file that turns out clean than miss a high-confidence kit.

The kit table currently covers 16shop, Storm-1567, BulletProofLink, and generic Telegram/Discord exfil patterns. The README roadmap includes pulling fingerprints from a community-maintained YAML feed so the table can be updated without shipping a new release.

### 2. Credential form detection

BeautifulSoup walks every `<form>` element. A form with a `<input type="password">` gets a baseline weight. If that form also POSTs cross-domain — the `action` URL resolves to a different host than the page's own domain — it gets an additional `+25`. That one pattern alone is one of the clearest signals in all of phishing analysis: legitimate login pages post to themselves; kits post to collection servers.

### 3. Brand impersonation

The page `<title>` is checked against a 40-brand list (Microsoft, Google, PayPal, banking brands, shipping carriers, crypto exchanges). If the title mentions a brand and the page domain does not contain that same brand string, the score climbs `+30`. This catches the overwhelming majority of real-world cases — the kit wraps itself in Microsoft's branding while hosted on a compromised WordPress site or a freshly registered `m1cr0s0ft-login[.]example` lookalike.

### 4. IOC extraction

After scoring, the analyzer does one more pass over the raw HTML with a URL regex, an IPv4 regex, and a domain regex. The result is a deduplicated, sorted list of every URL, IP, and domain in the document — formatted to paste directly into a threat intel platform or blocklist.

---

## Demo: a synthetic Microsoft 365 knockoff

I built a safe synthetic fixture at `/tmp/sample-phish.html` — a fake M365 login page with a credential form posting to `/cgi-bin/collect.php`, a brand `<img>` hotlinking microsoft.com, a simulated anti-bot config block, and a hidden 1x1 iframe. Nothing live, nothing functional. Here's what the analyzer reported:

```
$ phishkit --file /tmp/sample-phish.html \
           --page-url "https://m1cr0s0ft-login.suspicious-portal.example/signin"

Source:     /tmp/sample-phish.html
Title:      Microsoft 365 — Sign In to Your Account
Domain:     m1cr0s0ft-login.suspicious-portal.example
Score:      100/100  (HIGH)
Brands:     microsoft

Risk factors:
  + 50  kit_fingerprint:16shop_marker
        16shop kit string
  + 30  kit_fingerprint:antibot_marker
        anti-bot function commonly bundled with kits
  + 20  kit_fingerprint:blocked_country_check
        geo-blocking config string used to evade researchers
  + 25  kit_fingerprint:obfuscated_eval
        eval-of-decoded payload — typical kit obfuscation
  + 15  kit_fingerprint:credential_post_php
        form POSTing to a .php endpoint — common kit pattern
  + 10  credential_form_present
        form contains password input (1 field(s))
  + 15  hidden_iframe
        hidden iframe src=https://malicious-logger.invalid/track.php
  + 30  brand_in_title_not_domain
        page title references 'microsoft' but the page domain
        (m1cr0s0ft-login.suspicious-portal.example) does not
```

Full output including the extracted IOC list is in [`screenshots/sample-analysis.txt`](screenshots/sample-analysis.txt). Exit code is `1` on HIGH severity — designed to fail a CI check or trigger a SOAR action without any wrapper logic.

---

## Where it fits in the workflow

**Takedown operations.** Before you can request a takedown through a hosting provider or a CERT, you need documented evidence: the hosting domain, the registrar, the collection endpoint, what brand is being impersonated. The analyzer's JSON output (`--json`) provides all of that in a structured format ready to paste into a takedown request template.

**Threat intel feeds.** The IOC list extracted from the HTML is blocklist-ready: deduplicated, sorted, filtered to remove obvious junk. It plugs directly into ThreatPulse or any STIX/TAXII pipeline. Even a low-confidence partial match is useful — if the page mentions a known exfil domain in a script comment, that domain goes on the watchlist.

**Training datasets.** ML-based phishing detection models need labeled ground truth. Static analysis at scale — running the analyzer in batch mode over a corpus of reported pages — produces a labeled feature set (credential form present, kit fingerprint matched, brand mismatch) without requiring human review of every sample. The weighted scoring is a ready-made feature vector.

**Security awareness training.** Being able to point at a real (or realistic synthetic) phishing page and say "here's exactly why this was flagged — the form posts to a PHP file on a domain registered 3 days ago, and the page title says Microsoft but the URL doesn't" is far more memorable than a slide deck. The tool was designed to explain its reasoning, not just emit a verdict.

---

## Limits and what I'd build next

**Heavily obfuscated kits.** If a kit ships all its logic as a single encoded blob and there are no plaintext kit strings left in the HTML, the fingerprint pass won't fire. The credential form and brand checks may still catch it — the HTML structure has to be parseable — but a sophisticated kit can strip most of the static surface area. The right answer is a JavaScript deobfuscator as a preprocessing step; that's on the roadmap.

**Server-side redirect logic.** Some kits serve a completely generic HTML page to unknown visitors and only serve the phishing content after a server-side challenge (cookie check, IP allowlist, time-gated URL). The saved HTML from the first request will look clean because the malicious content never loaded. Static analysis has no visibility into this at all. Knowing this isn't a limitation to fix — it's a reminder that static analysis is triage, not a complete verdict.

**Levenshtein typosquat detection.** The brand check currently only looks at the title. The page domain itself (`m1cr0s0ft-login[.]example`) is an equally strong signal; a Levenshtein distance check against the brand list on the domain label would catch it. This is the next feature I plan to ship.

---

## What I'd do differently

- **Wire in a community fingerprint feed from the start.** Hardcoded regex in a Python file works fine for a first version; it becomes a maintenance problem the moment a new kit family emerges. A YAML feed with a daily pull would keep the signatures current without a new release.
- **Add a bulk mode before anything else.** Every realistic use case involves more than one file. I built the single-file CLI because it was the right MVP, but the first time I tried to run it against a corpus of 200 samples I immediately wanted `--list samples.txt`.
- **Integrate WHOIS into the score.** Right now WHOIS is an optional output-only flag. A freshly registered domain (< 30 days) is a strong signal and should add weight to the risk score directly, not just appear in the output for a human to notice.

---

## Resources

- [APWG eCrime reports](https://apwg.org/resources/apwg-reports/) — quarterly statistics on most-impersonated brands
- [Microsoft MSRC blog — Storm-1567 / BulletProofLink writeups](https://www.microsoft.com/security/blog/)
- [Zscaler ThreatLabz — 16shop analysis](https://www.zscaler.com/blogs/security-research)
- The repo: [github.com/B0bTheSkull/phishkit-analyzer](https://github.com/B0bTheSkull/phishkit-analyzer)
