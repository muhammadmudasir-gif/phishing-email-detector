# Phishing Email Detector

Catch suspicious emails and links with Python. Paste an email, get a **risk score out of 100** and the exact reasons behind it.

**Live demo:** https://muhammadmudasir-gif.github.io/phishing-email-detector/

Project 1 of an 8-project beginner cybersecurity series.

## What it checks

| Area | Examples |
|---|---|
| Sender | Display name claims a brand (PayPal, HBL, JazzCash...) but the address is a different domain; Reply-To mismatch; risky TLDs |
| Authentication | SPF / DKIM / DMARC failures in `Authentication-Results` |
| Links | Raw IP addresses, URL shorteners, `@` host tricks, punycode look-alikes, brand spoofing, link text that shows one domain but goes to another, links to `.exe`/`.js` files, plain `http` |
| Language | Urgency and pressure, prize/reward lures, requests for passwords or card numbers, generic greetings |
| Attachments | Mentions of risky file types |

Verdicts: **LIKELY SAFE** (0-29), **SUSPICIOUS** (30-59), **PHISHING** (60-100).

## Run it

Python 3.8+, standard library only, nothing to install.

```bash
python phishing_detector.py samples/phish1.eml
python phishing_detector.py samples/legit1.eml --json
cat email.txt | python phishing_detector.py -
```

Exit code is `0` for LIKELY SAFE and `1` otherwise, so it works in scripts.

## Test it

```bash
python -m unittest discover -s tests -v
```

The browser demo in `docs/` is a line-for-line port of the same rules. `tests/ui.test.js` loads the real page and checks the buttons, verdicts and HTML escaping.

## Limits (honest ones)

This is a heuristic scorer for learning. It does not check live domain reputation or open attachments, and a careful attacker can avoid every rule here. Use a real mail security gateway for production.

## Author

Mudasir, BS Computer Science, IIUI. [Portfolio](https://muhammadmudasir-gif.github.io/)
