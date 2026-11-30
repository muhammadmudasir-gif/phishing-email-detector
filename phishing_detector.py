#!/usr/bin/env python3
"""Phishing Email Detector.

Scores an email (raw .eml text or plain text) for phishing indicators and
extracts/inspects every link. Pure standard library, no dependencies.

Usage:
    python phishing_detector.py samples/phish1.eml
    python phishing_detector.py samples/legit1.eml --json
"""
import argparse
import email
import json
import re
import sys
from email import policy
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
HREF_RE = re.compile(
    r"<a\s[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL
)
TAG_RE = re.compile(r"<[^>]+>")
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

URGENCY_WORDS = [
    "urgent", "immediately", "act now", "within 24 hours", "final notice",
    "suspended", "verify your account", "account will be closed", "limited time",
    "confirm your identity", "unusual activity", "security alert", "expires today",
]
CREDENTIAL_WORDS = [
    "password", "login", "log in", "sign in", "credit card", "ssn",
    "social security", "bank account", "pin number", "one-time code", "otp",
]
LURE_WORDS = [
    "you won", "you have won", "winner", "claim now", "claim your", "prize", "lottery",
    "congratulations", "free gift", "gift card", "inheritance", "refund is waiting",
    "cash reward", "selected to receive",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
}
RISKY_TLDS = {".zip", ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf", ".work", ".support"}
DANGEROUS_EXT = (".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".iso", ".hta", ".lnk")
BRANDS = {
    "paypal": "paypal.com", "microsoft": "microsoft.com", "apple": "apple.com",
    "amazon": "amazon.com", "google": "google.com", "netflix": "netflix.com",
    "facebook": "facebook.com", "instagram": "instagram.com", "dhl": "dhl.com",
    "hbl": "hbl.com", "easypaisa": "easypaisa.com.pk", "jazzcash": "jazzcash.com.pk",
}


def registrable_domain(host):
    """Crude registrable domain (handles common 2-part TLDs like com.pk)."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if parts[-2] in {"com", "co", "org", "net", "gov", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def strip_html(text):
    return TAG_RE.sub(" ", text)


def parse_message(raw):
    """Return dict(headers, body_text, body_html)."""
    msg = email.message_from_string(raw, policy=policy.default)
    has_headers = bool(msg.keys())
    body_text, body_html = "", ""
    if has_headers and msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain":
                body_text += part.get_content()
            elif ctype == "text/html":
                body_html += part.get_content()
    elif has_headers:
        content = msg.get_content()
        if msg.get_content_type() == "text/html":
            body_html = content
        else:
            body_text = content
    else:
        body_text = raw
    headers = {k.lower(): str(v) for k, v in msg.items()} if has_headers else {}
    return {"headers": headers, "text": body_text, "html": body_html}


def extract_links(text, html):
    """Return list of (href, display_text_or_None)."""
    links = []
    seen = set()
    for href, label in HREF_RE.findall(html):
        links.append((href.strip(), strip_html(label).strip() or None))
        seen.add(href.strip())
    for url in URL_RE.findall(text + " " + strip_html(html)):
        url = url.rstrip(".,;")
        if url not in seen:
            links.append((url, None))
            seen.add(url)
    return links


def analyze_link(href, label=None):
    """Return list of (points, reason) findings for a single link."""
    findings = []
    try:
        p = urlparse(href)
    except ValueError:
        return [(10, f"Malformed URL: {href[:60]}")]
    host = (p.hostname or "").lower()
    if not host:
        return findings
    if IPV4_RE.match(host):
        findings.append((25, f"Link uses a raw IP address instead of a domain: {host}"))
    if host in SHORTENERS:
        findings.append((12, f"URL shortener hides the real destination: {host}"))
    if p.scheme == "http":
        findings.append((6, f"Link is not encrypted (http): {host}"))
    if "@" in (p.netloc or ""):
        findings.append((20, f"URL contains '@' to disguise the real host: {href[:60]}"))
    if host.startswith("xn--") or ".xn--" in host:
        findings.append((15, f"Punycode (possible look-alike) domain: {host}"))
    for tld in RISKY_TLDS:
        if host.endswith(tld):
            findings.append((10, f"Suspicious top-level domain {tld}: {host}"))
            break
    if host.count(".") >= 4:
        findings.append((8, f"Excessive subdomains: {host}"))
    if host.count("-") >= 3:
        findings.append((6, f"Many hyphens in domain: {host}"))
    reg = registrable_domain(host)
    for brand, real in BRANDS.items():
        if brand in host and reg != real:
            findings.append((22, f"Brand '{brand}' used in a domain that is not {real}: {host}"))
            break
    if label:
        m = URL_RE.search(label)
        if m:
            shown = urlparse(m.group(0)).hostname or ""
            if shown and registrable_domain(shown) != registrable_domain(host):
                findings.append(
                    (30, f"Link text shows {shown} but actually goes to {host}")
                )
    if p.path.lower().endswith(DANGEROUS_EXT):
        findings.append((20, f"Link points to an executable/script file: {p.path}"))
    return findings


def analyze(raw):
    parsed = parse_message(raw)
    headers, text, html = parsed["headers"], parsed["text"], parsed["html"]
    findings = []
    full_text = (text + " " + strip_html(html)).lower()

    # --- header checks ---
    frm = headers.get("from", "")
    reply_to = headers.get("reply-to", "")
    m = re.search(r"<([^>]+)>", frm)
    from_addr = (m.group(1) if m else frm).strip().lower()
    from_domain = from_addr.split("@")[-1] if "@" in from_addr else ""
    display = re.sub(r"<[^>]+>", "", frm).strip().strip('"').lower()
    if reply_to:
        m2 = re.search(r"<([^>]+)>", reply_to)
        rt_addr = (m2.group(1) if m2 else reply_to).strip().lower()
        rt_domain = rt_addr.split("@")[-1] if "@" in rt_addr else ""
        if rt_domain and from_domain and registrable_domain(rt_domain) != registrable_domain(from_domain):
            findings.append((18, f"Reply-To domain ({rt_domain}) differs from From domain ({from_domain})"))
    for brand, real in BRANDS.items():
        if brand in display and from_domain and registrable_domain(from_domain) != real:
            findings.append((25, f"Sender name claims '{brand}' but the address is @{from_domain}"))
            break
    for tld in RISKY_TLDS:
        if from_domain.endswith(tld):
            findings.append((12, f"Sender domain uses a suspicious top-level domain {tld}: @{from_domain}"))
            break
    auth = headers.get("authentication-results", "").lower()
    for mech in ("spf", "dkim", "dmarc"):
        if re.search(rf"{mech}=(fail|softfail|none)", auth):
            findings.append((12, f"{mech.upper()} check did not pass"))

    # --- content checks ---
    subject_l = headers.get("subject", "").lower()
    hits = [w for w in URGENCY_WORDS if w in full_text]
    if hits:
        findings.append((min(5 * len(hits), 20), "Urgency/pressure language: " + ", ".join(hits[:4])))
    lures = [w for w in LURE_WORDS if w in full_text or w in subject_l]
    if lures:
        findings.append((min(8 * len(lures), 24), "Prize/reward lure language: " + ", ".join(lures[:4])))
    cred = [w for w in CREDENTIAL_WORDS if w in full_text]
    if cred:
        findings.append((min(4 * len(cred), 16), "Asks for sensitive information: " + ", ".join(cred[:4])))
    if re.search(r"dear (customer|user|client|member|account holder)", full_text):
        findings.append((8, "Generic greeting instead of your name"))
    subject = headers.get("subject", "")
    if subject and subject.isupper() and len(subject) > 8:
        findings.append((5, "Subject line is ALL CAPS"))
    if full_text.count("!") >= 4:
        findings.append((4, "Excessive exclamation marks"))

    # --- attachments mentioned ---
    for ext in DANGEROUS_EXT:
        if re.search(r"[\w\-]+" + re.escape(ext) + r"\b", full_text):
            findings.append((20, f"Mentions a risky attachment type ({ext})"))
            break

    # --- links ---
    links = extract_links(text, html)
    link_reports = []
    for href, label in links:
        lf = analyze_link(href, label)
        link_reports.append({"url": href, "label": label, "findings": [r for _, r in lf]})
        findings.extend(lf)

    score = min(sum(p for p, _ in findings), 100)
    if score >= 60:
        verdict = "PHISHING"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY SAFE"
    return {
        "score": score,
        "verdict": verdict,
        "reasons": [r for _, r in sorted(findings, key=lambda x: -x[0])],
        "links": link_reports,
        "from": frm,
        "subject": subject,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Detect phishing indicators in an email.")
    ap.add_argument("file", help="Path to .eml / text file, or '-' for stdin")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    args = ap.parse_args(argv)
    raw = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8", errors="replace").read()
    result = analyze(raw)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Verdict : {result['verdict']}  (risk score {result['score']}/100)")
        if result["subject"]:
            print(f"Subject : {result['subject']}")
        if result["from"]:
            print(f"From    : {result['from']}")
        print("\nReasons:")
        for r in result["reasons"] or ["No red flags found."]:
            print(f"  - {r}")
        if result["links"]:
            print("\nLinks found:")
            for l in result["links"]:
                flag = " [!]" if l["findings"] else ""
                print(f"  * {l['url']}{flag}")
    return 0 if result["verdict"] == "LIKELY SAFE" else 1


if __name__ == "__main__":
    sys.exit(main())
