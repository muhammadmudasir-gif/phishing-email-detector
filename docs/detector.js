// Browser port of phishing_detector.py (same rules, same weights).
(function (root) {
  const URL_RE = /https?:\/\/[^\s<>"')\]]+/gi;
  const HREF_RE = /<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  const TAG_RE = /<[^>]+>/g;
  const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
  const URGENCY = ["urgent","immediately","act now","within 24 hours","final notice","suspended","verify your account","account will be closed","limited time","confirm your identity","unusual activity","security alert","expires today"];
  const CRED = ["password","login","log in","sign in","credit card","ssn","social security","bank account","pin number","one-time code","otp"];
  const LURE = ["you won","you have won","winner","claim now","claim your","prize","lottery","congratulations","free gift","gift card","inheritance","refund is waiting","cash reward","selected to receive"];
  const SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly","rb.gy"]);
  const RISKY_TLDS = [".zip",".top",".xyz",".click",".gq",".tk",".ml",".cf",".work",".support"];
  const DANGEROUS_EXT = [".exe",".scr",".bat",".cmd",".js",".vbs",".jar",".iso",".hta",".lnk"];
  const BRANDS = {paypal:"paypal.com",microsoft:"microsoft.com",apple:"apple.com",amazon:"amazon.com",google:"google.com",netflix:"netflix.com",facebook:"facebook.com",instagram:"instagram.com",dhl:"dhl.com",hbl:"hbl.com",easypaisa:"easypaisa.com.pk",jazzcash:"jazzcash.com.pk"};

  function registrable(host) {
    host = host.toLowerCase().replace(/^\.+|\.+$/g, "");
    const p = host.split(".");
    if (p.length <= 2) return host;
    if (["com","co","org","net","gov","edu"].includes(p[p.length-2]) && p[p.length-1].length === 2) return p.slice(-3).join(".");
    return p.slice(-2).join(".");
  }
  const stripHtml = (t) => t.replace(TAG_RE, " ");

  function parse(raw) {
    const split = raw.search(/\r?\n\r?\n/);
    const headBlock = split === -1 ? raw : raw.slice(0, split);
    const looksLikeHeaders = /^[A-Za-z-]+:\s/.test(headBlock) && !/^\s*</.test(raw);
    if (!looksLikeHeaders) return { headers: {}, text: raw, html: "" };
    const headers = {};
    let last = null;
    headBlock.split(/\r?\n/).forEach((line) => {
      if (/^\s/.test(line) && last) { headers[last] += " " + line.trim(); return; }
      const i = line.indexOf(":");
      if (i > 0) { last = line.slice(0, i).toLowerCase(); headers[last] = line.slice(i + 1).trim(); }
    });
    const body = split === -1 ? "" : raw.slice(split).replace(/^\s+/, "");
    const isHtml = /text\/html/i.test(headers["content-type"] || "") || /^\s*<(html|body|p|div)/i.test(body);
    return { headers, text: isHtml ? "" : body, html: isHtml ? body : "" };
  }

  function extractLinks(text, html) {
    const links = [], seen = new Set();
    let m;
    HREF_RE.lastIndex = 0;
    while ((m = HREF_RE.exec(html))) { links.push([m[1].trim(), stripHtml(m[2]).trim() || null]); seen.add(m[1].trim()); }
    (text + " " + stripHtml(html)).replace(URL_RE, (u) => {
      u = u.replace(/[.,;]+$/, "");
      if (!seen.has(u)) { links.push([u, null]); seen.add(u); }
      return u;
    });
    return links;
  }

  function analyzeLink(href, label) {
    const f = [];
    let u;
    try { u = new URL(href); } catch (e) { return [[10, "Malformed URL: " + href.slice(0, 60)]]; }
    const host = u.hostname.toLowerCase();
    if (!host) return f;
    if (IPV4_RE.test(host)) f.push([25, "Link uses a raw IP address instead of a domain: " + host]);
    if (SHORTENERS.has(host)) f.push([12, "URL shortener hides the real destination: " + host]);
    if (u.protocol === "http:") f.push([6, "Link is not encrypted (http): " + host]);
    if (/^[a-z]+:\/\/[^/]*@/i.test(href)) f.push([20, "URL contains '@' to disguise the real host: " + href.slice(0, 60)]);
    if (host.startsWith("xn--") || host.includes(".xn--")) f.push([15, "Punycode (possible look-alike) domain: " + host]);
    for (const t of RISKY_TLDS) if (host.endsWith(t)) { f.push([10, "Suspicious top-level domain " + t + ": " + host]); break; }
    if ((host.match(/\./g) || []).length >= 4) f.push([8, "Excessive subdomains: " + host]);
    if ((host.match(/-/g) || []).length >= 3) f.push([6, "Many hyphens in domain: " + host]);
    const reg = registrable(host);
    for (const [b, real] of Object.entries(BRANDS)) if (host.includes(b) && reg !== real) { f.push([22, "Brand '" + b + "' used in a domain that is not " + real + ": " + host]); break; }
    if (label) {
      const mm = label.match(/https?:\/\/[^\s<>"')\]]+/i);
      if (mm) {
        let shown = ""; try { shown = new URL(mm[0]).hostname; } catch (e) {}
        if (shown && registrable(shown) !== registrable(host)) f.push([30, "Link text shows " + shown + " but actually goes to " + host]);
      }
    }
    if (DANGEROUS_EXT.some((e) => u.pathname.toLowerCase().endsWith(e))) f.push([20, "Link points to an executable/script file: " + u.pathname]);
    return f;
  }

  function analyze(raw) {
    const { headers, text, html } = parse(raw);
    const findings = [];
    const full = (text + " " + stripHtml(html)).toLowerCase();
    const frm = headers["from"] || "", replyTo = headers["reply-to"] || "";
    const m = frm.match(/<([^>]+)>/);
    const fromAddr = (m ? m[1] : frm).trim().toLowerCase();
    const fromDomain = fromAddr.includes("@") ? fromAddr.split("@").pop() : "";
    const display = frm.replace(/<[^>]+>/g, "").trim().replace(/^"|"$/g, "").toLowerCase();
    if (replyTo) {
      const m2 = replyTo.match(/<([^>]+)>/);
      const rt = (m2 ? m2[1] : replyTo).trim().toLowerCase();
      const rtd = rt.includes("@") ? rt.split("@").pop() : "";
      if (rtd && fromDomain && registrable(rtd) !== registrable(fromDomain)) findings.push([18, "Reply-To domain (" + rtd + ") differs from From domain (" + fromDomain + ")"]);
    }
    for (const [b, real] of Object.entries(BRANDS)) if (display.includes(b) && fromDomain && registrable(fromDomain) !== real) { findings.push([25, "Sender name claims '" + b + "' but the address is @" + fromDomain]); break; }
    for (const t of RISKY_TLDS) if (fromDomain.endsWith(t)) { findings.push([12, "Sender domain uses a suspicious top-level domain " + t + ": @" + fromDomain]); break; }
    const auth = (headers["authentication-results"] || "").toLowerCase();
    ["spf","dkim","dmarc"].forEach((k) => { if (new RegExp(k + "=(fail|softfail|none)").test(auth)) findings.push([12, k.toUpperCase() + " check did not pass"]); });
    const subject = headers["subject"] || "", subjectL = subject.toLowerCase();
    const hits = URGENCY.filter((w) => full.includes(w));
    if (hits.length) findings.push([Math.min(5 * hits.length, 20), "Urgency/pressure language: " + hits.slice(0, 4).join(", ")]);
    const lures = LURE.filter((w) => full.includes(w) || subjectL.includes(w));
    if (lures.length) findings.push([Math.min(8 * lures.length, 24), "Prize/reward lure language: " + lures.slice(0, 4).join(", ")]);
    const cred = CRED.filter((w) => full.includes(w));
    if (cred.length) findings.push([Math.min(4 * cred.length, 16), "Asks for sensitive information: " + cred.slice(0, 4).join(", ")]);
    if (/dear (customer|user|client|member|account holder)/.test(full)) findings.push([8, "Generic greeting instead of your name"]);
    if (subject && subject === subject.toUpperCase() && /[A-Z]/.test(subject) && subject.length > 8) findings.push([5, "Subject line is ALL CAPS"]);
    if ((full.match(/!/g) || []).length >= 4) findings.push([4, "Excessive exclamation marks"]);
    for (const e of DANGEROUS_EXT) if (new RegExp("[\\w\\-]+" + e.replace(".", "\\.") + "\\b").test(full)) { findings.push([20, "Mentions a risky attachment type (" + e + ")"]); break; }
    const linkReports = [];
    extractLinks(text, html).forEach(([href, label]) => {
      const lf = analyzeLink(href, label);
      linkReports.push({ url: href, label, findings: lf.map((x) => x[1]) });
      lf.forEach((x) => findings.push(x));
    });
    const score = Math.min(findings.reduce((a, x) => a + x[0], 0), 100);
    const verdict = score >= 60 ? "PHISHING" : score >= 30 ? "SUSPICIOUS" : "LIKELY SAFE";
    return { score, verdict, reasons: findings.slice().sort((a, b) => b[0] - a[0]).map((x) => x[1]), links: linkReports, from: frm, subject };
  }
  root.PhishDetector = { analyze, analyzeLink, registrable };
})(typeof window !== "undefined" ? window : globalThis);
