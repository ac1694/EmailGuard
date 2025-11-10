# emailguard_detector.py
"""
EmailGuard - phishing detector demo
Scans email text for common phishing signs like:
 - sketchy links or redirects
 - suspicious keywords (like “verify account”)
 - weird domains (shorteners, IPs, fake TLDs, etc.)
 - HTML tricks like meta refresh or JS redirects
"""

from pyexpat import features
import re, argparse, requests, tldextract
from bs4 import BeautifulSoup
from urllib.parse import urlparse, unquote
from email import policy
from email.parser import BytesParser, Parser

# --- lists of stuff we want to look out for ---

# common URL shorteners used to hide real links
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "is.gd",
    "bitly.com", "lnkd.in", "adf.ly", "shorturl.at"
}

# common scam keywords
PHISHING_KEYWORDS = [
    "verify your account", "update your account", "reset your password",
    "unauthorized", "suspend", "click here", "bank account", "urgent",
    "immediate action", "secure your account", "account will be closed",
    "verify identity", "billing issue", "payment failed", "security alert",
    "wire transfer", "send money", "download attachment", "invoice attached"
]

# weird or shady domain endings
SUSPICIOUS_TLDS = {"xyz", "top", "club", "online", "loan", "win", "click", "trade"}

# sketchy words often found in scam URLs
SUSPICIOUS_SUBSTRINGS = [
    "login", "secure", "account", "verify", "confirm", "auth", "paypal", "bank"
]

# match URLs and IPs
IP_URL_REGEX = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(:\d+)?/")
URL_REGEX = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

# look for meta or JS redirects in HTML
META_REFRESH_REGEX = re.compile(
    r'<meta[^>]*http-equiv=["\']?refresh["\']?[^>]*content=["\']?([^"\'>]+)["\']?',
    re.IGNORECASE
)
JS_REDIRECT_PATTERNS = [
    re.compile(r'window\.location\.href\s*=\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
    re.compile(r'window\.location\s*=\s*[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
]

HTTP_TIMEOUT = 4  # timeout for URL checks

# --- helper functions ---

def parse_email_from_string(raw_text: str):
    """Parses a raw email string into a message object."""
    if isinstance(raw_text, bytes):
        return BytesParser(policy=policy.default).parsebytes(raw_text)
    try:
        return Parser(policy=policy.default).parsestr(raw_text)
    except:
        # fallback for broken email format
        class Simple: pass
        msg = Simple()
        msg.get_content = lambda: raw_text
        msg.get_body = lambda *_: None
        msg['From'] = msg['To'] = msg['Subject'] = ''
        return msg

def extract_text_and_html(msg):
    """Grabs text and HTML from an email."""
    plain_parts, html_parts = [], []
    if hasattr(msg, "walk"):
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain":
                plain_parts.append(part.get_content() or "")
            elif ctype == "text/html":
                html_parts.append(part.get_content() or "")
    else:
        plain_parts.append(msg.get_payload() or "")
    return "\n".join(plain_parts).strip(), "\n".join(html_parts).strip()

def extract_urls(text):
    """Pulls all URLs from a block of text."""
    return URL_REGEX.findall(text or "")

def domain_from_url(url):
    """Returns the main domain from a full URL."""
    try:
        te = tldextract.extract(url)
        return (te.top_domain_under_public_suffix or te.registered_domain or "").lower()
    except:
        return urlparse(url).netloc.lower()

def is_punycode(domain):
    """Checks if domain uses punycode (can hide lookalike letters)."""
    return domain and "xn--" in domain

def long_subdomain_chain(domain):
    """Too many dots in a domain = might be hiding real domain."""
    return domain and len(domain.split('.')) >= 4

def suspicious_tld(domain):
    """Check if the domain ends in a suspicious TLD."""
    parts = domain.split('.')
    return len(parts) > 1 and parts[-1].lower() in SUSPICIOUS_TLDS

def contains_suspicious_substring(url):
    """Checks for sketchy words inside URLs."""
    u = url.lower()
    return any(s in u for s in SUSPICIOUS_SUBSTRINGS)

def detect_meta_js_redirects(html):
    """Looks for HTML or JS redirects that try to hide links."""
    findings = []
    if not html: return findings
    for m in META_REFRESH_REGEX.finditer(html):
        findings.append(("meta-refresh", m.group(1)))
    for pat in JS_REDIRECT_PATTERNS:
        for m in pat.finditer(html):
            findings.append(("js-redirect", m.group(1)))
    return findings

def check_redirect_chain(url):
    """Follows a URL to see if it redirects somewhere else."""
    try:
        resp = requests.head(url, allow_redirects=True, timeout=HTTP_TIMEOUT)
        final = resp.url
        chain = [h.url for h in resp.history] + [final]
        return len(chain) > 1, chain, final
    except:
        return False, [], None

# --- main analysis function ---

def analyze_message(msg, enable_network_checks=True):
    reasons = []
    score = 0.0
    features = {}
    blocked_urls = []

    frm = (msg.get('From', '') or "").strip()
    subject = (msg.get('Subject', '') or "").strip()
    reply_to = (msg.get('Reply-To', '') or "").strip()
    features['from'] = frm
    features['subject'] = subject

    plain, html = extract_text_and_html(msg)
    body = (plain + "\n" + html).strip()
    features['body_snippet'] = (plain or html)[:400]

    # if HTML wasn't extracted properly, fall back to raw text body
    if not html and "<html" in body.lower():
        html = body


    urls = list(set(extract_urls(body)))
    if urls:
        reasons.append(f"Found {len(urls)} URL(s)")
        score += 0.4 * len(urls)

    # look for phishing keywords
    kw_hits = [kw for kw in PHISHING_KEYWORDS if kw in body.lower()]
    if kw_hits:
        reasons.append("Phishing keywords: " + ", ".join(kw_hits))
        score += 1.8 * len(kw_hits)

    from_domain = frm.split("@")[-1].lower() if "@" in frm else ""

    # go through each URL and check for red flags
    for u in urls:
        dom = domain_from_url(u)
        if any(sd in dom for sd in SHORTENER_DOMAINS): score += 2; reasons.append("Shortened URL")
        if IP_URL_REGEX.search(u): score += 2; reasons.append("IP address URL")
        if is_punycode(dom): score += 2.5; reasons.append("Punycode domain")
        if long_subdomain_chain(dom): score += 1; reasons.append("Long subdomain chain")
        if suspicious_tld(dom): score += 1; reasons.append("Suspicious TLD")
        if contains_suspicious_substring(u): score += 0.8; reasons.append("Suspicious token in URL")
        if from_domain and dom and from_domain not in dom and any(x in u for x in ["login", "secure", "account"]):
            score += 1.2; reasons.append("Link domain doesn’t match sender")

        if enable_network_checks:
            is_redir, chain, final = check_redirect_chain(u)
            if is_redir:
                score += 1.5 * (len(chain)-1)
                initial_dom = urlparse(u).netloc.lower()
                final_dom = urlparse(final).netloc.lower() if final else ""
                if final_dom != initial_dom:
                    blocked_urls.append(u)
                    reasons.append(f"Redirect ends at different domain: {final_dom}")

    # attachments
    attach_count = 0
    try:
        for _ in msg.iter_attachments(): attach_count += 1
    except:
        if "Content-Disposition: attachment" in str(msg): attach_count = 1
    if attach_count: score += 1.2 * attach_count; reasons.append("Attachment present")

    # HTML forms or redirects
    if html:
        soup = BeautifulSoup(html, "html.parser")
        if soup.find(["form", "iframe", "input"]):
            score += 2; reasons.append("HTML form or iframe found")
        redirects = detect_meta_js_redirects(html)
        if redirects:
            score += 2 * len(redirects)
            reasons.append("HTML/JS redirect found")

    # subject line
    subj_hits = [tk for tk in ["urgent", "verify", "password", "suspend"] if tk in subject.lower()]
    if subj_hits: score += len(subj_hits); reasons.append("Suspicious subject words")

    if reply_to and frm and reply_to.split("@")[-1] != frm.split("@")[-1]:
        score += 1.2; reasons.append("Reply-To domain doesn’t match sender")

    # set verdict
    if score >= 8:
        verdict = "High risk - phishing likely"
    elif score >= 4:
        verdict = "Suspicious - review carefully"
    else:
        verdict = "Low risk - probably safe"

    return score, verdict, reasons, {"blocked_urls": blocked_urls, "body_snippet": (plain or html)[:400]}


