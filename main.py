"""
Simple Phishing URL Detector
For beginners - uses rule-based checks to flag suspicious URLs
"""

import re
from urllib.parse import urlparse


# ─── Rules / Patterns ────────────────────────────────────────────────────────

# Trusted domains (whitelist)
TRUSTED_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com",
    "microsoft.com", "apple.com", "github.com", "wikipedia.org",
    "twitter.com", "instagram.com", "linkedin.com", "paypal.com",
]

# Keywords often found in phishing URLs
PHISHING_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "password", "confirm", "paypal", "ebay", "apple",
    "microsoft", "amazon", "support", "free", "winner", "prize",
    "urgent", "suspend", "unusual", "verify-now", "click-here",
]

# Suspicious TLDs (top-level domains) commonly used by attackers
SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq",   # free domains, often abused
    ".xyz", ".top", ".click", ".link",
    ".work", ".party", ".loan", ".win",
]


# ─── Helper Functions ─────────────────────────────────────────────────────────

def get_domain(url: str) -> str:
    """Extract the domain from a URL."""
    try:
        parsed = urlparse(url)
        # If no scheme, add one so urlparse works correctly
        if not parsed.scheme:
            parsed = urlparse("http://" + url)
        return parsed.netloc.lower()
    except Exception:
        return ""


def check_ip_address(url: str) -> bool:
    """Check if the URL uses a raw IP address instead of a domain name."""
    domain = get_domain(url)
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$")
    return bool(ip_pattern.match(domain))


def check_too_many_subdomains(url: str) -> bool:
    """Phishing sites often use many subdomains like paypal.login.secure.evil.com"""
    domain = get_domain(url)
    # Remove port if present
    domain = domain.split(":")[0]
    parts = domain.split(".")
    return len(parts) > 4


def check_long_url(url: str) -> bool:
    """Very long URLs are a common phishing trick to hide the real domain."""
    return len(url) > 75


def check_at_symbol(url: str) -> bool:
    """@ in a URL tricks browsers — everything before @ is ignored."""
    return "@" in url


def check_double_slash(url: str) -> bool:
    """Redirects using // in the path, e.g. http://legit.com//evil.com"""
    path = urlparse(url).path
    return "//" in path


def check_phishing_keywords(url: str) -> list:
    """Return any phishing keywords found in the URL."""
    url_lower = url.lower()
    found = [kw for kw in PHISHING_KEYWORDS if kw in url_lower]
    return found


def check_suspicious_tld(url: str) -> bool:
    """Check if the URL uses a suspicious top-level domain."""
    domain = get_domain(url).split(":")[0]  # strip port
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def check_https(url: str) -> bool:
    """Legitimate sites almost always use HTTPS."""
    return url.lower().startswith("https://")


def check_brand_impersonation(url: str) -> bool:
    """
    Checks if a trusted brand name appears in a subdomain or path
    but the root domain is NOT that brand.
    Example: paypal.verify-account.com  ← 'paypal' in subdomain, root is evil
    """
    domain = get_domain(url).split(":")[0]
    parts = domain.split(".")
    if len(parts) < 2:
        return False

    root_domain = parts[-2] + "." + parts[-1]   # e.g. "evil.com"
    subdomains_and_path = url.lower().replace(root_domain, "")

    brands = ["paypal", "apple", "google", "amazon", "microsoft",
              "facebook", "netflix", "ebay", "bank", "wellsfargo",
              "chase", "citibank"]

    for brand in brands:
        # Brand appears somewhere OUTSIDE the root domain
        if brand in subdomains_and_path and brand not in root_domain:
            return True
    return False


# ─── Main Detector ────────────────────────────────────────────────────────────

def analyze_url(url: str) -> dict:
    """
    Run all checks on a URL and return a result dictionary.
    Score: each red flag adds points. Higher score = more suspicious.
    """
    flags = []
    score = 0

    # 1. Trusted domain shortcut
    domain = get_domain(url).split(":")[0]
    root = ".".join(domain.split(".")[-2:])  # last two parts, e.g. "google.com"
    if root in TRUSTED_DOMAINS and not check_brand_impersonation(url):
        return {
            "url": url,
            "verdict": "✅ SAFE",
            "score": 0,
            "flags": ["Domain is on the trusted whitelist"],
        }

    # 2. Run individual checks
    if check_ip_address(url):
        flags.append("Uses raw IP address instead of domain name")
        score += 30

    if check_at_symbol(url):
        flags.append("Contains '@' symbol — hides real destination")
        score += 25

    if check_double_slash(url):
        flags.append("Contains '//' in path — possible redirect trick")
        score += 20

    if check_brand_impersonation(url):
        flags.append("Brand name appears in subdomain/path but root domain is different")
        score += 35

    if check_too_many_subdomains(url):
        flags.append("Too many subdomains (more than 4 levels)")
        score += 20

    if check_long_url(url):
        flags.append(f"URL is very long ({len(url)} characters)")
        score += 10

    if check_suspicious_tld(url):
        flags.append("Uses a suspicious free/abused top-level domain")
        score += 25

    if not check_https(url):
        flags.append("Not using HTTPS — connection may be insecure")
        score += 15

    keywords = check_phishing_keywords(url)
    if keywords:
        flags.append(f"Contains phishing keywords: {', '.join(keywords)}")
        score += len(keywords) * 8

    # 3. Verdict based on score
    if score == 0:
        verdict = "✅ SAFE"
    elif score < 30:
        verdict = "⚠️  SUSPICIOUS"
    elif score < 60:
        verdict = "🚨 LIKELY PHISHING"
    else:
        verdict = "🛑 PHISHING"

    return {
        "url": url,
        "verdict": verdict,
        "score": score,
        "flags": flags if flags else ["No obvious red flags found"],
    }


def print_result(result: dict):
    """Pretty-print the analysis result."""
    print("─" * 65)
    print(f"  URL     : {result['url']}")
    print(f"  Verdict : {result['verdict']}  (score: {result['score']})")
    print(f"  Flags   :")
    for flag in result["flags"]:
        print(f"            • {flag}")



# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "=" * 65)
    print("        🔍  PHISHING URL DETECTOR  🔍")
    print("=" * 65)
    print("  ✅ = Safe   ⚠️  = Suspicious   🚨 = Likely Phishing   🛑 = Phishing")
    print("  Press Enter with a blank input to quit.")
    print("=" * 65)

    while True:
        user_url = input("\n  Enter URL: ").strip()
        if not user_url:
            print("  Goodbye! Stay safe online. 👋")
            break
        result = analyze_url(user_url)
        print_result(result)
