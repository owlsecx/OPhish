#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║   ██████╗ ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗                              ║
║  ██╔═══██╗██╔══██╗██║  ██║██║██╔════╝██║  ██║                              ║
║  ██║   ██║██████╔╝███████║██║███████╗███████║                              ║
║  ██║   ██║██╔═══╝ ██╔══██║██║╚════██║██╔══██║                              ║
║  ╚██████╔╝██║     ██║  ██║██║███████║██║  ██║                              ║
║   ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝                              ║
║                                                                              ║
║   OPHISH — Phishing & Smishing Detection Engine  v1.0                       ║
║   owlsec.org  ·  part of the O-toolkit                                      ║
║   Debian Linux Edition — Professional Security Suite                         ║
╚══════════════════════════════════════════════════════════════════════════════╝

OPHISH v1.0 — Advanced Phishing, Smishing, QRishing & Email Threat Detection
Designed for Debian-based OS integration as part of the O-toolkit.

New in v1.0:
  · Async / threaded bulk scanning (10x faster)
  · VirusTotal API integration (optional)
  · Google Safe Browsing API integration (optional)
  · AbuseIPDB integration (optional)
  · Typosquatting domain generation & detection
  · IDN / Punycode homoglyph attack detection
  · Certificate Transparency log checking
  · DMARC / SPF / DKIM email authentication checks
  · Shannon entropy URL analysis
  · Levenshtein distance brand similarity scoring
  · Machine-learning-style heuristic scoring v2
  · Rich interactive TUI with live progress bars
  · CSV / JSON / HTML report export
  · Config file support (~/.config/ophish/ophish.conf)
  · Persistent IOC blacklist (user-extendable)
  · Threat intelligence feed loader (local MISP/plain text)
  · STDIN pipeline mode (cat urls.txt | ophish --pipe)
  · Syslog / journald logging for OS integration
  · Man page compatible --help output

Dependencies (all optional — graceful fallback):
  pip install requests dnspython python-whois beautifulsoup4
              tldextract Pillow pyzbar cryptography
              aiohttp colorama rich
"""

from .deps import Any, Dict, json
from .config import FEED_DIR, IOC_FILE

# ══════════════════════════════════════════════════════════════════════════════
#   IOC / THREAT DATABASE
# ══════════════════════════════════════════════════════════════════════════════

PHISH_IOC_DB: Dict[str, Any] = {
    "suspicious_tlds": [
        ".xyz", ".top", ".club", ".tk", ".ml", ".ga", ".cf", ".gq",
        ".buzz", ".live", ".online", ".site", ".website", ".press",
        ".click", ".link", ".download", ".zip", ".mov", ".cyou",
        ".icu", ".vip", ".work", ".life", ".fun", ".uno", ".fit",
        ".rest", ".best", ".cam", ".mom", ".hair", ".beauty",
    ],
    "brand_keywords": {
        "paypal":    ["paypal", "paypai", "paypa1", "paypel", "pay-pal"],
        "apple":     ["apple", "icloud", "appleid", "itunes", "applestore"],
        "google":    ["google", "gmail", "g00gle", "g0ogle", "googl"],
        "microsoft": ["microsoft", "office365", "outlook", "micros0ft", "ms-office"],
        "amazon":    ["amazon", "amaz0n", "amazn", "amzon", "amazon-prime"],
        "netflix":   ["netflix", "netfl1x", "netfix", "net-flix"],
        "facebook":  ["facebook", "faceb00k", "faceboook", "fb-login"],
        "whatsapp":  ["whatsapp", "whatsap", "whasapp", "whats-app"],
        "instagram": ["instagram", "instagr4m", "insta-gram"],
        "twitter":   ["twitter", "tw1tter", "twittter"],
        "bank":      ["bank", "secure", "verify", "account", "login",
                      "signin", "update", "confirm", "suspended", "portal"],
        "crypto":    ["bitcoin", "crypto", "wallet", "binance",
                      "coinbase", "metamask", "ledger", "trezor"],
        "gov":       ["irs", "hmrc", "gov", "customs", "police", "court",
                      "fine", "penalty", "warrant", "tax-authority"],
        "delivery":  ["fedex", "dhl", "ups", "usps", "parcel",
                      "delivery", "shipment", "tracking", "royal-mail"],
        "ebay":      ["ebay", "ebay-", "-ebay"],
        "steam":     ["steam", "steampowered", "steamcommunity"],
        "discord":   ["discord", "disc0rd", "discordapp"],
        "linkedin":  ["linkedin", "linked-in", "1inkedin"],
    },
    "url_patterns": [
        r"secure[-.]?\w+\.(com|net|org)",
        r"account[-.]?verify",
        r"login[-.]?confirm",
        r"update[-.]?info",
        r"\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}",
        r"bit\.ly|goo\.gl|tinyurl|t\.co|ow\.ly|rebrand\.ly",
        r"@\w+\.\w+",
        r"//[^/]*@",
        r"[a-z0-9]{25,}\.(com|net|ru|cn|xyz)",
        r"\.ru/|\.cn/|\.top/|\.tk/",
        r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",
        r"xn--",         # Punycode
    ],
    "smishing_patterns": [
        r"click here to (avoid|prevent|confirm|verify|update)",
        r"your account (has been|will be) (suspended|locked|closed|blocked)",
        r"(won|win|winner|prize|reward|gift)\s+\$?\d",
        r"urgent[:\s].*action required",
        r"verify your (identity|account|information|number)",
        r"parcel.*awaiting.*customs",
        r"you have.*unclaimed\s+(package|parcel|reward)",
        r"final notice",
        r"tax (refund|rebate|return)",
        r"(login|signin|sign-in) attempt from",
        r"otp.*do not share",
        r"\$\d+.*reward.*claim",
        r"congratulations.*selected",
        r"debt.*owed.*immediately",
        r"your (card|account|subscription) (expires?|will expire)",
        r"(free|complimentary)\s+(gift|iphone|ipad|prize)",
        r"ref:\s*[A-Z0-9]{6,}",   # fake reference numbers
        r"password.*reset.*link",
        r"banking.*suspended",
        r"unusual.*activity.*account",
    ],
    "known_phish_domains": [
        "secure-paypal-verify.com", "apple-id-suspended.net",
        "google-account-recovery.xyz", "amazon-prize-winner.club",
        "microsoft-security-alert.top", "irs-tax-refund-pending.com",
        "fedex-parcel-delivery-notice.xyz", "netflix-update-payment.com",
        "steam-community-offer.com", "discord-nitro-free.xyz",
    ],
    "homoglyphs": {
        "0": "o", "1": "i", "1": "l", "3": "e", "4": "a",
        "5": "s", "6": "b", "7": "t", "8": "b", "@": "a",
        "vv": "w", "rn": "m",
    },
    "unicode_homoglyphs": {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
        "у": "y", "х": "x", "ԁ": "d", "ɡ": "g", "ị": "i",
        "ɑ": "a", "ʂ": "s",
    },
    "email_red_flags": [
        r"X-Mailer:.*mass",
        r"From:.*@(mail|noreply|info|admin|support)\d+\.",
        r"Content-Type:.*base64",
    ],
    "dangerous_attachment_ext": {
        ".exe", ".dll", ".bat", ".cmd", ".vbs", ".js", ".jar",
        ".ps1", ".wsf", ".hta", ".scr", ".com", ".pif", ".lnk",
        ".iso", ".img", ".msi", ".reg", ".doc", ".xls", ".ppt",
        ".docm", ".xlsm", ".pptm",
    },
    "open_redirect_params": [
        "redirect", "url", "next", "goto", "return",
        "returnTo", "callback", "target", "dest", "destination",
        "forward", "continue", "redirect_uri", "return_url",
    ],
}

URL_SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly",
    "short.link", "rebrand.ly", "cutt.ly", "is.gd",
    "buff.ly", "adf.ly", "j.mp", "tiny.cc", "su.pr",
    "bl.ink", "lnkd.in", "snip.ly", "v.gd", "qr.ae",
    "hyperurl.co", "trib.al", "urlz.fr", "shorten.com",
}

LEGIT_DOMAINS = {
    "paypal.com", "apple.com", "icloud.com", "google.com",
    "gmail.com", "microsoft.com", "amazon.com", "netflix.com",
    "facebook.com", "instagram.com", "whatsapp.com", "twitter.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com",
    "fedex.com", "dhl.com", "ups.com", "usps.com",
    "irs.gov", "gov.uk", "binance.com", "coinbase.com",
    "ebay.com", "steam.com", "steampowered.com", "discord.com",
    "linkedin.com", "github.com", "dropbox.com", "adobe.com",
    "spotify.com", "twitch.tv", "reddit.com", "youtube.com",
    "tiktok.com", "snapchat.com", "telegram.org", "signal.org",
}

# ── Custom IOC loader ──────────────────────────────────────────────────────
def _load_custom_ioc():
    if IOC_FILE.exists():
        try:
            with open(IOC_FILE, encoding="utf-8") as f:
                custom = json.load(f)
            for key in ("known_phish_domains", "suspicious_tlds"):
                if key in custom:
                    PHISH_IOC_DB[key].extend(custom[key])
            if "legit_domains" in custom:
                LEGIT_DOMAINS.update(custom["legit_domains"])
        except Exception as e:
            pass

_load_custom_ioc()

# ── Threat feed loader ─────────────────────────────────────────────────────
def _load_threat_feeds():
    """Load plain-text threat intelligence feeds from FEED_DIR."""
    for feed_file in FEED_DIR.glob("*.txt"):
        try:
            with open(feed_file, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        PHISH_IOC_DB["known_phish_domains"].append(line.lower())
        except Exception:
            pass

_load_threat_feeds()
