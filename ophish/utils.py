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

from .deps import Counter, List, math, unicodedata, urlparse
from .config import tld_mod
from .ioc import PHISH_IOC_DB

# ══════════════════════════════════════════════════════════════════════════════
#   UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string (higher = more random/obfuscated)."""
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

def levenshtein(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1,
                            prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]

def punycode_decode(domain: str) -> str:
    """Decode punycode/IDN domain to unicode."""
    try:
        return domain.encode("ascii").decode("idna")
    except Exception:
        return domain

def normalize_unicode(text: str) -> str:
    """Normalize unicode characters (NFKC) and replace known homoglyphs."""
    text = unicodedata.normalize("NFKC", text)
    for uc, replacement in PHISH_IOC_DB.get("unicode_homoglyphs", {}).items():
        text = text.replace(uc, replacement)
    return text

def extract_domain(url: str) -> str:
    """Safely extract registered domain from URL."""
    try:
        if tld_mod:
            import tldextract
            ext = tldextract.extract(url)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}"
        parsed = urlparse(url)
        return parsed.netloc.lower().replace("www.", "")
    except Exception:
        return ""

def generate_typosquats(domain: str) -> List[str]:
    """Generate common typosquatting variations of a domain."""
    name, _, tld = domain.partition(".")
    typos = set()
    # Adjacent key swaps
    for i in range(len(name) - 1):
        t = list(name)
        t[i], t[i+1] = t[i+1], t[i]
        typos.add("".join(t) + "." + tld)
    # Missing char
    for i in range(len(name)):
        typos.add(name[:i] + name[i+1:] + "." + tld)
    # Double char
    for i in range(len(name)):
        typos.add(name[:i] + name[i] + name[i:] + "." + tld)
    # Common substitutions
    subs = {"o": "0", "i": "1", "e": "3", "a": "4", "s": "5"}
    for c, r in subs.items():
        typos.add(name.replace(c, r) + "." + tld)
    typos.discard(domain)
    return list(typos)[:20]
