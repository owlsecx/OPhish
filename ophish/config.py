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

from .deps import Path, configparser, os

# ── optional imports (graceful) ────────────────────────────────────────────
def _try(mod: str):
    try:
        return __import__(mod)
    except ImportError:
        return None

def _try_from(mod: str, attr: str):
    try:
        m = __import__(mod, fromlist=[attr])
        return getattr(m, attr, None)
    except ImportError:
        return None

requests_mod   = _try("requests")
dns_resolver   = _try_from("dns.resolver", "Resolver")
dns_mod        = _try("dns.resolver")
whois_mod      = _try("whois")
bs4_mod        = _try("bs4")
tld_mod        = _try("tldextract")
PIL_mod        = _try("PIL")
pyzbar_mod     = _try("pyzbar.pyzbar")
crypto_mod     = _try("cryptography")
aiohttp_mod    = _try("aiohttp")
rich_mod       = _try("rich")

# ══════════════════════════════════════════════════════════════════════════════
#   CONFIGURATION & PATHS
# ══════════════════════════════════════════════════════════════════════════════

VERSION        = "1.0"
CONFIG_DIR     = Path.home() / ".config" / "ophish"
CONFIG_FILE    = CONFIG_DIR / "ophish.conf"
IOC_FILE       = CONFIG_DIR / "custom_ioc.json"
FEED_DIR       = CONFIG_DIR / "feeds"
LOG_FILE       = Path("/var/log/ophish.log") if os.access("/var/log", os.W_OK) \
                 else CONFIG_DIR / "ophish.log"

DEFAULT_CONFIG = {
    "general": {
        "timeout":          "8",
        "max_redirects":    "10",
        "max_html_bytes":   "512000",
        "bulk_threads":     "10",
        "min_score_bulk":   "25",
        "user_agent":       "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                            "Chrome/120.0.0.0 Safari/537.36",
        "enable_logging":   "true",
        "log_level":        "INFO",
    },
    "api": {
        "virustotal_key":      "",
        "safebrowsing_key":    "",
        "abuseipdb_key":       "",
        "urlscan_key":         "",
    },
    "thresholds": {
        "phishing":     "80",
        "suspicious":   "55",
        "questionable": "30",
    },
}

def _ensure_config():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    FEED_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_FILE.exists():
        cfg = configparser.ConfigParser()
        for section, values in DEFAULT_CONFIG.items():
            cfg[section] = values
        with open(CONFIG_FILE, "w") as f:
            cfg.write(f)

def load_config() -> configparser.ConfigParser:
    _ensure_config()
    cfg = configparser.ConfigParser()
    for section, values in DEFAULT_CONFIG.items():
        cfg[section] = values
    cfg.read(CONFIG_FILE)
    return cfg

_cfg = load_config()
