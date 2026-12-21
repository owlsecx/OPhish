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


# ── stdlib ─────────────────────────────────────────────────────────────────

from .entry_point import main
