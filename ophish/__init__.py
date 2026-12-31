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
║   OPHISH — Phishing & Smishing Detection Engine  v2.0.0                     ║
║   owlsec.org  ·  part of the O-toolkit                                      ║
║   Debian Linux Edition — Professional Security Suite                         ║
╚══════════════════════════════════════════════════════════════════════════════╝

OPHISH v2.0.0 — Phishing, Smishing, QRishing & Email Threat Detection

  · URL analysis: structure, brands, homoglyphs, typosquatting, TLS,
    DNS, WHOIS age, Certificate Transparency, redirects, page content
  · SMS, .eml and QR-code analysis, threaded bulk scans, --pipe mode
  · Optional VirusTotal, Google Safe Browsing and AbuseIPDB keys
  · Trusted domains, own blacklist and threat feeds (~/.config/ophish)
  · HTML / JSON / CSV / TXT reports

Optional packages (graceful fallback):
  pip install requests dnspython python-whois beautifulsoup4 Pillow pyzbar
"""


# ── stdlib ─────────────────────────────────────────────────────────────────

from .entry_point import main
