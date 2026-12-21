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

from .deps import Any, Dict
from .config import PIL_mod, pyzbar_mod
from .url_analyzer import URLAnalyser

# ══════════════════════════════════════════════════════════════════════════════
#   QR CODE ANALYSER
# ══════════════════════════════════════════════════════════════════════════════

class QRAnalyser:
    """
    Decodes QR codes from image files and analyses decoded URLs/text.
    Requires: pip install Pillow pyzbar
    Detects QRishing (QR codes leading to phishing pages).
    """

    def __init__(self):
        self.url_analyser = URLAnalyser()

    def analyse_image(self, path: str) -> dict:
        result: Dict[str, Any] = {
            "path": path, "decoded": [], "analyses": [], "error": None,
        }
        if not PIL_mod or not pyzbar_mod:
            result["error"] = (
                "Missing dependencies: pip install Pillow pyzbar"
            )
            return result
        try:
            from PIL import Image
            from pyzbar.pyzbar import decode
            img   = Image.open(path)
            codes = decode(img)
            if not codes:
                result["error"] = "No QR code detected in image"
                return result
            for code in codes:
                data = code.data.decode("utf-8", errors="ignore")
                result["decoded"].append(data)
                if data.startswith(("http://", "https://", "www.")):
                    analysis = self.url_analyser.analyse(data)
                    result["analyses"].append(analysis)
                else:
                    result["analyses"].append({
                        "input_url":  data,
                        "verdict":    "TEXT",
                        "risk_score": 0,
                        "findings":   [],
                    })
        except Exception as e:
            result["error"] = str(e)
        return result
