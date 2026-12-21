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

from .deps import List, json, re
from .bulk import DomainBulkScanner
from .sms_analyzer import SMSAnalyser
from .url_analyzer import URLAnalyser

# ══════════════════════════════════════════════════════════════════════════════
#   OMOBILESCAN BRIDGE
# ══════════════════════════════════════════════════════════════════════════════

class OMobilescanBridge:
    """
    Reads OMOBILESCAN report files and passes data to OPHISH
    for deeper phishing / threat analysis.
    """

    def __init__(self):
        self.sms_analyser = SMSAnalyser()
        self.url_analyser = URLAnalyser()
        self.bulk_scanner = DomainBulkScanner()

    def load_report(self, path: str) -> dict:
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            return {"error": str(e)}

    def extract_urls_from_report(self, report: dict) -> List[str]:
        urls = []
        for app in report.get("apps", []):
            bid = app.get("bundle_id", "")
            if "http" in bid:
                urls.append(bid)
        for f in report.get("ioc", []):
            for match in f.get("matches", []):
                urls.extend(re.findall(r"https?://[^\s]+", match))
        for conn in report.get("connections", []):
            remote = conn.get("remote_ip", "")
            if remote:
                urls.append(f"http://{remote}")
            url = conn.get("url", "")
            if url:
                urls.append(url)
        return list(dict.fromkeys(urls))

    def analyse_sms_backup(self, backup_path: str) -> List[dict]:
        msgs = self.sms_analyser.load_from_file(backup_path)
        if not msgs:
            return []
        return self.sms_analyser.analyse_bulk(msgs, min_score=20)

    def full_report_analysis(self, report: dict) -> dict:
        """Run complete OPHISH analysis on all data in OMOBILESCAN report."""
        urls   = self.extract_urls_from_report(report)
        url_results = self.bulk_scanner.scan_list(urls, min_score=0,
                                                  show_progress=True)
        return {
            "total_urls":      len(urls),
            "url_results":     url_results,
            "high_risk_count": sum(1 for r in url_results
                                   if r["risk_score"] >= 55),
            "phishing_count":  sum(1 for r in url_results
                                   if r["verdict"] == "PHISHING"),
        }
