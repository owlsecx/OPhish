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

from .deps import Optional, base64, re
from .config import VERSION, _cfg, dns_mod, requests_mod

# ══════════════════════════════════════════════════════════════════════════════
#   EXTERNAL API INTEGRATIONS
# ══════════════════════════════════════════════════════════════════════════════

class ThreatAPIs:
    """
    Integrates with external threat intelligence APIs:
    - VirusTotal
    - Google Safe Browsing
    - AbuseIPDB
    - URLScan.io
    """

    def __init__(self):
        self.vt_key    = _cfg.get("api", "virustotal_key",   fallback="").strip()
        self.gsb_key   = _cfg.get("api", "safebrowsing_key", fallback="").strip()
        self.abuse_key = _cfg.get("api", "abuseipdb_key",    fallback="").strip()
        self.us_key    = _cfg.get("api", "urlscan_key",      fallback="").strip()
        self.timeout   = int(_cfg.get("general", "timeout",  fallback="8"))
        self._sess     = None
        if requests_mod:
            self._sess = requests_mod.Session()

    def _get(self, url: str, headers: dict = None, params: dict = None) -> Optional[dict]:
        if not self._sess:
            return None
        try:
            r = self._sess.get(url, headers=headers or {},
                               params=params or {}, timeout=self.timeout)
            return r.json() if r.status_code == 200 else None
        except Exception:
            return None

    def virustotal_url(self, url: str) -> dict:
        """Check URL with VirusTotal v3 API."""
        result = {"available": False, "malicious": 0, "engines": 0, "permalink": ""}
        if not self.vt_key or not self._sess:
            return result
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
            data = self._get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": self.vt_key}
            )
            if data:
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                result["available"]  = True
                result["malicious"]  = stats.get("malicious", 0)
                result["suspicious"] = stats.get("suspicious", 0)
                result["engines"]    = sum(stats.values())
                result["permalink"]  = (
                    f"https://www.virustotal.com/gui/url/"
                    f"{base64.urlsafe_b64encode(url.encode()).rstrip(b'=').decode()}"
                )
        except Exception:
            pass
        return result

    def safe_browsing(self, url: str) -> dict:
        """Check URL against Google Safe Browsing API v4."""
        result = {"available": False, "threats": []}
        if not self.gsb_key or not self._sess:
            return result
        try:
            payload = {
                "client": {"clientId": "ophish", "clientVersion": VERSION},
                "threatInfo": {
                    "threatTypes": ["MALWARE","SOCIAL_ENGINEERING",
                                    "UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }
            r = self._sess.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_key}",
                json=payload, timeout=self.timeout
            )
            if r.status_code == 200:
                result["available"] = True
                matches = r.json().get("matches", [])
                result["threats"] = [m.get("threatType","") for m in matches]
        except Exception:
            pass
        return result

    def abuseipdb(self, ip: str) -> dict:
        """Check IP reputation with AbuseIPDB."""
        result = {"available": False, "score": 0, "country": "", "reports": 0}
        if not self.abuse_key or not self._sess:
            return result
        try:
            data = self._get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": self.abuse_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"}
            )
            if data:
                d = data.get("data", {})
                result.update({
                    "available": True,
                    "score":   d.get("abuseConfidenceScore", 0),
                    "country": d.get("countryCode", ""),
                    "reports": d.get("totalReports", 0),
                    "isp":     d.get("isp", ""),
                })
        except Exception:
            pass
        return result

    def urlscan_submit(self, url: str) -> dict:
        """Submit URL to urlscan.io for scanning."""
        result = {"available": False, "uuid": "", "result_url": ""}
        if not self.us_key or not self._sess:
            return result
        try:
            r = self._sess.post(
                "https://urlscan.io/api/v1/scan/",
                headers={"API-Key": self.us_key, "Content-Type": "application/json"},
                json={"url": url, "visibility": "private"},
                timeout=self.timeout
            )
            if r.status_code == 200:
                data = r.json()
                result.update({
                    "available":  True,
                    "uuid":       data.get("uuid", ""),
                    "result_url": data.get("result", ""),
                })
        except Exception:
            pass
        return result

_threat_apis = ThreatAPIs()


# ══════════════════════════════════════════════════════════════════════════════
#   CERTIFICATE TRANSPARENCY CHECKER
# ══════════════════════════════════════════════════════════════════════════════

class CTLogChecker:
    """
    Checks crt.sh for historical SSL certificates of a domain.
    Very new domains with no CT history are suspicious.
    """

    def __init__(self):
        self._sess = None
        if requests_mod:
            self._sess = requests_mod.Session()
        self.timeout = int(_cfg.get("general", "timeout", fallback="8"))

    def check(self, domain: str) -> dict:
        result = {"available": False, "cert_count": 0,
                  "oldest": None, "newest": None}
        if not self._sess:
            return result
        try:
            r = self._sess.get(
                f"https://crt.sh/?q={domain}&output=json",
                timeout=self.timeout
            )
            if r.status_code == 200:
                certs = r.json()
                result["available"]   = True
                result["cert_count"]  = len(certs)
                if certs:
                    dates = [c.get("not_before","") for c in certs if c.get("not_before")]
                    dates.sort()
                    result["oldest"] = dates[0] if dates else None
                    result["newest"] = dates[-1] if dates else None
        except Exception:
            pass
        return result

_ct_checker = CTLogChecker()


# ══════════════════════════════════════════════════════════════════════════════
#   EMAIL AUTHENTICATION CHECKER (SPF / DMARC / DKIM)
# ══════════════════════════════════════════════════════════════════════════════

class EmailAuthChecker:
    """
    Checks SPF, DMARC, and DKIM DNS records for a domain.
    Missing/broken records are significant phishing indicators.
    """

    def check_spf(self, domain: str) -> dict:
        result = {"found": False, "record": "", "pass": False}
        if not dns_mod:
            return result
        try:
            answers = dns_mod.resolve(domain, "TXT")
            for rdata in answers:
                txt = str(rdata)
                if "v=spf1" in txt.lower():
                    result["found"]  = True
                    result["record"] = txt[:120]
                    result["pass"]   = "-all" in txt or "~all" in txt
                    break
        except Exception:
            pass
        return result

    def check_dmarc(self, domain: str) -> dict:
        result = {"found": False, "record": "", "policy": ""}
        if not dns_mod:
            return result
        try:
            answers = dns_mod.resolve(f"_dmarc.{domain}", "TXT")
            for rdata in answers:
                txt = str(rdata)
                if "v=dmarc1" in txt.lower():
                    result["found"]  = True
                    result["record"] = txt[:120]
                    m = re.search(r"p=(none|quarantine|reject)", txt, re.I)
                    result["policy"] = m.group(1) if m else "none"
                    break
        except Exception:
            pass
        return result

    def check_dkim(self, domain: str, selector: str = "default") -> dict:
        result = {"found": False}
        if not dns_mod:
            return result
        try:
            dns_mod.resolve(f"{selector}._domainkey.{domain}", "TXT")
            result["found"] = True
        except Exception:
            pass
        return result

_email_auth = EmailAuthChecker()
