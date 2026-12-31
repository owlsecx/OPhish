from .deps import Optional, base64, re
from .config import VERSION, _cfg, dns_mod, requests_mod
from .utils import registered_domain

# ══════════════════════════════════════════════════════════════════════════════
#   EXTERNAL API INTEGRATIONS
# ══════════════════════════════════════════════════════════════════════════════

class ThreatAPIs:
    """
    Integrates with external threat intelligence APIs:
    - VirusTotal
    - Google Safe Browsing
    - AbuseIPDB
    """

    def __init__(self):
        self.vt_key    = _cfg.get("api", "virustotal_key",   fallback="").strip()
        self.gsb_key   = _cfg.get("api", "safebrowsing_key", fallback="").strip()
        self.abuse_key = _cfg.get("api", "abuseipdb_key",    fallback="").strip()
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

_threat_apis = ThreatAPIs()


# ══════════════════════════════════════════════════════════════════════════════
#   CERTIFICATE TRANSPARENCY CHECKER
# ══════════════════════════════════════════════════════════════════════════════

class CTLogChecker:
    """
    Checks the public Certificate Transparency logs for certificates of a
    domain (Cert Spotter, else crt.sh). No history at all is suspicious.
    """

    def __init__(self):
        self._sess = requests_mod.Session() if requests_mod else None
        self.timeout = int(_cfg.get("general", "timeout", fallback="8"))

    def check(self, domain: str) -> dict:
        result = {"available": False, "cert_count": 0,
                  "oldest": None, "newest": None}
        if not self._sess:
            return result
        for url, params in (
                ("https://api.certspotter.com/v1/issuances",
                 {"domain": domain, "include_subdomains": "true"}),
                ("https://crt.sh/", {"q": domain, "output": "json"})):
            try:
                r = self._sess.get(url, params=params, timeout=self.timeout)
                certs = r.json() if r.status_code == 200 else None
            except (requests_mod.RequestException, ValueError):
                continue
            if isinstance(certs, list):
                dates = sorted(c["not_before"] for c in certs if c.get("not_before"))
                return {"available": True, "cert_count": len(certs),
                        "oldest": dates[0] if dates else None,
                        "newest": dates[-1] if dates else None}
        return result

_ct_checker = CTLogChecker()


# ══════════════════════════════════════════════════════════════════════════════
#   EMAIL AUTHENTICATION CHECKER (SPF / DMARC / DKIM)
# ══════════════════════════════════════════════════════════════════════════════

class EmailAuthChecker:
    """
    Reads the SPF and DMARC records of a sender domain.
    "checked" is False when DNS did not answer: that says nothing.
    """

    @staticmethod
    def _txt(name: str) -> Optional[list]:
        """TXT records, [] when there are none, None when the lookup failed."""
        if not dns_mod:
            return None
        try:
            return [b"".join(r.strings).decode("utf-8", "replace") for r in dns_mod.resolve(name, "TXT")]
        except (dns_mod.NXDOMAIN, dns_mod.NoAnswer):
            return []
        except Exception:
            return None

    def check_spf(self, domain: str) -> dict:
        result = {"checked": False, "found": False, "record": "", "pass": False}
        answers = self._txt(domain)
        if answers is None:
            return result
        result["checked"] = True
        for txt in answers:
            if txt.lower().startswith("v=spf1"):
                result.update(found=True, record=txt[:120])
                result["pass"] = bool(re.search(r"[-~]all\b|redirect=", txt, re.I))
                break
        return result

    def check_dmarc(self, domain: str) -> dict:
        """The own record, else the one of the organisational domain."""
        result = {"checked": False, "found": False, "record": "", "policy": ""}
        for name in dict.fromkeys((domain, registered_domain(domain))):
            answers = self._txt(f"_dmarc.{name}")
            if answers is None:
                return result
            for txt in answers:
                if txt.lower().startswith("v=dmarc1"):
                    m = re.search(r"\bp\s*=\s*(none|quarantine|reject)", txt, re.I)
                    return {"checked": True, "found": True, "record": txt[:120],
                            "policy": m.group(1).lower() if m else "none"}
        result["checked"] = True
        return result

_email_auth = EmailAuthChecker()
