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

from .deps import Any, Dict, List, datetime, difflib, ipaddress, re, socket, ssl, unicodedata, unquote, urlparse
from .config import _cfg, bs4_mod, dns_mod, requests_mod, whois_mod
from .intel import _ct_checker, _threat_apis
from .ioc import LEGIT_DOMAINS, PHISH_IOC_DB, URL_SHORTENERS
from .risk import RiskScore
from .ui import log
from .utils import levenshtein, normalize_unicode, punycode_decode, shannon_entropy

# ══════════════════════════════════════════════════════════════════════════════
#   URL ANALYSER v2
# ══════════════════════════════════════════════════════════════════════════════

class URLAnalyser:
    """
    Deep URL analysis with 30+ heuristic checks:
      - Structure & entropy analysis
      - Brand impersonation & homoglyph attacks
      - IDN / Punycode detection
      - Typosquatting similarity scoring (Levenshtein)
      - WHOIS domain age
      - DNS resolution & anomaly detection
      - SSL certificate inspection
      - Certificate Transparency log history
      - Redirect chain analysis
      - HTML content fingerprinting
      - VirusTotal / Google Safe Browsing (if API keys set)
      - AbuseIPDB (if API key set)
    """

    def __init__(self, timeout: int = None):
        self.timeout = timeout or int(_cfg.get("general", "timeout", fallback="8"))
        ua = _cfg.get("general", "user_agent", fallback="")
        self._session = None
        if requests_mod:
            self._session = requests_mod.Session()
            self._session.headers.update({"User-Agent": ua})
            self._session.max_redirects = int(
                _cfg.get("general", "max_redirects", fallback="10"))
            try:
                from requests.packages.urllib3.exceptions import InsecureRequestWarning
                import warnings
                warnings.filterwarnings("ignore", category=InsecureRequestWarning)
                requests_mod.packages.urllib3.disable_warnings(InsecureRequestWarning)
            except Exception:
                pass

    def analyse(self, raw_url: str, deep: bool = True) -> dict:
        """
        Full analysis of a single URL.
        deep=False skips network checks (structure heuristics only).
        """
        url = self._normalise(raw_url)
        rs  = RiskScore()

        result: Dict[str, Any] = {
            "input_url":      raw_url,
            "normalised_url": url,
            "timestamp":      datetime.datetime.now().isoformat(),
            "parsed":         {},
            "dns":            {},
            "ssl":            {},
            "whois":          {},
            "ct_log":         {},
            "redirects":      [],
            "html_analysis":  {},
            "vt":             {},
            "gsb":            {},
            "abuse":          {},
            "entropy":        0.0,
            "risk_score":     0,
            "verdict":        "UNKNOWN",
            "findings":       [],
        }

        try:
            parsed = urlparse(url)
            result["parsed"] = {
                "scheme":   parsed.scheme,
                "host":     parsed.netloc,
                "path":     parsed.path,
                "query":    parsed.query,
                "fragment": parsed.fragment,
                "port":     parsed.port,
            }
            host   = parsed.netloc.lower()
            domain = host.replace("www.", "").split(":")[0]

            # ── Shannon entropy of full URL ──────────────────────────
            ent = shannon_entropy(url)
            result["entropy"] = round(ent, 2)
            if ent > 4.5:
                rs.add(20, f"High URL entropy ({ent:.2f}) — likely obfuscated",
                       "", "high", tag="entropy")
            elif ent > 3.8:
                rs.add(8, f"Elevated URL entropy ({ent:.2f})",
                       "", "medium", tag="entropy")

            # ── IDN / Punycode detection ─────────────────────────────
            self._check_idn(domain, rs)

            # ── Static checks ────────────────────────────────────────
            self._check_structure(url, parsed, domain, rs)
            self._check_brand_impersonation(url, domain, rs)
            self._check_tld(domain, rs)
            self._check_homoglyphs(domain, rs)
            self._check_typosquatting(domain, rs)
            self._check_shortener(domain, rs)
            self._check_ip_url(parsed, rs)
            self._check_url_patterns(url, rs)

            if deep:
                # ── Network checks ───────────────────────────────────
                dns_info = self._resolve_dns(domain)
                result["dns"] = dns_info
                self._score_dns(dns_info, domain, rs)

                ssl_info = self._check_ssl(domain, parsed.scheme)
                result["ssl"] = ssl_info
                self._score_ssl(ssl_info, rs)

                whois_info = self._check_whois(domain)
                result["whois"] = whois_info
                self._score_whois(whois_info, rs)

                ct_info = _ct_checker.check(domain)
                result["ct_log"] = ct_info
                self._score_ct(ct_info, rs)

                redirects = self._follow_redirects(url)
                result["redirects"] = redirects
                self._score_redirects(redirects, rs)

                final_url = redirects[-1] if redirects else url
                html_info = self._analyse_html(final_url)
                result["html_analysis"] = html_info
                self._score_html(html_info, rs)

                # ── API enrichment ───────────────────────────────────
                vt   = _threat_apis.virustotal_url(url)
                result["vt"] = vt
                if vt.get("available") and vt.get("malicious", 0) > 0:
                    rs.add(50, f"VirusTotal: {vt['malicious']} engines flagged",
                           f"{vt['malicious']}/{vt['engines']} engines",
                           "critical", tag="vt")

                gsb  = _threat_apis.safe_browsing(url)
                result["gsb"] = gsb
                if gsb.get("threats"):
                    rs.add(60, f"Google Safe Browsing: {', '.join(gsb['threats'])}",
                           "", "critical", tag="gsb")

                # IP reputation
                for ip in dns_info.get("ips", [])[:2]:
                    abuse = _threat_apis.abuseipdb(ip)
                    if abuse.get("score", 0) >= 50:
                        rs.add(30, f"AbuseIPDB: IP confidence {abuse['score']}%",
                               ip, "high", tag="abuse")
                        result["abuse"] = abuse
                        break

        except Exception as e:
            result["error"] = str(e)
            log.warning(f"URL analysis error for {raw_url}: {e}")

        result["risk_score"] = rs.score
        result["verdict"]    = rs.verdict
        result["findings"]   = rs.findings
        result["_rs"]        = rs

        log.info(f"SCAN url={raw_url} score={rs.score} verdict={rs.verdict}")
        return result

    @staticmethod
    def _normalise(url: str) -> str:
        url = url.strip().rstrip("/.")
        if not url.startswith(("http://", "https://", "ftp://", "data:")):
            url = "https://" + url
        # Decode double-encoding
        try:
            decoded = unquote(url)
            if decoded != url:
                url = decoded
        except Exception:
            pass
        return url

    def _check_idn(self, domain: str, rs: RiskScore):
        if "xn--" in domain:
            decoded = punycode_decode(domain)
            rs.add(30, "IDN / Punycode domain — visual spoofing risk",
                   f"Encoded: {domain[:50]} → Decoded: {decoded[:50]}",
                   "critical", tag="idn")
        # Check for mixed scripts
        scripts = set()
        for ch in domain:
            if ch.isalpha():
                try:
                    name = unicodedata.name(ch, "")
                    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC",
                                   "HEBREW", "CJK"):
                        if script in name:
                            scripts.add(script)
                except Exception:
                    pass
        if len(scripts) > 1:
            rs.add(40, "Mixed-script domain (IDN homoglyph attack)",
                   ", ".join(scripts), "critical", tag="idn")

    def _check_structure(self, url: str, parsed, domain: str, rs: RiskScore):
        parts = domain.split(".")
        subdomain_count = len(parts) - 2
        if subdomain_count > 3:
            rs.add(22, f"Excessive subdomains ({subdomain_count})",
                   domain[:60], "high", tag="structure")
        elif subdomain_count == 3:
            rs.add(10, "Multiple subdomains", domain[:60], "medium", tag="structure")

        if len(domain) > 50:
            rs.add(18, f"Abnormally long domain ({len(domain)} chars)",
                   domain[:60], "medium", tag="structure")
        elif len(domain) > 35:
            rs.add(8, f"Long domain ({len(domain)} chars)",
                   domain[:60], "low", tag="structure")

        hyphen_count = domain.count("-")
        if hyphen_count >= 3:
            rs.add(20, f"Many hyphens in domain ({hyphen_count})",
                   domain[:60], "high", tag="structure")
        elif hyphen_count == 2:
            rs.add(12, f"Multiple hyphens in domain", domain[:60], "medium", tag="structure")
        elif hyphen_count == 1:
            rs.add(5, "Hyphen in domain", domain[:60], "low", tag="structure")

        # Digit density
        digits = sum(1 for c in parts[0] if c.isdigit())
        if digits >= 4:
            rs.add(14, f"Digit-heavy subdomain ({digits} digits)",
                   "", "medium", tag="structure")

        if "@" in url:
            rs.add(40, "Credentials / @ in URL — hides true destination",
                   url[:80], "critical", tag="structure")

        if url.count("//") > 1:
            rs.add(22, "Double-slash obfuscation", url[:80], "high", tag="structure")

        if parsed.port and parsed.port not in (80, 443, 8080, 8443):
            rs.add(20, f"Non-standard port ({parsed.port})",
                   "", "high", tag="structure")

        # Open redirect params
        for param in PHISH_IOC_DB["open_redirect_params"]:
            pattern = re.compile(rf"{param}=https?://", re.I)
            if pattern.search(url):
                rs.add(28, f"Open redirect parameter: {param}",
                       url[:80], "critical", tag="redirect")
                break

        # Heavy URL encoding
        if url.count("%") > 8:
            rs.add(18, f"Heavy URL encoding ({url.count('%')} encoded chars)",
                   "May hide real destination", "high", tag="structure")

        # Data URI
        if url.lower().startswith("data:"):
            rs.add(45, "data: URI — embedded payload",
                   "", "critical", tag="structure")

        # Path keyword bombs
        path_lower = parsed.path.lower()
        path_keywords = ["login", "signin", "verify", "account", "secure",
                         "update", "confirm", "password", "credential"]
        found_kw = [k for k in path_keywords if k in path_lower]
        if len(found_kw) >= 3:
            rs.add(20, f"Multiple sensitive keywords in path",
                   ", ".join(found_kw[:5]), "high", tag="content")

    def _check_brand_impersonation(self, url: str, domain: str, rs: RiskScore):
        for brand, variants in PHISH_IOC_DB["brand_keywords"].items():
            for variant in variants:
                if variant in domain:
                    real = next((d for d in LEGIT_DOMAINS if brand in d), None)
                    if real and domain == real:
                        rs.add(-5, f"Legitimate {brand} domain",
                               domain, "info", tag="brand")
                    else:
                        high_value = {"paypal", "apple", "google", "microsoft",
                                      "amazon", "bank", "crypto"}
                        pts = 40 if brand in high_value else 28
                        rs.add(pts, f"Brand impersonation: {brand.upper()}",
                               f"'{variant}' in domain '{domain}'",
                               "critical", tag="brand")
                    break

        # Known phish domains
        for phish_domain in PHISH_IOC_DB["known_phish_domains"]:
            if phish_domain in domain or domain in phish_domain:
                rs.add(100, "⛔ KNOWN PHISHING DOMAIN",
                       phish_domain, "critical", tag="known_bad")
                break

    def _check_tld(self, domain: str, rs: RiskScore):
        for tld in PHISH_IOC_DB["suspicious_tlds"]:
            if domain.endswith(tld):
                rs.add(15, f"Suspicious TLD: {tld}",
                       domain, "medium", tag="tld")
                break
        if any(domain.endswith(t) for t in (".tk", ".ml", ".ga", ".cf", ".gq")):
            rs.add(22, "Free / high-abuse TLD (Freenom)",
                   "Heavily used in phishing campaigns", "high", tag="tld")

    def _check_homoglyphs(self, domain: str, rs: RiskScore):
        domain_clean = domain.split(".")[0].lower()
        # ASCII digit homoglyphs
        normalised = domain_clean
        for digit, letter in PHISH_IOC_DB["homoglyphs"].items():
            normalised = normalised.replace(str(digit), letter)
        # Unicode normalization
        normalised = normalize_unicode(normalised)

        for legit in LEGIT_DOMAINS:
            legit_name = legit.split(".")[0]
            if not legit_name:
                continue
            # SequenceMatcher ratio
            ratio = difflib.SequenceMatcher(None, normalised, legit_name).ratio()
            # Levenshtein distance
            lev   = levenshtein(normalised, legit_name)
            if ratio > 0.82 and normalised != legit_name and lev <= 2:
                rs.add(50, f"Homoglyph/typosquat: impersonates {legit_name.upper()}",
                       f"'{domain_clean}' ≈ '{legit_name}' (lev={lev})",
                       "critical", tag="homoglyph")
                break
            elif 0.75 < ratio < 1.0 and normalised != legit_name and lev <= 3:
                rs.add(35, f"Possible homoglyph attack on {legit_name.upper()}",
                       f"'{domain_clean}' looks like '{legit_name}'",
                       "high", tag="homoglyph")
                break

    def _check_typosquatting(self, domain: str, rs: RiskScore):
        """Check if domain is a generated typosquat of a legitimate brand."""
        base = domain.split(".")[0].lower()
        for legit in LEGIT_DOMAINS:
            legit_base = legit.split(".")[0]
            if legit_base == base:
                break  # exact match — handled by brand check
            lev = levenshtein(base, legit_base)
            # Only flag close misses on short-to-medium brand names
            if 1 <= lev <= 2 and len(legit_base) >= 4:
                if difflib.SequenceMatcher(None, base, legit_base).ratio() > 0.80:
                    rs.add(30, f"Typosquatting: '{base}' vs '{legit_base}'",
                           f"Edit distance: {lev}", "high", tag="typosquat")
                    break

    def _check_shortener(self, domain: str, rs: RiskScore):
        if domain in URL_SHORTENERS:
            rs.add(22, f"URL shortener hides destination",
                   domain, "medium", tag="shortener")

    def _check_ip_url(self, parsed, rs: RiskScore):
        host = parsed.netloc.split(":")[0]
        try:
            addr = ipaddress.ip_address(host)
            rs.add(38, "IP address used instead of domain name",
                   host, "high", tag="ip_url")
            if addr.is_private:
                rs.add(20, "Private/internal IP in URL",
                       host, "critical", tag="ip_url")
        except ValueError:
            pass

    def _check_url_patterns(self, url: str, rs: RiskScore):
        for pattern in PHISH_IOC_DB["url_patterns"]:
            m = re.search(pattern, url, re.I)
            if m:
                rs.add(15, f"Suspicious URL pattern",
                       m.group(0)[:50], "medium", tag="pattern")

    def _resolve_dns(self, domain: str) -> dict:
        info: Dict[str, Any] = {
            "resolved": False, "ips": [], "mx": [],
            "ns": [], "txt": [], "cname": [], "error": None,
        }
        try:
            ips = socket.getaddrinfo(domain, None)
            info["ips"]      = list({r[4][0] for r in ips})
            info["resolved"] = True
        except socket.gaierror as e:
            info["error"] = str(e)
            return info

        if dns_mod:
            for rtype in ("MX", "NS", "TXT", "CNAME"):
                try:
                    rdata = dns_mod.resolve(domain, rtype)
                    if rtype == "MX":
                        info["mx"]    = [str(r.exchange) for r in rdata]
                    elif rtype == "NS":
                        info["ns"]    = [str(r) for r in rdata]
                    elif rtype == "TXT":
                        info["txt"]   = [str(r) for r in rdata][:5]
                    elif rtype == "CNAME":
                        info["cname"] = [str(r) for r in rdata]
                except Exception:
                    pass
        return info

    def _score_dns(self, dns: dict, domain: str, rs: RiskScore):
        if not dns.get("resolved"):
            rs.add(32, "Domain does not resolve — possible new/disposable domain",
                   "", "high", tag="dns")
            return
        for ip in dns.get("ips", []):
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private:
                    rs.add(45, "Domain resolves to private/internal IP",
                           ip, "critical", tag="dns")
                # Hosting in high-risk ASN regions (heuristic)
                first_octet = int(ip.split(".")[0])
                if first_octet in range(1, 10):
                    rs.add(5, "Unusual IP range", ip, "low", tag="dns")
            except Exception:
                pass
        # Bullet-proof / single-IP hosting
        if len(dns.get("ips", [])) == 1:
            rs.add(3, "Single IP resolution (no redundancy)", "", "info", tag="dns")

    def _check_ssl(self, domain: str, scheme: str) -> dict:
        info: Dict[str, Any] = {
            "has_ssl": scheme == "https",
            "valid": False, "subject": {}, "issuer": {},
            "expiry": None, "days_left": None,
            "self_signed": False, "wildcard": False,
            "san": [], "error": None,
        }
        if scheme != "https":
            return info
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(
                socket.create_connection((domain, 443), timeout=self.timeout),
                server_hostname=domain
            ) as sock:
                cert = sock.getpeercert()
                info["valid"]   = True
                info["subject"] = dict(x[0] for x in cert.get("subject", []))
                info["issuer"]  = dict(x[0] for x in cert.get("issuer",  []))

                not_after = cert.get("notAfter", "")
                if not_after:
                    exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    info["expiry"]    = exp.isoformat()
                    info["days_left"] = (exp - datetime.datetime.utcnow()).days

                cn = info["subject"].get("commonName", "")
                if cn and cn == info["issuer"].get("commonName", "different"):
                    info["self_signed"] = True
                if cn.startswith("*"):
                    info["wildcard"] = True

                info["san"] = [s[1] for s in cert.get("subjectAltName", [])
                               if s[0] == "DNS"]
        except ssl.SSLCertVerificationError as e:
            info["error"] = f"SSL verification failed: {e}"
        except Exception as e:
            info["error"] = str(e)
        return info

    def _score_ssl(self, ssl_info: dict, rs: RiskScore):
        if not ssl_info.get("has_ssl"):
            rs.add(22, "No HTTPS — plaintext / credential exposure",
                   "Credentials sent unencrypted", "high", tag="ssl")
            return
        if not ssl_info.get("valid"):
            rs.add(32, "SSL certificate invalid or error",
                   ssl_info.get("error", "")[:60], "high", tag="ssl")
            return
        if ssl_info.get("self_signed"):
            rs.add(28, "Self-signed SSL certificate",
                   "", "high", tag="ssl")
        days = ssl_info.get("days_left")
        if days is not None:
            if days < 0:
                rs.add(40, f"SSL certificate EXPIRED ({abs(days)} days ago)",
                       "", "critical", tag="ssl")
            elif days < 7:
                rs.add(18, f"SSL expiring in {days} days",
                       "", "medium", tag="ssl")
        issuer = ssl_info.get("issuer", {}).get("organizationName", "")
        if "Let's Encrypt" in issuer:
            rs.add(6, "Free SSL (Let's Encrypt) — common in phishing",
                   "", "info", tag="ssl")

    def _check_whois(self, domain: str) -> dict:
        info: Dict[str, Any] = {
            "available": False, "created": None, "updated": None,
            "expires": None, "registrar": None, "age_days": None,
            "privacy": False, "error": None,
        }
        if not whois_mod:
            return info
        try:
            w = whois_mod.whois(domain)
            info["available"] = True

            def _dt(val):
                if isinstance(val, list):
                    val = val[0]
                return val if isinstance(val, datetime.datetime) else None

            created = _dt(getattr(w, "creation_date", None))
            expires = _dt(getattr(w, "expiration_date", None))
            updated = _dt(getattr(w, "updated_date", None))

            if created:
                info["created"]  = created.isoformat()
                info["age_days"] = (datetime.datetime.utcnow() - created).days
            if expires:
                info["expires"] = expires.isoformat()
            if updated:
                info["updated"] = updated.isoformat()

            registrar = str(getattr(w, "registrar", "") or "")
            info["registrar"] = registrar
            # Privacy/proxy registration
            if any(p in registrar.lower() for p in
                   ("privacy", "whoisguard", "proxy", "protect", "redacted")):
                info["privacy"] = True
        except Exception as e:
            info["error"] = str(e)
        return info

    def _score_whois(self, whois: dict, rs: RiskScore):
        age = whois.get("age_days")
        if age is None:
            rs.add(10, "WHOIS lookup failed or hidden",
                   "", "info", tag="whois")
            return
        if age < 7:
            rs.add(48, f"Domain registered {age} days ago — EXTREMELY new",
                   "", "critical", tag="whois")
        elif age < 30:
            rs.add(38, f"Domain registered {age} days ago — very new",
                   "", "high", tag="whois")
        elif age < 90:
            rs.add(22, f"Domain registered {age} days ago — new",
                   "", "medium", tag="whois")
        elif age < 365:
            rs.add(8, f"Domain registered {age} days ago",
                   "", "low", tag="whois")
        else:
            rs.add(-8, f"Established domain ({age} days / {age//365}y old)",
                   "", "info", tag="whois")

        if whois.get("privacy"):
            rs.add(12, "WHOIS privacy/proxy registration",
                   "Registrant identity hidden", "medium", tag="whois")

    def _score_ct(self, ct: dict, rs: RiskScore):
        if not ct.get("available"):
            return
        if ct.get("cert_count", 0) == 0:
            rs.add(20, "No Certificate Transparency history",
                   "Brand new domain — never had SSL before", "high", tag="ct")
        elif ct.get("cert_count", 0) <= 2:
            rs.add(10, f"Very few CT log entries ({ct['cert_count']})",
                   "", "medium", tag="ct")

    def _follow_redirects(self, url: str) -> List[str]:
        chain = [url]
        if not self._session:
            return chain
        try:
            resp = self._session.get(
                url, timeout=self.timeout, allow_redirects=True,
                stream=True, verify=False
            )
            for r in resp.history:
                if r.url and r.url not in chain:
                    chain.append(r.url)
            if resp.url and resp.url not in chain:
                chain.append(resp.url)
        except Exception:
            pass
        return chain

    def _score_redirects(self, chain: List[str], rs: RiskScore):
        hops = len(chain) - 1
        if hops >= 5:
            rs.add(35, f"Very long redirect chain ({hops} hops)",
                   "Hides true destination", "critical", tag="redirect")
        elif hops >= 3:
            rs.add(22, f"Long redirect chain ({hops} hops)",
                   "", "high", tag="redirect")
        elif hops >= 2:
            rs.add(12, f"Redirect chain ({hops} hops)",
                   "", "medium", tag="redirect")

        if len(chain) > 1:
            src_host = urlparse(chain[0]).netloc
            dst_host = urlparse(chain[-1]).netloc
            if src_host and dst_host and src_host != dst_host:
                rs.add(18, "Cross-domain redirect",
                       f"{src_host} → {dst_host}", "medium", tag="redirect")
            # Redirect to IP
            final = chain[-1]
            host  = urlparse(final).netloc.split(":")[0]
            try:
                ipaddress.ip_address(host)
                rs.add(25, "Redirect leads to IP address",
                       host, "high", tag="redirect")
            except ValueError:
                pass

    def _analyse_html(self, url: str) -> dict:
        max_bytes = int(_cfg.get("general", "max_html_bytes", fallback="512000"))
        info: Dict[str, Any] = {
            "fetched": False, "status_code": None, "title": "",
            "forms": 0, "password_fields": 0, "external_resources": [],
            "suspicious_js": [], "favicon_mismatch": False,
            "hidden_fields": 0, "iframe_count": 0,
            "meta_refresh": False, "error": None,
        }
        if not self._session:
            return info
        try:
            resp = self._session.get(
                url, timeout=self.timeout, stream=True, verify=False
            )
            info["status_code"] = resp.status_code
            if resp.status_code != 200:
                return info

            content = b""
            for chunk in resp.iter_content(4096):
                content += chunk
                if len(content) > max_bytes:
                    break
            html = content.decode("utf-8", errors="ignore")
            info["fetched"] = True

            if bs4_mod:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(html, "html.parser")

                t = soup.find("title")
                info["title"] = t.text.strip()[:100] if t else ""

                info["forms"]           = len(soup.find_all("form"))
                info["password_fields"] = len(soup.find_all("input", {"type": "password"}))
                info["hidden_fields"]   = len(soup.find_all("input", {"type": "hidden"}))
                info["iframe_count"]    = len(soup.find_all("iframe"))

                # meta refresh (auto-redirect)
                for meta in soup.find_all("meta"):
                    http_equiv = (meta.get("http-equiv") or "").lower()
                    if "refresh" in http_equiv:
                        info["meta_refresh"] = True

                base_domain = urlparse(url).netloc
                ext = set()
                for tag in soup.find_all(["script", "img", "link", "iframe"]):
                    src = tag.get("src") or tag.get("href") or ""
                    if src.startswith("http") and base_domain not in src:
                        ext.add(urlparse(src).netloc)
                info["external_resources"] = list(ext)[:10]

                # Suspicious JS
                js_flags = set()
                for script in soup.find_all("script"):
                    text = script.string or ""
                    if re.search(r"eval\s*\(|atob\s*\(|unescape\s*\(|fromCharCode",
                                 text, re.I):
                        js_flags.add("obfuscated JS")
                    if re.search(r"window\.location\s*=", text, re.I):
                        js_flags.add("JS redirect")
                    if re.search(r"document\.cookie", text, re.I):
                        js_flags.add("cookie harvesting")
                    if re.search(r"(keydown|keyup|keypress).*send|xhr\.(open|send)",
                                 text, re.I):
                        js_flags.add("keylogger pattern")
                info["suspicious_js"] = list(js_flags)
            else:
                info["forms"]           = len(re.findall(r"<form", html, re.I))
                info["password_fields"] = len(re.findall(
                    r'type=["\']password["\']', html, re.I))
                t = re.search(r"<title>(.*?)</title>", html, re.I)
                info["title"] = t.group(1)[:100] if t else ""
                if re.search(r'http-equiv=["\']?refresh["\']?', html, re.I):
                    info["meta_refresh"] = True
        except Exception as e:
            info["error"] = str(e)
        return info

    def _score_html(self, html: dict, rs: RiskScore):
        if not html.get("fetched"):
            return
        if html.get("password_fields", 0) >= 1 and html.get("forms", 0) >= 1:
            rs.add(28, "Login form with password field",
                   "Classic credential harvesting page", "high", tag="html")
        if html.get("hidden_fields", 0) > 5:
            rs.add(18, f"{html['hidden_fields']} hidden form fields",
                   "May contain tracking/exfiltration data", "medium", tag="html")
        for js in html.get("suspicious_js", []):
            pts = 30 if "keylogger" in js else 20
            rs.add(pts, f"Suspicious JavaScript: {js}",
                   "", "high", tag="html")
        if html.get("meta_refresh"):
            rs.add(15, "Meta-refresh redirect in HTML",
                   "Auto-redirects user without interaction", "medium", tag="html")
        if html.get("iframe_count", 0) > 5:
            rs.add(12, f"{html['iframe_count']} iframes detected",
                   "", "medium", tag="html")
        ext = len(html.get("external_resources", []))
        if ext > 15:
            rs.add(12, f"{ext} external resource domains",
                   "Distributed resource loading", "low", tag="html")
