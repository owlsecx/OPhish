from .deps import Any, Dict, List, datetime, ipaddress, re, socket, ssl, unicodedata, unquote, urlparse
from .config import _cfg, bs4_mod, dns_mod, requests_mod, whois_mod
from .intel import _ct_checker, _threat_apis
from .ioc import FREE_HOSTING, GENERIC_BRANDS, KNOWN_HOSTS, KNOWN_PAGES, LEGIT_DOMAINS, PHISH_IOC_DB, TRUSTED_DOMAINS, URL_SHORTENERS
from .risk import RiskScore
from .ui import log
from .utils import is_trusted, levenshtein, normalize_unicode, punycode_decode, registered_domain, shannon_entropy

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
            "error":          None,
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
            domain = re.sub(r"^www\.", "", (parsed.hostname or "").rstrip("."))
            if not domain:
                raise ValueError("no host name in this address")
            result["trusted"] = is_trusted(domain)

            ent = shannon_entropy(url)
            result["entropy"] = round(ent, 2)

            # These hold for every address
            self._check_known_bad(url, domain, rs)
            self._check_structure(url, parsed, domain, rs)
            self._check_ip_url(domain, rs)
            self._check_idn(domain, rs)

            if result["trusted"]:
                rs.add(-5, "Trusted domain", registered_domain(domain), "info", tag="trusted")
            else:
                # ── Shannon entropy of full URL ──────────────────────
                if ent > 4.5:
                    rs.add(20, f"High URL entropy ({ent:.2f}) — likely obfuscated",
                           "", "high", tag="entropy")
                elif ent > 3.8:
                    rs.add(8, f"Elevated URL entropy ({ent:.2f})",
                           "", "medium", tag="entropy")
                # docs.google.com is Google, whoever wrote the document
                if registered_domain(domain) not in TRUSTED_DOMAINS:
                    self._check_brand_impersonation(domain, rs)
                    self._check_homoglyphs(domain, rs)
                self._check_hosting(domain, rs)
                self._check_tld(domain, rs)
                self._check_shortener(domain, rs)
                self._check_url_patterns(url, rs)

            if deep:
                # ── Network checks ───────────────────────────────────
                dns_info = self._resolve_dns(domain)
                result["dns"] = dns_info
                self._score_dns(dns_info, domain, rs)

                ssl_info = self._check_ssl(domain, parsed.scheme, parsed.port or 443)
                result["ssl"] = ssl_info
                self._score_ssl(ssl_info, rs)

                if not result["trusted"]:
                    whois_info = self._check_whois(registered_domain(domain))
                    result["whois"] = whois_info
                    self._score_whois(whois_info, rs)

                    ct_info = _ct_checker.check(registered_domain(domain))
                    result["ct_log"] = ct_info
                    self._score_ct(ct_info, rs)

                redirects = self._follow_redirects(url)
                result["redirects"] = redirects
                self._score_redirects(redirects, rs)

                final_url = redirects[-1] if redirects else url
                html_info = self._analyse_html(final_url)
                result["html_analysis"] = html_info
                if not is_trusted(urlparse(final_url).hostname or ""):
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
            result["error"] = str(e) or type(e).__name__
            log.warning(f"URL analysis error for {raw_url}: {e}")

        result["risk_score"] = rs.score
        result["verdict"]    = "ERROR" if result["error"] and not rs.score else rs.verdict
        result["findings"]   = rs.findings
        result["_rs"]        = rs

        log.info(f"SCAN url={raw_url} score={rs.score} verdict={rs.verdict}")
        return result

    @staticmethod
    def _normalise(url: str) -> str:
        url = "".join(c for c in url.strip() if c.isprintable())
        if not re.match(r"(https?|ftp)://|data:", url, re.I):
            url = "https://" + url
        return url

    def _check_known_bad(self, url: str, domain: str, rs: RiskScore):
        """Own blacklist and feeds: whole hosts, or exactly one page."""
        parts = domain.split(".")
        host  = next((h for n in range(len(parts) - 1)
                      if (h := ".".join(parts[n:])) in KNOWN_HOSTS), "")
        page  = re.sub(r"^[a-z]+://(www\.)?", "", url.lower()).split("#")[0].rstrip("/")
        if host or page in KNOWN_PAGES:
            rs.add(100, "⛔ KNOWN PHISHING ADDRESS",
                   host or page[:80], "critical", tag="known_bad")

    def _check_idn(self, domain: str, rs: RiskScore):
        if "xn--" in domain:
            decoded = punycode_decode(domain)
            rs.add(30, "IDN / Punycode domain — visual spoofing risk",
                   f"Encoded: {domain[:50]} → Decoded: {decoded[:50]}",
                   "critical", tag="idn")
        # Check for mixed scripts
        scripts = set()
        for ch in punycode_decode(domain):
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
        subdomain_count = len(parts) - len(registered_domain(domain).split("."))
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
        if digits >= 4 and not domain.replace(".", "").isdigit():
            rs.add(14, f"Digit-heavy subdomain ({digits} digits)",
                   "", "medium", tag="structure")

        if parsed.username is not None:
            rs.add(40, "Credentials / @ in URL — hides true destination",
                   url[:80], "critical", tag="structure")

        if "//" in parsed.path:
            rs.add(22, "Double-slash obfuscation", url[:80], "high", tag="structure")

        if parsed.port and parsed.port not in (80, 443, 8080, 8443):
            rs.add(20, f"Non-standard port ({parsed.port})",
                   "", "high", tag="structure")

        # Open redirect params
        for param in PHISH_IOC_DB["open_redirect_params"]:
            m = re.search(rf"[?&]{param}=(https?(?:://|%3A%2F%2F)[^&#]+)", url, re.I)
            target = urlparse(unquote(m.group(1))).hostname if m else ""
            if target and registered_domain(target) != registered_domain(domain) \
                    and not is_trusted(target):
                rs.add(28, f"Open redirect parameter: {param}",
                       url[:80], "critical", tag="redirect")
                break

        # Heavy URL encoding
        # %61 for "a" hides text; other letters and symbols have to be encoded
        hidden = len(re.findall(r"%(?:4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]|3[0-9]|2e)", url, re.I))
        if hidden > 3:
            rs.add(18, f"Heavy URL encoding ({hidden} plain characters encoded)",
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

    @staticmethod
    def _word_in(word: str, domain: str) -> bool:
        """Short words count only on their own: "ups" is not in "startups"."""
        if len(word) >= 6:
            return word in domain
        return re.search(rf"(^|[^a-z]){re.escape(word)}($|[^a-z])", domain) is not None

    def _check_brand_impersonation(self, domain: str, rs: RiskScore):
        words = []
        name  = domain[:domain.rfind(".")]
        for brand, variants in PHISH_IOC_DB["brand_keywords"].items():
            found = [v for v in variants if self._word_in(v, name)]
            if brand in GENERIC_BRANDS:
                words += found
            elif found:
                high_value = {"paypal", "apple", "google", "microsoft", "amazon"}
                rs.add(40 if brand in high_value else 28,
                       f"Brand impersonation: {brand.upper()}",
                       f"'{found[0]}' in domain '{domain}'", "critical", tag="brand")
        # One such word is common (a bank has "bank" in its name), several are not
        if words:
            rs.add(12 if len(words) == 1 else 40, "Sensitive words in domain",
                   ", ".join(words[:5]), "low" if len(words) == 1 else "critical", tag="brand")

    def _check_tld(self, domain: str, rs: RiskScore):
        for tld in PHISH_IOC_DB["suspicious_tlds"]:
            if domain.endswith("." + tld.lstrip(".")):
                rs.add(15, f"Suspicious TLD: {tld}",
                       domain, "medium", tag="tld")
                break
        if any(domain.endswith(t) for t in (".tk", ".ml", ".ga", ".cf", ".gq")):
            rs.add(22, "Free / high-abuse TLD (Freenom)",
                   "Heavily used in phishing campaigns", "high", tag="tld")

    def _check_homoglyphs(self, domain: str, rs: RiskScore):
        """The registered name is a look-alike or typing error of a known one."""
        name = registered_domain(domain).split(".")[0]
        if name.startswith("xn--"):
            name = punycode_decode(name)
        plain = normalize_unicode(name)
        forms = {plain}
        for letter in ("l", "i"):               # 1 stands for both
            text = plain.replace("1", letter)
            for sign, meant in PHISH_IOC_DB["homoglyphs"].items():
                text = text.replace(sign, meant)
            forms.add(text)
        legit_names = {d.split(".")[0] for d in LEGIT_DOMAINS}
        if name in legit_names:
            rs.add(28, f"Known name under another ending: {name.upper()}", domain, "high", tag="homoglyph")
            return
        for legit in sorted(legit_names, key=len, reverse=True):
            if legit in forms:
                rs.add(50, f"Homoglyph: impersonates {legit.upper()}",
                       f"'{name}' reads like '{legit}'", "critical", tag="homoglyph")
                return
        for legit in sorted(legit_names, key=len, reverse=True):
            if len(legit) < 5:
                continue                        # too short to tell an error from another name
            lev = min(levenshtein(form, legit) for form in forms)
            if lev == 1 or lev == 2 and len(legit) >= 8:
                rs.add(35, f"Typosquatting: '{name}' vs '{legit}'",
                       f"Edit distance: {lev}", "high", tag="typosquat")
                return

    def _check_hosting(self, domain: str, rs: RiskScore):
        parts = domain.split(".")
        host  = next((h for n in (2, 3) if (h := ".".join(parts[-n:])) in FREE_HOSTING), "")
        if host and domain != host:
            rs.add(20, f"Free hosting platform: {host}",
                   "Anybody can publish there", "medium", tag="hosting")
        # login.yahoo.com.example.org: a second ending in front of the real domain
        front = parts[:-len(registered_domain(domain).split("."))]
        if any(p in ("com", "net", "org", "gov") for p in front[1:]):
            rs.add(30, "Another domain name inside the host name",
                   domain[:60], "critical", tag="structure")

    def _check_shortener(self, domain: str, rs: RiskScore):
        if domain in URL_SHORTENERS:
            rs.add(22, f"URL shortener hides destination",
                   domain, "medium", tag="shortener")

    def _check_ip_url(self, host: str, rs: RiskScore):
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
        except (OSError, UnicodeError) as e:
            info["error"] = str(e)
            # only a clear "no such name" says something about the domain
            info["missing"] = getattr(e, "errno", None) in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5))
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
            if not dns.get("missing"):
                rs.add(0, "DNS lookup failed — not checked", dns.get("error") or "", "info", tag="dns")
                return
            rs.add(32, "Domain does not resolve — possible new/disposable domain",
                   "", "high", tag="dns")
            return
        for ip in dns.get("ips", []):
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private:
                    rs.add(45, "Domain resolves to private/internal IP",
                           ip, "critical", tag="dns")
            except Exception:
                pass
        # Bullet-proof / single-IP hosting
        if len(dns.get("ips", [])) == 1:
            rs.add(3, "Single IP resolution (no redundancy)", "", "info", tag="dns")

    def _check_ssl(self, domain: str, scheme: str, port: int = 443) -> dict:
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
                socket.create_connection((domain, port), timeout=self.timeout),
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
                if cn.startswith("*"):
                    info["wildcard"] = True

                info["san"] = [s[1] for s in cert.get("subjectAltName", [])
                               if s[0] == "DNS"]
        except ssl.SSLCertVerificationError as e:
            info["error"] = f"{e.verify_message}"
            info["rejected"] = True
            info["self_signed"] = e.verify_code in (18, 19)
            info["expired"] = e.verify_code == 10
        except Exception as e:
            info["error"] = str(e)
        return info

    def _score_ssl(self, ssl_info: dict, rs: RiskScore):
        if not ssl_info.get("has_ssl"):
            rs.add(22, "No HTTPS — plaintext / credential exposure",
                   "Credentials sent unencrypted", "high", tag="ssl")
            return
        if ssl_info.get("expired"):
            rs.add(40, "SSL certificate EXPIRED", "", "critical", tag="ssl")
            return
        if ssl_info.get("self_signed"):
            rs.add(32, "Self-signed SSL certificate",
                   "", "high", tag="ssl")
            return
        if ssl_info.get("rejected"):
            rs.add(32, "SSL certificate invalid",
                   (ssl_info.get("error") or "")[:60], "high", tag="ssl")
            return
        if not ssl_info.get("valid"):
            rs.add(0, "No TLS connection — certificate not checked",
                   (ssl_info.get("error") or "")[:60], "info", tag="ssl")
            return
        days = ssl_info.get("days_left")
        if days is not None:
            if days < 7:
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
                    val = val[0] if val else None
                if not isinstance(val, datetime.datetime):
                    return None
                return val.astimezone(datetime.timezone.utc).replace(tzinfo=None) if val.tzinfo else val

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
            rs.add(0, "No registration date available — age not checked",
                   (whois.get("error") or "").splitlines()[0][:60] if whois.get("error") else "",
                   "info", tag="whois")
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
                if r.url and r.url.rstrip("/") not in [u.rstrip("/") for u in chain]:
                    chain.append(r.url)
            if resp.url and resp.url.rstrip("/") not in [u.rstrip("/") for u in chain]:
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
            src_host = registered_domain(urlparse(chain[0]).hostname or "")
            dst_host = registered_domain(urlparse(chain[-1]).hostname or "")
            if src_host and dst_host and src_host != dst_host \
                    and not (is_trusted(src_host) and is_trusted(dst_host)):
                rs.add(18, "Cross-domain redirect",
                       f"{src_host} → {dst_host}", "medium", tag="redirect")
            # Redirect to IP
            final = chain[-1]
            host  = urlparse(final).hostname or ""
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
                    if re.fullmatch(r"\s*(window\.|document\.)?location(\.href)?\s*=[^;]+;?\s*", text, re.I):
                        js_flags.add("JS redirect")     # the script does nothing else
                    if re.search(r"(keydown|keyup|keypress)[^\n]{0,200}(\.send\(|fetch\(|sendBeacon)",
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
