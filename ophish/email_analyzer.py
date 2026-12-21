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

from .deps import Path, Tuple, re
from .intel import _email_auth
from .ioc import PHISH_IOC_DB
from .risk import RiskScore
from .sms_analyzer import SMSAnalyser
from .url_analyzer import URLAnalyser

# ══════════════════════════════════════════════════════════════════════════════
#   EMAIL ANALYSER
# ══════════════════════════════════════════════════════════════════════════════

class EmailAnalyser:
    """
    Analyses .eml files or raw email text for phishing indicators.
    Checks: headers, SPF/DMARC/DKIM, links, attachments, HTML content.
    """

    def __init__(self):
        self.url_analyser = URLAnalyser()
        self.sms_analyser = SMSAnalyser()

    def analyse_file(self, path: str) -> dict:
        try:
            import email as email_lib
            with open(path, "rb") as f:
                msg = email_lib.message_from_bytes(f.read())
            return self.analyse_message(msg)
        except Exception as e:
            return {"error": str(e), "risk_score": 0, "verdict": "ERROR"}

    def analyse_text(self, raw: str) -> dict:
        try:
            import email as email_lib
            return self.analyse_message(email_lib.message_from_string(raw))
        except Exception as e:
            return {"error": str(e), "risk_score": 0, "verdict": "ERROR"}

    def analyse_message(self, msg) -> dict:
        rs = RiskScore()

        headers = {
            "from":        msg.get("From", ""),
            "to":          msg.get("To", ""),
            "reply_to":    msg.get("Reply-To", ""),
            "return_path": msg.get("Return-Path", ""),
            "subject":     msg.get("Subject", ""),
            "date":        msg.get("Date", ""),
            "message_id":  msg.get("Message-ID", ""),
            "x_mailer":    msg.get("X-Mailer", ""),
            "received":    msg.get_all("Received") or [],
            "auth_results":msg.get("Authentication-Results", ""),
        }

        body_text, body_html, attachments = self._extract_parts(msg)

        self._check_headers(headers, rs)
        self._check_subject(headers["subject"], rs)
        self._check_auth_results(headers.get("auth_results", ""), rs)

        # SPF / DMARC via DNS
        from_domain = self._extract_domain(headers.get("from", ""))
        if from_domain:
            spf   = _email_auth.check_spf(from_domain)
            dmarc = _email_auth.check_dmarc(from_domain)
            if not spf.get("found"):
                rs.add(18, f"No SPF record for {from_domain}",
                       "Spoofing risk", "high", tag="auth")
            elif not spf.get("pass"):
                rs.add(10, f"SPF record exists but no hard fail policy",
                       "", "medium", tag="auth")
            if not dmarc.get("found"):
                rs.add(20, f"No DMARC record for {from_domain}",
                       "Email spoofing not protected", "high", tag="auth")
            elif dmarc.get("policy") == "none":
                rs.add(8, "DMARC policy is 'none' — not enforced",
                       "", "medium", tag="auth")

        # URL extraction from body
        urls = []
        for text in [body_text, body_html]:
            if text:
                urls += self.sms_analyser._extract_urls(text)
        urls = list(dict.fromkeys(urls))[:15]

        url_results = []
        for url in urls:
            r = self.url_analyser.analyse(url, deep=True)
            url_results.append(r)
            if r["risk_score"] > 15:
                rs.add(min(r["risk_score"] // 2, 38),
                       f"Suspicious link: {url[:55]}",
                       r["verdict"], "high", tag="url")

        self._check_attachments(attachments, rs)
        self._check_body_content(body_text, rs)

        return {
            "headers":      headers,
            "subject":      headers["subject"],
            "from_domain":  from_domain,
            "urls":         urls,
            "url_analyses": url_results,
            "attachments":  attachments,
            "risk_score":   rs.score,
            "verdict":      rs.verdict,
            "findings":     rs.findings,
            "_rs":          rs,
        }

    def _extract_parts(self, msg) -> Tuple[str, str, list]:
        body_text = ""
        body_html = ""
        attachments = []
        for part in msg.walk():
            ct  = part.get_content_type()
            cd  = str(part.get("Content-Disposition", ""))
            payload = part.get_payload(decode=True)
            if ct == "text/plain" and "attachment" not in cd:
                body_text += (payload or b"").decode("utf-8", errors="ignore")
            elif ct == "text/html" and "attachment" not in cd:
                body_html += (payload or b"").decode("utf-8", errors="ignore")
            elif "attachment" in cd or part.get_filename():
                attachments.append({
                    "name": part.get_filename() or "unknown",
                    "type": ct,
                    "size": len(payload or b""),
                })
        return body_text, body_html, attachments

    @staticmethod
    def _extract_domain(addr: str) -> str:
        m = re.search(r"@([\w.\-]+)", addr)
        return m.group(1).lower() if m else ""

    def _check_headers(self, headers: dict, rs: RiskScore):
        from_addr    = headers.get("from", "")
        reply_to     = headers.get("reply_to", "")
        return_path  = headers.get("return_path", "")

        from_domain  = self._extract_domain(from_addr)
        reply_domain = self._extract_domain(reply_to)
        rp_domain    = self._extract_domain(return_path)

        if reply_to and from_domain and reply_domain and from_domain != reply_domain:
            rs.add(40, "Reply-To domain differs from From domain",
                   f"From: {from_domain} | Reply-To: {reply_domain}",
                   "critical", tag="header")

        if rp_domain and from_domain and rp_domain != from_domain:
            rs.add(28, "Return-Path domain mismatch",
                   f"From: {from_domain} | RP: {rp_domain}",
                   "high", tag="header")

        mailer = headers.get("x_mailer", "").lower()
        if any(k in mailer for k in ("mass", "bulk", "blast", "phpmailer",
                                      "sendblaster", "mailchimp")):
            rs.add(16, f"Bulk mailer: {mailer[:50]}",
                   "", "medium", tag="header")

        if not headers.get("message_id"):
            rs.add(12, "Missing Message-ID header",
                   "Lazy phishing mailers often omit this", "medium", tag="header")

        # Received hops
        received = headers.get("received", [])
        if len(received) < 2:
            rs.add(8, "Very few Received headers",
                   "Suggests direct injection", "medium", tag="header")

    def _check_subject(self, subject: str, rs: RiskScore):
        if not subject:
            rs.add(8, "Empty email subject", "", "low", tag="subject")
            return
        urgent_patterns = [
            r"urgent", r"action required", r"account (suspended|locked|compromised)",
            r"verify your", r"confirm your", r"unusual (sign-in|activity|login)",
            r"security alert", r"password (reset|expire|expiry)",
            r"invoice|payment (failed|declined|required)",
            r"you have.*unread messages", r"winner|prize|award",
            r"tax refund|refund pending",
        ]
        for pat in urgent_patterns:
            if re.search(pat, subject, re.I):
                rs.add(22, "Alarming/urgent subject line",
                       subject[:60], "high", tag="subject")
                break

        if subject == subject.upper() and len(subject) > 5:
            rs.add(12, "ALL CAPS subject", subject[:60], "medium", tag="subject")
        if subject.count("!") >= 3:
            rs.add(8, "Excessive exclamation marks in subject",
                   "", "low", tag="subject")
        if re.search(r"(re:|fw:).*re:|re:.*fw:", subject, re.I):
            rs.add(10, "Fake Re:/Fw: chain in subject",
                   "", "medium", tag="subject")

    def _check_auth_results(self, auth_results: str, rs: RiskScore):
        if not auth_results:
            return
        if "spf=fail" in auth_results.lower():
            rs.add(30, "SPF check FAILED",
                   "Email likely spoofed", "critical", tag="auth")
        if "dmarc=fail" in auth_results.lower():
            rs.add(35, "DMARC check FAILED",
                   "Email failed domain authentication", "critical", tag="auth")
        if "dkim=fail" in auth_results.lower():
            rs.add(25, "DKIM signature FAILED",
                   "Email integrity compromised", "high", tag="auth")

    def _check_attachments(self, attachments: list, rs: RiskScore):
        for att in attachments:
            name = att.get("name", "").lower()
            ext  = Path(name).suffix.lower()
            if ext in PHISH_IOC_DB["dangerous_attachment_ext"]:
                rs.add(45, f"Dangerous attachment: {att['name']}",
                       f"Extension: {ext}", "critical", tag="attachment")
            # Double extension
            parts = name.split(".")
            if len(parts) >= 3 and f".{parts[-1]}" in PHISH_IOC_DB["dangerous_attachment_ext"]:
                rs.add(50, f"Double-extension attachment: {att['name']}",
                       "Classic malware delivery trick", "critical", tag="attachment")
            # Very large attachment
            if att.get("size", 0) > 5_000_000:
                rs.add(8, f"Large attachment ({att['size']//1024//1024}MB)",
                       att["name"], "low", tag="attachment")

    def _check_body_content(self, body: str, rs: RiskScore):
        if not body:
            return
        body_lower = body.lower()
        social_eng = [
            r"your (account|card|subscription) (has been|will be) (suspended|terminated)",
            r"verify (your identity|your account|immediately)",
            r"click (here|below|the link) to (confirm|verify|secure)",
            r"if you did not (make|request|authorize) this",
        ]
        for pat in social_eng:
            if re.search(pat, body, re.I):
                rs.add(18, "Social engineering language in body",
                       re.search(pat, body, re.I).group(0)[:60],
                       "high", tag="content")
                break
