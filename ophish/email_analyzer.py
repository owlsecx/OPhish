from .deps import Path, Tuple, html, re
from .intel import _email_auth
from .ioc import PHISH_IOC_DB
from .risk import RiskScore
from .sms_analyzer import SMSAnalyser
from .url_analyzer import URLAnalyser
from .utils import registered_domain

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
        self.deep = True        # False: no page of a link is opened

    def analyse_file(self, path: str) -> dict:
        try:
            import email as email_lib
            from email import policy
            with open(path, "rb") as f:
                msg = email_lib.message_from_bytes(f.read(), policy=policy.default)
            return self.analyse_message(msg)
        except Exception as e:
            return {"error": str(e), "risk_score": 0, "verdict": "ERROR", "findings": []}

    def analyse_text(self, raw: str) -> dict:
        try:
            import email as email_lib
            from email import policy
            return self.analyse_message(email_lib.message_from_string(raw, policy=policy.default))
        except Exception as e:
            return {"error": str(e), "risk_score": 0, "verdict": "ERROR", "findings": []}

    def analyse_message(self, msg) -> dict:
        rs = RiskScore()

        headers = {
            "from":        str(msg.get("From", "")),
            "to":          str(msg.get("To", "")),
            "reply_to":    str(msg.get("Reply-To", "")),
            "return_path": str(msg.get("Return-Path", "")),
            "subject":     str(msg.get("Subject", "")),
            "date":        str(msg.get("Date", "")),
            "message_id":  str(msg.get("Message-ID", "")),
            "x_mailer":    str(msg.get("X-Mailer", "")),
            "received":    [str(h) for h in msg.get_all("Received") or []],
            "auth_results": " ".join(str(h) for h in msg.get_all("Authentication-Results") or []),
        }

        body_text, body_html, attachments = self._extract_parts(msg)

        self._check_headers(headers, rs)
        self._check_subject(headers["subject"], rs)
        self._check_auth_results(headers.get("auth_results", ""), rs)

        # SPF / DMARC via DNS
        from_domain = self._extract_domain(headers.get("from", ""))
        spf, dmarc = {}, {}
        if from_domain:
            spf   = _email_auth.check_spf(from_domain)
            dmarc = _email_auth.check_dmarc(from_domain)
            if not spf["checked"] or not dmarc["checked"]:
                rs.add(0, f"SPF / DMARC of {from_domain} not checked", "DNS gave no answer", "info", tag="auth")
            if spf["checked"] and not spf.get("found"):
                rs.add(18, f"No SPF record for {from_domain}",
                       "Spoofing risk", "high", tag="auth")
            elif spf["checked"] and not spf.get("pass"):
                rs.add(10, f"SPF record exists but no hard fail policy",
                       "", "medium", tag="auth")
            if dmarc["checked"] and not dmarc.get("found"):
                rs.add(20, f"No DMARC record for {from_domain}",
                       "Email spoofing not protected", "high", tag="auth")
            elif dmarc["checked"] and dmarc.get("policy") == "none":
                rs.add(8, "DMARC policy is 'none' — not enforced",
                       "", "medium", tag="auth")

        # URL extraction from body
        urls = []
        for text in [body_text, body_html]:
            if text:
                urls += self.sms_analyser._extract_urls(html.unescape(text) if text is body_html else text)
        urls = list(dict.fromkeys(urls))[:15]

        url_results = []
        for url in urls:
            r = self.url_analyser.analyse(url, deep=self.deep)
            url_results.append(r)
            if r["risk_score"] > 15:
                rs.add(min(r["risk_score"] // 2, 38),
                       f"Suspicious link: {url[:55]}",
                       r["verdict"], "high", tag="url")

        self._check_attachments(attachments, rs)
        self._check_body_content(body_text, rs)

        return {
            "kind":         "email",
            "input_url":    f"{headers['subject'] or '(no subject)'} — {headers['from']}",
            "spf":          spf,
            "dmarc":        dmarc,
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
            if part.is_multipart():
                continue
            payload = part.get_payload(decode=True)
            charset = part.get_content_charset() or "utf-8"
            try:
                "".encode(charset)
            except LookupError:
                charset = "utf-8"
            if ct == "text/plain" and "attachment" not in cd:
                body_text += (payload or b"").decode(charset, errors="replace")
            elif ct == "text/html" and "attachment" not in cd:
                body_html += (payload or b"").decode(charset, errors="replace")
            elif "attachment" in cd or part.get_filename():
                attachments.append({
                    "name": part.get_filename() or "unknown",
                    "type": ct,
                    "size": len(payload or b""),
                })
        return body_text, body_html, attachments

    @staticmethod
    def _extract_domain(addr: str) -> str:
        """Domain of the address itself, not of one shown in the display name."""
        shown = re.sub(r'"[^"]*"', "", addr)
        m = re.search(r"<[^<>@\s]*@([\w.\-]+)>", shown) or re.search(r"@([\w.\-]+)", shown)
        return m.group(1).lower().rstrip(".") if m else ""

    def _check_headers(self, headers: dict, rs: RiskScore):
        from_addr    = headers.get("from", "")
        reply_to     = headers.get("reply_to", "")
        return_path  = headers.get("return_path", "")

        from_domain  = self._extract_domain(from_addr)
        reply_domain = self._extract_domain(reply_to)
        rp_domain    = self._extract_domain(return_path)

        if reply_to and from_domain and reply_domain \
                and registered_domain(from_domain) != registered_domain(reply_domain):
            rs.add(40, "Reply-To domain differs from From domain",
                   f"From: {from_domain} | Reply-To: {reply_domain}",
                   "critical", tag="header")

        if rp_domain and from_domain and registered_domain(rp_domain) != registered_domain(from_domain):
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
            if len(parts) >= 3 and f".{parts[-1]}" in PHISH_IOC_DB["dangerous_attachment_ext"] \
                    and parts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip", "html", "csv", "mp4"):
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
