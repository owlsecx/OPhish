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

from .deps import ET, List, Path, Tuple, csv, json, re, unicodedata
from .ioc import PHISH_IOC_DB
from .risk import RiskScore
from .ui import C, color
from .url_analyzer import URLAnalyser

# ══════════════════════════════════════════════════════════════════════════════
#   SMS / SMISHING ANALYSER
# ══════════════════════════════════════════════════════════════════════════════

class SMSAnalyser:
    """
    Analyses SMS messages for smishing indicators.
    Accepts: raw text, CSV, JSON, XML (Android SMS Backup & Restore),
             OMOBILESCAN backup JSON.
    """

    def __init__(self):
        self.url_analyser = URLAnalyser()

    def analyse_text(self, text: str, sender: str = "unknown",
                     deep: bool = True) -> dict:
        rs = RiskScore()
        text_lower = text.lower()

        # ── Smishing pattern matching ────────────────────────────────
        matched_patterns = []
        for pattern in PHISH_IOC_DB["smishing_patterns"]:
            m = re.search(pattern, text, re.I)
            if m:
                matched_patterns.append(m.group(0)[:60])
                rs.add(28, f"Smishing pattern matched",
                       m.group(0)[:60], "high", tag="smishing")

        # ── Urgency language ─────────────────────────────────────────
        urgency = re.findall(
            r"\b(urgent|immediately|expire|suspend|verify|confirm|"
            r"limited time|act now|respond within|within \d+ hours?|"
            r"last chance|final warning|account will be)\b",
            text, re.I
        )
        if urgency:
            pts = min(15 * len(urgency), 45)
            rs.add(pts, f"Urgency language ({len(urgency)} triggers)",
                   ", ".join(set(urgency[:4])), "medium", tag="urgency")

        # ── Reward / prize language ─────────────────────────────────
        if re.search(r"\b(won|winner|prize|reward|congratulations|"
                     r"selected|lucky|claim|you've been chosen)\b",
                     text, re.I):
            rs.add(28, "Reward / prize language", "", "high", tag="smishing")

        # ── Financial amount pattern ─────────────────────────────────
        if re.search(r"\$\d{2,}|\£\d{2,}|€\d{2,}|\d+ (pounds?|dollars?|euros?)",
                     text, re.I):
            rs.add(10, "Specific financial amount mentioned",
                   "", "medium", tag="smishing")

        # ── Suspicious sender ────────────────────────────────────────
        sender_score, sender_note = self._score_sender(sender)
        if sender_score > 0:
            rs.add(sender_score, f"Sender anomaly: {sender_note}",
                   sender, "medium", tag="sender")

        # ── URL extraction & analysis ────────────────────────────────
        urls = self._extract_urls(text)
        url_results = []
        for url in urls[:5]:
            if deep:
                ur = self.url_analyser.analyse(url, deep=False)
            else:
                ur = {"input_url": url, "risk_score": 0, "verdict": "UNKNOWN",
                      "findings": []}
            url_results.append(ur)
            url_score = min(ur["risk_score"], 45)
            if url_score > 10:
                rs.add(url_score, f"Suspicious URL in SMS",
                       url[:50], "high", tag="url")

        # ── Encoding tricks ─────────────────────────────────────────
        if re.search(r"[^\x00-\x7F]", text):
            # Unicode characters that aren't common punctuation
            suspicious_uc = [c for c in text
                             if ord(c) > 127 and not unicodedata.category(c).startswith("P")]
            if len(suspicious_uc) > 3:
                rs.add(12, "Non-ASCII characters in SMS",
                       "May be used to evade filters", "medium", tag="encoding")

        return {
            "text":            text,
            "sender":          sender,
            "urls_found":      urls,
            "url_analyses":    url_results,
            "matched_patterns":matched_patterns,
            "risk_score":      rs.score,
            "verdict":         rs.verdict,
            "findings":        rs.findings,
            "_rs":             rs,
        }

    def _extract_urls(self, text: str) -> List[str]:
        patterns = [
            r"https?://[^\s<>\"']+",
            r"www\.[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}[^\s<>\"']*",
            r"[a-zA-Z0-9\-]+\.(tk|ml|ga|cf|gq|xyz|top|click|live|online)[^\s]*",
        ]
        urls = []
        for p in patterns:
            urls.extend(re.findall(p, text, re.I))
        seen = set()
        return [u for u in urls if not (u in seen or seen.add(u))]

    def _score_sender(self, sender: str) -> Tuple[int, str]:
        if not sender or sender == "unknown":
            return 0, "unknown"
        if re.match(r"^[A-Za-z]{5,11}$", sender):
            return 8, "alphanumeric sender ID (common in smishing)"
        if re.match(r"^\d{4,6}$", sender):
            return 5, "short code sender"
        if sender.startswith("+") and len(sender) > 15:
            return 5, "long international number"
        return 0, "normal phone number"

    def load_from_file(self, path: str) -> List[dict]:
        ext  = Path(path).suffix.lower()
        msgs: List[dict] = []
        try:
            if ext == ".json":
                msgs = self._load_json(path)
            elif ext == ".csv":
                msgs = self._load_csv(path)
            elif ext == ".xml":
                msgs = self._load_xml(path)
            else:
                msgs = self._load_txt(path)
        except Exception as e:
            print(color(f"  [✘] Failed to load {path}: {e}", C.RED))
        return msgs

    def _load_json(self, path: str) -> List[dict]:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and "sms" in data:
            return [{"text": m.get("body", ""), "sender": m.get("address", "")}
                    for m in data["sms"]]
        if isinstance(data, list):
            return [{"text": m.get("body", m.get("text", "")),
                     "sender": m.get("address", m.get("sender", ""))}
                    for m in data]
        return []

    def _load_csv(self, path: str) -> List[dict]:
        msgs = []
        with open(path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                body = row.get("body") or row.get("text") or row.get("message", "")
                addr = row.get("address") or row.get("sender", "")
                if body:
                    msgs.append({"text": body, "sender": addr})
        return msgs

    def _load_xml(self, path: str) -> List[dict]:
        msgs = []
        tree = ET.parse(path)
        for sms in tree.findall(".//sms"):
            msgs.append({"text": sms.get("body", ""), "sender": sms.get("address", "")})
        return msgs

    def _load_txt(self, path: str) -> List[dict]:
        msgs = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    msgs.append({"text": line, "sender": "unknown"})
        return msgs

    def analyse_bulk(self, messages: List[dict],
                     min_score: int = 20) -> List[dict]:
        results = [
            self.analyse_text(m.get("text", ""), m.get("sender", "unknown"))
            for m in messages
        ]
        return sorted(
            [r for r in results if r["risk_score"] >= min_score],
            key=lambda x: x["risk_score"], reverse=True
        )
