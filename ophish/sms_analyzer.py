from .deps import ET, List, Path, Tuple, csv, json, re, sys, unicodedata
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
            r"(?<![/.@\w-])(?:[a-zA-Z0-9\-]+\.)+(?:tk|ml|ga|cf|gq|xyz|top|click|live|online|site|icu|info|com|net|org)\b(?:/[^\s<>\"']*)?",
        ]
        urls = []
        for p in patterns:
            urls.extend(re.findall(p, text, re.I))
        clean, seen = [], set()
        for url in urls:
            url = url.rstrip(".,;:!?)]}'\"")
            key = re.sub(r"^https?://", "", url.lower())
            if key not in seen:
                seen.add(key)
                clean.append(url)
        return clean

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
            print(color(f"  [✘] Failed to load {path}: {e}", C.RED), file=sys.stderr)
            raise ValueError(f"{path}: {e}") from None
        return msgs

    def _load_json(self, path: str) -> List[dict]:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
        if isinstance(data, dict) and "sms" in data:
            return [{"text": str(m.get("body") or ""), "sender": str(m.get("address") or "")}
                    for m in data["sms"]]
        if isinstance(data, list):
            return [{"text": str(m.get("body", m.get("text", "")) or ""),
                     "sender": str(m.get("address", m.get("sender", "")) or "")}
                    for m in data if isinstance(m, dict)]
        raise ValueError("no list of messages in this JSON file")

    def _load_csv(self, path: str) -> List[dict]:
        msgs = []
        with open(path, encoding="utf-8-sig", newline="") as f:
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
        with open(path, encoding="utf-8-sig") as f:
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
