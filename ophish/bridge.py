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
                data = json.load(f)
            return data if isinstance(data, dict) else {"error": "not a report"}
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

    def full_report_analysis(self, report: dict, deep: bool = True) -> dict:
        """Run complete OPHISH analysis on all data in OMOBILESCAN report."""
        urls   = self.extract_urls_from_report(report)
        url_results = self.bulk_scanner.scan_list(urls, min_score=0,
                                                  show_progress=True, deep=deep)
        return {
            "total_urls":      len(urls),
            "url_results":     url_results,
            "high_risk_count": sum(1 for r in url_results
                                   if r["risk_score"] >= 55),
            "phishing_count":  sum(1 for r in url_results
                                   if r["verdict"] == "PHISHING"),
        }
