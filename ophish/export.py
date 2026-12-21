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

from .deps import List, datetime, json
from .config import VERSION
from .ui import C, color

# ══════════════════════════════════════════════════════════════════════════════
#   REPORT EXPORT
# ══════════════════════════════════════════════════════════════════════════════

def export_phish_report(results: List[dict], mode: str = "J",
                        output_path: str = None):
    """Export results to JSON, TXT, or HTML."""
    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = output_path or f"ophish_report_{ts}"

    def _clean(r: dict) -> dict:
        return {k: v for k, v in r.items() if k != "_rs"}

    if mode == "J":
        path = base if base.endswith(".json") else base + ".json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump([_clean(r) for r in results], f,
                      indent=2, ensure_ascii=False, default=str)
        print(color(f"  [✔] JSON report saved: {path}", C.GREEN_BOLD))

    elif mode == "T":
        path = base if base.endswith(".txt") else base + ".txt"
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"OPHISH Report — OPHISH v{VERSION} — {ts}\n")
            f.write("=" * 74 + "\n\n")
            for r in results:
                f.write(f"URL    : {r.get('input_url','?')}\n")
                f.write(f"Score  : {r.get('risk_score',0)}/100\n")
                f.write(f"Verdict: {r.get('verdict','?')}\n")
                for finding in r.get("findings", []):
                    if finding["points"] > 0:
                        f.write(f"  +{finding['points']:3}  {finding['label']}"
                                f"  {finding.get('detail','')}\n")
                f.write("\n" + "-" * 60 + "\n\n")
        print(color(f"  [✔] Text report saved: {path}", C.GREEN_BOLD))

    elif mode == "H":
        path = base if base.endswith(".html") else base + ".html"
        _export_html(results, path, ts)
        print(color(f"  [✔] HTML report saved: {path}", C.GREEN_BOLD))


def _export_html(results: List[dict], path: str, ts: str):
    verdict_style = {
        "PHISHING":     "background:#c0392b;color:#fff",
        "SUSPICIOUS":   "background:#e74c3c;color:#fff",
        "QUESTIONABLE": "background:#f39c12;color:#fff",
        "CLEAN":        "background:#27ae60;color:#fff",
    }
    rows = ""
    for r in results:
        v    = r.get("verdict", "UNKNOWN")
        s    = r.get("risk_score", 0)
        url  = r.get("input_url", "?")[:80]
        style = verdict_style.get(v, "")
        rows += (f"<tr><td>{url}</td>"
                 f"<td style='{style};padding:4px 8px;border-radius:4px;"
                 f"text-align:center'>{v}</td>"
                 f"<td style='text-align:center'>{s}/100</td></tr>\n")

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>OPHISH Report {ts}</title>
<style>
  body{{font-family:monospace;background:#0d1117;color:#c9d1d9;padding:20px}}
  h1{{color:#39d353}}
  table{{width:100%;border-collapse:collapse;margin-top:20px}}
  th{{background:#161b22;color:#58a6ff;padding:8px;text-align:left}}
  td{{padding:8px;border-bottom:1px solid #21262d}}
  tr:hover td{{background:#161b22}}
</style></head><body>
<h1>🦉 OPHISH Report — v{VERSION}</h1>
<p style="color:#8b949e">Generated: {ts} · Total: {len(results)} results</p>
<table>
<tr><th>URL</th><th>Verdict</th><th>Score</th></tr>
{rows}
</table></body></html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
