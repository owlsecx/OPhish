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

from .deps import List, ThreadPoolExecutor, as_completed, threading
from .config import _cfg
from .ui import C, color
from .url_analyzer import URLAnalyser

# ══════════════════════════════════════════════════════════════════════════════
#   BULK SCANNER (threaded)
# ══════════════════════════════════════════════════════════════════════════════

class DomainBulkScanner:
    """
    Threaded bulk scanner for lists of domains/URLs.
    Uses ThreadPoolExecutor for parallel scanning.
    """

    def __init__(self):
        self.url_analyser = URLAnalyser()
        self.threads = int(_cfg.get("general", "bulk_threads", fallback="10"))

    def scan_file(self, path: str, min_score: int = 25) -> List[dict]:
        entries = []
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        entries.append(line)
        except Exception as e:
            print(color(f"  [✘] Cannot read file: {e}", C.RED))
        return self.scan_list(entries, min_score)

    def scan_list(self, entries: List[str],
                  min_score: int = 0,
                  show_progress: bool = True) -> List[dict]:
        results: List[dict] = []
        total   = len(entries)
        done    = [0]
        lock    = threading.Lock()

        def _scan_one(entry: str) -> dict:
            r = self.url_analyser.analyse(entry)
            with lock:
                done[0] += 1
                if show_progress:
                    pct  = done[0] / max(total, 1) * 100
                    bar  = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
                    print(f"\r  {color(bar, C.GREEN_DIM)} "
                          f"{color(f'{done[0]}/{total}', C.DIM)} "
                          f"{color(entry[:35], C.WHITE):<40}",
                          end="", flush=True)
            return r

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(_scan_one, e): e for e in entries}
            for future in as_completed(futures):
                try:
                    r = future.result()
                    if r["risk_score"] >= min_score:
                        results.append(r)
                except Exception:
                    pass

        if show_progress:
            print()  # newline after progress bar

        return sorted(results, key=lambda x: x["risk_score"], reverse=True)
