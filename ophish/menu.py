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

from .deps import os, sys, time
from .config import CONFIG_FILE, PIL_mod, VERSION, _cfg, bs4_mod, dns_mod, pyzbar_mod, requests_mod, tld_mod, whois_mod
from .modules import _print_help, _prompt_export, _session_results, module_bulk_scan, module_config, module_email_scan, module_ioc_manager, module_omobilescan_bridge, module_qr_scan, module_sms_scan, module_url_scan
from .ui import C, color, pause

# ══════════════════════════════════════════════════════════════════════════════
#   BANNER & MAIN MENU
# ══════════════════════════════════════════════════════════════════════════════

BANNER = color(r"""
  ██████╗ ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗
 ██╔═══██╗██╔══██╗██║  ██║██║██╔════╝██║  ██║
 ██║   ██║██████╔╝███████║██║███████╗███████║
 ██║   ██║██╔═══╝ ██╔══██║██║╚════██║██╔══██║
 ╚██████╔╝██║     ██║  ██║██║███████║██║  ██║
  ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝
""", C.GREEN_BOLD) + color(
    f"  Phishing & Smishing Detection Engine  v{VERSION}\n"
    f"  owlsec.org  ·  part of the O-toolkit\n",
    C.GREEN_DIM
)


def _dep_status() -> str:
    deps = {
        "requests":  requests_mod is not None,
        "dnspython": dns_mod is not None,
        "whois":     whois_mod is not None,
        "bs4":       bs4_mod is not None,
        "tldextract":tld_mod is not None,
        "Pillow":    PIL_mod is not None,
        "pyzbar":    pyzbar_mod is not None,
    }
    ok  = [color(k, C.GREEN_BOLD) for k, v in deps.items() if v]
    bad = [color(k, C.DIM) for k, v in deps.items() if not v]
    return "  " + "  ".join(ok + bad)


def _api_status() -> str:
    keys = {
        "VT":    bool(_cfg.get("api", "virustotal_key",   fallback="").strip()),
        "GSB":   bool(_cfg.get("api", "safebrowsing_key", fallback="").strip()),
        "Abuse": bool(_cfg.get("api", "abuseipdb_key",    fallback="").strip()),
        "URLScan":bool(_cfg.get("api","urlscan_key",       fallback="").strip()),
    }
    parts = []
    for k, v in keys.items():
        parts.append(color(f"[{k}✔]", C.GREEN_BOLD) if v
                     else color(f"[{k}]", C.DIM))
    return "  APIs: " + " ".join(parts)


def main_menu():
    while True:
        os.system("clear" if os.name != "nt" else "cls")
        print(BANNER)
        print(color("  " + "─" * 74, C.GREEN_DIM))
        print(_dep_status())
        print(_api_status())
        print(color("  " + "─" * 74, C.GREEN_DIM))
        print()

        modules = [
            ("1", "URL Analyser     ", "Deep 30+ check phishing detection for any URL",    C.GREEN),
            ("2", "SMS / Smishing   ", "Analyse SMS messages for smishing (19 patterns)",   C.GREEN),
            ("3", "Email Phishing   ", "Analyse .eml — SPF/DMARC/DKIM aware",              C.AMBER),
            ("4", "QR Code (QRish)  ", "Decode QR codes and analyse URLs",                 C.CYAN),
            ("5", "Bulk Scanner     ", "Threaded scan of hundreds of URLs from file",       C.MAGENTA),
            ("6", "OMOBILESCAN Link ", "Full analysis of OMOBILESCAN reports",              C.CYAN),
            ("7", "IOC Manager      ", "Manage custom phishing domain blacklist",            C.GREEN_DIM),
            ("8", "Configuration    ", "View/edit settings and API keys",                   C.DIM),
        ]

        for key, label, desc, clr in modules:
            print(f"  {color(f'[{key}]', clr + C.BOLD)}"
                  f"  {color(label, C.WHITE)}"
                  f"  {color(desc, C.DIM)}")

        print()
        print(f"  {color('[H]', C.DIM)}  Help      "
              f"  {color('[E]', C.DIM)}  Export Session      "
              f"  {color('[Q]', C.DIM)}  Quit")
        print(color("  " + "─" * 74, C.GREEN_DIM))
        print(color(f"  Session findings: {len(_session_results)}"
                    f"  |  Config: {CONFIG_FILE}", C.DIM))
        print()

        try:
            choice = input(color("  [»] Select option: ", C.GREEN_BOLD)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] OPHISH v{VERSION} — Goodbye. Stay safe.\n",
                        C.GREEN_DIM))
            sys.exit(0)

        dispatch = {
            "1": module_url_scan,
            "2": module_sms_scan,
            "3": module_email_scan,
            "4": module_qr_scan,
            "5": module_bulk_scan,
            "6": module_omobilescan_bridge,
            "7": module_ioc_manager,
            "8": module_config,
        }

        if choice in dispatch:
            dispatch[choice]()
            pause()
        elif choice == "H":
            _print_help()
            pause()
        elif choice == "E":
            if _session_results:
                _prompt_export(_session_results)
            else:
                print(color("  [i] No results in session yet.", C.DIM))
            pause()
        elif choice == "Q":
            print(color(f"\n  [✔] OPHISH v{VERSION} — Goodbye. Stay safe.\n",
                        C.GREEN_DIM))
            sys.exit(0)
        else:
            print(color("  [✘] Invalid option.", C.RED))
            time.sleep(0.6)
