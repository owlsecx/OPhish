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

from .deps import List, Path, argparse, sys, textwrap
from .config import CONFIG_FILE, FEED_DIR, LOG_FILE, VERSION
from .export import export_phish_report
from .menu import BANNER, _api_status, _dep_status, main_menu
from .modules import _bridge, _bulk_scanner, _email_analyser, _print_email_result, _print_sms_result, _print_url_result, _qr_analyser, _sms_analyser, _url_analyser
from .ui import C, color

# ══════════════════════════════════════════════════════════════════════════════
#   CLI ENTRY
# ══════════════════════════════════════════════════════════════════════════════

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ophish",
        description=f"OPHISH v{VERSION} — Phishing & Smishing Detection Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""
        Examples:
          ophish -u https://suspicious-paypal.xyz
          ophish -f urls.txt --min-score 30 -o report.json
          ophish -s sms_backup.json
          ophish -e phishing.eml
          ophish -q qr_code.png
          ophish -r omobilescan_report.json
          cat domains.txt | ophish --pipe
          ophish --stats

        Config: {CONFIG_FILE}
        Feeds:  {FEED_DIR}/*.txt
        """)
    )
    p.add_argument("-u", "--url",       metavar="URL",
                   help="Analyse a single URL")
    p.add_argument("-f", "--file",      metavar="FILE",
                   help="Bulk scan: file with one URL per line")
    p.add_argument("-s", "--sms",       metavar="FILE",
                   help="Analyse SMS messages from file")
    p.add_argument("-e", "--email",     metavar="FILE",
                   help="Analyse .eml email file")
    p.add_argument("-q", "--qr",        metavar="IMAGE",
                   help="Analyse QR code image")
    p.add_argument("-r", "--report",    metavar="FILE",
                   help="Load OMOBILESCAN JSON report")
    p.add_argument("-o", "--output",    metavar="FILE",
                   help="Save results to file (auto-detects json/txt/html by extension)")
    p.add_argument("--min-score",       type=int, default=0,
                   metavar="N",
                   help="Minimum risk score to display (default: 0)")
    p.add_argument("--threads",         type=int, default=None,
                   metavar="N",
                   help="Bulk scan threads (default from config)")
    p.add_argument("--fast",            action="store_true",
                   help="Fast mode: structure heuristics only, skip network checks")
    p.add_argument("--pipe",            action="store_true",
                   help="Pipeline mode: read URLs from STDIN (one per line)")
    p.add_argument("--no-color",        action="store_true",
                   help="Disable colour output")
    p.add_argument("--stats",           action="store_true",
                   help="Show dependency and API key status")
    p.add_argument("--self-test",       action="store_true",
                   help="Run an offline self-test on sample URLs (no network)")
    p.add_argument("--version",         action="version",
                   version=f"OPHISH v{VERSION}")
    return p


def _print_result_summary(results: List[dict]):
    """Print a summary table for bulk results."""
    print(f"\n  {color('SCORE', C.DIM):<12} {color('VERDICT', C.DIM):<18} "
          f"{color('URL', C.DIM)}")
    print(color("  " + "─" * 72, C.GREEN_DIM))
    for r in results:
        s = r.get("risk_score", 0)
        v = r.get("verdict", "?")
        u = r.get("input_url", "")[:55]
        clr = {"PHISHING": C.RED_BOLD, "SUSPICIOUS": C.RED,
               "QUESTIONABLE": C.AMBER, "CLEAN": C.GREEN}.get(v, C.WHITE)
        bar = "█" * int(s / 10) + "░" * (10 - int(s / 10))
        print(f"  {color(bar, clr):<12} {color(f'{s:3}/100', clr):<10} "
              f"{color(v, clr):<18} {color(u, C.WHITE)}")


def main():
    parser = build_arg_parser()
    args   = parser.parse_args()

    # No-color override
    if args.no_color or not sys.stdout.isatty():
        for attr in vars(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    if args.stats:
        print(BANNER)
        print(_dep_status())
        print(_api_status())
        print(color(f"\n  Config: {CONFIG_FILE}", C.DIM))
        print(color(f"  Feeds:  {FEED_DIR}", C.DIM))
        print(color(f"  Log:    {LOG_FILE}", C.DIM))
        return

    if args.self_test:
        print(color(f"  OPHISH v{VERSION} \u2014 offline self-test (structure heuristics only)\n", C.GREEN))
        samples = [
            "http://paypa1-secure-login.verify-account.xyz/signin",
            "https://www.google.com/",
            "http://192.168.0.1@evil-bank-update.ru/login",
        ]
        ok_count = 0
        for u in samples:
            try:
                r = _url_analyser.analyse(u, deep=False)
                print(f"  {r.get('risk_score', 0):>3}/100  {r.get('verdict','?'):<13} {u[:60]}")
                ok_count += 1
            except Exception as e:
                print(f"    [X] {u[:50]} -> {e}")
        print(color(f"\n  Self-test complete: {ok_count}/{len(samples)} URLs analysed OK.", C.GREEN))
        return

    # Thread override
    if args.threads:
        _bulk_scanner.threads = args.threads

    deep = not args.fast

    # ── CLI mode ────────────────────────────────────────────────────────────
    if any([args.url, args.file, args.sms, args.email,
            args.qr, args.report, args.pipe]):
        results: List[dict] = []

        if args.pipe:
            urls = [line.strip() for line in sys.stdin if line.strip()
                    and not line.startswith("#")]
            results = _bulk_scanner.scan_list(urls, args.min_score)
            _print_result_summary(results)

        if args.url:
            r = _url_analyser.analyse(args.url, deep=deep)
            results.append(r)
            _print_url_result(r)

        if args.file:
            results = _bulk_scanner.scan_file(args.file, args.min_score)
            _print_result_summary(results)

        if args.sms:
            msgs = _sms_analyser.load_from_file(args.sms)
            sms_results = _sms_analyser.analyse_bulk(msgs, args.min_score)
            results.extend(sms_results)
            for r in sms_results:
                _print_sms_result(r)

        if args.email:
            r = _email_analyser.analyse_file(args.email)
            results.append(r)
            _print_email_result(r)

        if args.qr:
            r = _qr_analyser.analyse_image(args.qr)
            for a in r.get("analyses", []):
                results.append(a)
                _print_url_result(a)

        if args.report:
            report = _bridge.load_report(args.report)
            if "error" not in report:
                analysis = _bridge.full_report_analysis(report)
                results.extend(analysis["url_results"])
                _print_result_summary(analysis["url_results"])

        # ── Output ──────────────────────────────────────────────────────────
        if args.output and results:
            ext = Path(args.output).suffix.lower()
            mode_map = {".json": "J", ".txt": "T", ".html": "H"}
            mode = mode_map.get(ext, "J")
            export_phish_report(results, mode, args.output)
        elif results:
            # Auto-save if results contain phishing
            phish = [r for r in results if r.get("verdict") == "PHISHING"]
            if phish:
                print(color(f"\n  [!] {len(phish)} PHISHING URL(s) detected!", C.RED_BOLD))
        return

    # ── Interactive TUI mode ────────────────────────────────────────────────
    try:
        main_menu()
    except EOFError:
        print(color(f"\n\n  [✔] OPHISH v{VERSION} — Goodbye. Stay safe.\n",
                    C.GREEN_DIM))
        sys.exit(0)
