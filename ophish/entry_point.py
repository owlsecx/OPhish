from .deps import List, Path, argparse, atexit, signal, sys, textwrap, threading
from .config import CONFIG_FILE, FEED_DIR, LOG_FILE, VERSION
from .export import export_phish_report
from .ioc import KNOWN_HOSTS, KNOWN_PAGES, TRUSTED_DOMAINS
from .menu import BANNER, _api_status, _dep_status, main_menu
from .modules import _bridge, _bulk_scanner, _email_analyser, _print_email_result, _print_sms_result, _print_url_result, _qr_analyser, _sms_analyser, _url_analyser
from .ui import C, cell, color
from .utils import registered_domain

# ══════════════════════════════════════════════════════════════════════════════
#   CLI ENTRY
# ══════════════════════════════════════════════════════════════════════════════

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OPhish",
        description=f"OPHISH v{VERSION} — Phishing & Smishing Detection Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""
        Examples:
          OPhish -u https://suspicious-paypal.xyz
          OPhish -f urls.txt --min-score 30 -o report.json
          OPhish -s sms_backup.json
          OPhish -e phishing.eml
          OPhish -q qr_code.png
          OPhish -r omobilescan_report.json
          cat domains.txt | OPhish --pipe
          OPhish --stats

        Exit status: 0 = nothing found, 1 = error, 3 = PHISHING or SUSPICIOUS found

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
                   help="Save results to file; its name decides: .html .json .csv .txt")
    p.add_argument("--min-score",       type=int, default=0,
                   metavar="N",
                   help="Minimum risk score to display (default: 0)")
    p.add_argument("--threads",         type=int, default=None,
                   metavar="N",
                   help="Bulk scan threads (default from config)")
    p.add_argument("--fast",            action="store_true",
                   help="Fast mode: structure heuristics only, no page or service is asked")
    p.add_argument("--pipe",            action="store_true",
                   help="Pipeline mode: read URLs from STDIN (one per line)")
    p.add_argument("--trust",           metavar="DOMAIN", action="append", default=[],
                   help="Treat a domain as trusted in this run (repeatable)")
    p.add_argument("--no-color",        action="store_true",
                   help="Disable colour output")
    p.add_argument("--stats",           action="store_true",
                   help="Show dependency and API key status")
    p.add_argument("--self-test",       action="store_true",
                   help="Run an offline self-test on sample URLs (no network)")
    p.add_argument("--version",         action="version",
                   version=f"OPHISH v{VERSION}")
    return p


def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def _print_result_summary(results: List[dict]):
    """Print a summary table for bulk results."""
    print(f"\n  {cell('SCORE', 20, C.DIM)}{cell('VERDICT', 14, C.DIM)}{color('URL', C.DIM)}")
    print(color("  " + "─" * 72, C.GREEN_DIM))
    for r in results:
        s = r.get("risk_score", 0)
        v = r.get("verdict", "?")
        u = r.get("input_url", "")[:55]
        clr = {"PHISHING": C.RED_BOLD, "SUSPICIOUS": C.RED,
               "QUESTIONABLE": C.AMBER, "CLEAN": C.GREEN}.get(v, C.WHITE)
        bar = "█" * int(s / 10) + "░" * (10 - int(s / 10))
        print(f"  {color(bar, clr)} {cell(f'{s:3}/100', 9, clr)}{cell(v, 14, clr)}{color(u, C.WHITE)}")


SELF_TEST = [
    ("http://paypa1-secure-login.verify-account.xyz/signin", True),
    ("http://192.168.0.1@evil-bank-update.ru/login",         True),
    ("https://www.google.com/",                              False),
    ("https://accounts.google.com/signin/v2/identifier",     False),
    ("https://en.wikipedia.org/wiki/Phishing",               False),
]


def self_test() -> int:
    """Offline: known tricks must be flagged, normal addresses must not."""
    print(color(f"  OPHISH v{VERSION} — offline self-test (structure heuristics only)\n", C.GREEN))
    wrong = 0
    for url, bad in SELF_TEST:
        r = _url_analyser.analyse(url, deep=False)
        ok = (r["risk_score"] >= 55) == bad and r["verdict"] != "ERROR"
        wrong += not ok
        print(f"  {'[✔]' if ok else '[✘]'} {r['risk_score']:>3}/100  {r['verdict']:<13} {url[:60]}")
    print(color(f"\n  Self-test complete: {len(SELF_TEST) - wrong}/{len(SELF_TEST)} as expected.",
                C.RED if wrong else C.GREEN))
    return 1 if wrong else 0


def run_cli(args) -> int:
    """Run the requested analyses and save them; returns the exit status."""
    deep, failed = not args.fast, False
    _email_analyser.deep = deep
    if args.threads:
        _bulk_scanner.threads = args.threads
    results: List[dict] = []

    if args.pipe or args.file:
        try:
            if args.pipe:
                urls = [line.strip() for line in sys.stdin if line.strip()
                        and not line.startswith("#")]
                results += _bulk_scanner.scan_list(urls, args.min_score, deep=deep)
            if args.file:
                results += _bulk_scanner.scan_file(args.file, args.min_score, deep)
        except OSError:
            failed = True
        _print_result_summary(results)

    if args.url:
        r = _url_analyser.analyse(args.url, deep=deep)
        results.append(r)
        _print_url_result(r)

    if args.sms:
        try:
            found = _sms_analyser.analyse_bulk(_sms_analyser.load_from_file(args.sms), args.min_score)
        except ValueError:
            found, failed = [], True
        results.extend(found)
        for r in found:
            _print_sms_result(r)

    if args.email:
        r = _email_analyser.analyse_file(args.email)
        if r.get("error"):
            print(color(f"  [✘] {args.email}: {r['error']}", C.RED), file=sys.stderr)
            failed = True
        else:
            results.append(r)
            _print_email_result(r)

    if args.qr:
        qr = _qr_analyser.analyse_image(args.qr, deep)
        if qr["error"]:
            print(color(f"  [✘] {args.qr}: {qr['error']}", C.RED), file=sys.stderr)
            failed = True
        for r in qr["analyses"]:
            results.append(r)
            if r["verdict"] == "TEXT":
                print(f"  {cell('QR text:', 22, C.CYAN)} {color(r['input_url'][:200], C.WHITE)}")
            else:
                _print_url_result(r)

    if args.report:
        report = _bridge.load_report(args.report)
        if "error" in report:
            print(color(f"  [✘] {args.report}: {report['error']}", C.RED), file=sys.stderr)
            failed = True
        else:
            found = _bridge.full_report_analysis(report, deep)["url_results"]
            results.extend(found)
            _print_result_summary(found)

    if args.output:
        mode = {".json": "J", ".txt": "T", ".html": "H", ".csv": "C"}[Path(args.output).suffix.lower()]
        failed = not export_phish_report(results, mode, args.output) or failed
    phish = [r for r in results if r.get("verdict") == "PHISHING"]
    if phish:
        print(color(f"\n  [!] {len(phish)} PHISHING item(s) detected!", C.RED_BOLD))
    if failed or any(r.get("verdict") == "ERROR" for r in results):
        return 1
    return 3 if any(r.get("verdict") in ("PHISHING", "SUSPICIOUS") for r in results) else 0


def main():
    single_interrupt()
    parser = build_arg_parser()
    args   = parser.parse_args()
    if args.threads is not None and not 1 <= args.threads <= 100:
        parser.error("--threads must be between 1 and 100")
    if args.output and Path(args.output).suffix.lower() not in (".json", ".txt", ".html", ".csv"):
        parser.error("--output needs a name ending in .html, .json, .csv or .txt")
    wanted = any((args.url, args.file, args.sms, args.email, args.qr, args.report, args.pipe))
    if args.output and not wanted:
        parser.error("nothing to save: no analysis was requested")
    TRUSTED_DOMAINS.update(registered_domain(d) for d in args.trust)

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
        print(color(f"  Feeds:  {FEED_DIR}  ({len(KNOWN_HOSTS)} hosts, {len(KNOWN_PAGES)} pages known)", C.DIM))
        print(color(f"  Log:    {LOG_FILE}", C.DIM))
        return

    try:
        if args.self_test:
            sys.exit(self_test())
        if wanted:
            sys.exit(run_cli(args))
        main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted.\n", C.AMBER))
        sys.exit(130)
    except EOFError:
        print()
