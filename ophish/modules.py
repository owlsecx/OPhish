from .deps import List, Path, json, os, re
from .bridge import OMobilescanBridge
from .bulk import DomainBulkScanner
from .config import CONFIG_FILE, FEED_DIR, IOC_FILE, LOG_FILE, VERSION, _cfg
from .email_analyzer import EmailAnalyser
from .export import export_phish_report
from .ioc import PHISH_IOC_DB, TRUSTED_DOMAINS, add_known_bad, read_custom_ioc
from .qr_analyzer import QRAnalyser
from .sms_analyzer import SMSAnalyser
from .ui import C, cell, color, print_header, section, with_spinner
from .url_analyzer import URLAnalyser
from .utils import registered_domain

# ══════════════════════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES
# ══════════════════════════════════════════════════════════════════════════════

_url_analyser    = URLAnalyser()
_sms_analyser    = SMSAnalyser()
_email_analyser  = EmailAnalyser()
_qr_analyser     = QRAnalyser()
_bulk_scanner    = DomainBulkScanner()
_bridge          = OMobilescanBridge()
_session_results: List[dict] = []


def _print_url_result(result: dict):
    rs = result.get("_rs")
    section(f"Results for: {result.get('normalised_url','?')[:60]}")

    parsed = result.get("parsed", {})
    if parsed.get("host"):
        print(f"  {cell('Host:', 22, C.CYAN)} {color(parsed['host'], C.WHITE)}")
    if parsed.get("scheme"):
        clr = C.GREEN if parsed["scheme"] == "https" else C.AMBER
        print(f"  {cell('Scheme:', 22, C.CYAN)} {color(parsed['scheme'], clr)}")

    # Entropy
    ent = result.get("entropy", 0)
    if ent:
        ent_clr = C.RED if ent > 4.5 else (C.AMBER if ent > 3.8 else C.GREEN)
        print(f"  {cell('URL Entropy:', 22, C.CYAN)} {color(f'{ent:.2f}', ent_clr)}")

    # WHOIS
    whois = result.get("whois", {})
    if whois.get("age_days") is not None:
        age_clr = C.RED if whois["age_days"] < 30 else C.GREEN
        print(f"  {cell('Domain Age:', 22, C.CYAN)} "
              f"{color(str(whois['age_days']) + ' days', age_clr)}")
    if whois.get("registrar"):
        print(f"  {cell('Registrar:', 22, C.CYAN)} "
              f"{color(whois['registrar'][:45], C.DIM)}")
    if whois.get("privacy"):
        print(f"  {cell('WHOIS Privacy:', 22, C.CYAN)} "
              f"{color('Yes — registrant hidden', C.AMBER)}")

    # SSL
    ssl_i = result.get("ssl", {})
    if ssl_i.get("has_ssl"):
        ssl_str = color("✔ Valid", C.GREEN) if ssl_i.get("valid") \
                  else color("✘ Invalid", C.RED)
        print(f"  {cell('SSL:', 22, C.CYAN)} {ssl_str}")
        if ssl_i.get("days_left") is not None:
            dl  = ssl_i["days_left"]
            clr = C.RED if dl < 0 else (C.AMBER if dl < 7 else C.WHITE)
            print(f"  {cell('SSL Expiry:', 22, C.CYAN)} "
                  f"{color(str(dl) + ' days', clr)}")

    # DNS
    dns = result.get("dns", {})
    if dns.get("ips"):
        print(f"  {cell('Resolves to:', 22, C.CYAN)} "
              f"{color(', '.join(dns['ips'][:3]), C.WHITE)}")

    # CT Log
    ct = result.get("ct_log", {})
    if ct.get("available"):
        print(f"  {cell('CT Log entries:', 22, C.CYAN)} "
              f"{color(str(ct['cert_count']), C.WHITE)}")

    # Redirects
    chain = result.get("redirects", [])
    if len(chain) > 1:
        print(f"  {cell('Redirects:', 22, C.CYAN)} "
              f"{color(str(len(chain)-1) + ' hops', C.AMBER)}")
        for hop in chain:
            print(f"    {color('→', C.DIM)} {color(hop[:70], C.WHITE)}")

    # HTML
    html = result.get("html_analysis", {})
    if html.get("title"):
        print(f"  {cell('Page title:', 22, C.CYAN)} "
              f"{color(html['title'][:55], C.WHITE)}")
    if html.get("password_fields"):
        print(f"  {cell('Password fields:', 22, C.CYAN)} "
              f"{color(str(html['password_fields']), C.RED + C.BOLD)}")

    # VT / GSB
    vt = result.get("vt", {})
    if vt.get("available"):
        mal = vt.get("malicious", 0)
        eng = vt.get("engines", 0)
        clr = C.RED_BOLD if mal > 0 else C.GREEN
        print(f"  {cell('VirusTotal:', 22, C.CYAN)} "
              f"{color(f'{mal}/{eng} malicious', clr)}")
    gsb = result.get("gsb", {})
    if gsb.get("available") and gsb.get("threats"):
        print(f"  {cell('Google SB:', 22, C.CYAN)} "
              f"{color('⛔ ' + ', '.join(gsb['threats']), C.RED_BOLD)}")

    if rs and result.get("verdict") != "ERROR":
        rs.print_report()
    else:
        score   = result.get("risk_score", 0)
        verdict = result.get("verdict", "?")
        print(f"\n  {color('Risk Score:', C.CYAN)} {score}/100 — {verdict}")

    if result.get("error"):
        print(color(f"\n  [!] Analysis note: {result['error'][:80]}", C.AMBER))


def _print_sms_result(result: dict):
    rs  = result.get("_rs")
    txt = result.get("text", "")[:100]
    print(f"\n  {color('Message:', C.CYAN)} {color(txt + ('...' if len(result.get('text',''))>100 else ''), C.DIM)}")
    print(f"  {cell('Sender:', 22, C.CYAN)} {color(result.get('sender','?'), C.WHITE)}")
    urls = result.get("urls_found", [])
    if urls:
        print(f"  {color('URLs found:', C.CYAN)}")
        for u in urls:
            print(f"    {color('→', C.DIM)} {color(u[:70], C.AMBER)}")
    matched = result.get("matched_patterns", [])
    if matched:
        print(f"  {color('Matched patterns:', C.CYAN)}")
        for p in matched[:3]:
            print(f"    {color('→', C.DIM)} {color(p, C.RED)}")
    if rs:
        rs.print_report()


def _print_email_result(result: dict):
    rs   = result.get("_rs")
    hdrs = result.get("headers", {})
    section("Email Phishing Analysis")
    for k, v in [("Subject",  hdrs.get("subject", "")),
                 ("From",     hdrs.get("from", "")),
                 ("Reply-To", hdrs.get("reply_to", "")),
                 ("Date",     hdrs.get("date", ""))]:
        if v:
            print(f"  {cell(k+':', 22, C.CYAN)} {color(str(v)[:65], C.WHITE)}")

    # Domain auth
    fd = result.get("from_domain", "")
    if fd:
        print(f"  {cell('From Domain:', 22, C.CYAN)} {color(fd, C.WHITE)}")

    atts = result.get("attachments", [])
    if atts:
        print(color(f"\n  [!] {len(atts)} attachment(s):", C.AMBER + C.BOLD))
        for a in atts:
            ext = Path(a["name"]).suffix.lower()
            clr = C.RED if ext in PHISH_IOC_DB["dangerous_attachment_ext"] else C.WHITE
            print(f"    {color('→', C.DIM)} {color(a['name'], clr)}"
                  f"  {color(str(a['size'])+'B', C.DIM)}")

    for name in ("spf", "dmarc"):
        rec = result.get(name) or {}
        if rec:
            text = "not checked" if not rec["checked"] else rec["record"] or "missing"
            print(f"  {cell(name.upper() + ':', 22, C.CYAN)} {color(text[:70], C.WHITE)}")

    links = result.get("url_analyses", [])
    if links:
        print(color(f"\n  [i] {len(links)} link(s) found", C.CYAN))
        for r in links:
            clr = {"PHISHING": C.RED_BOLD, "SUSPICIOUS": C.RED, "QUESTIONABLE": C.AMBER}.get(r["verdict"], C.GREEN)
            line = f"{r['risk_score']:>3}/100  {r['verdict']:<13}"
            print(f"    {color(line, clr)} {color(r['input_url'][:70], C.WHITE)}")

    if rs:
        rs.print_report()


def _prompt_export(results: list):
    if not results:
        return
    print()
    choice = input(color(
        "  [?] Export report? [J]SON / [T]XT / [H]TML / [C]SV / [N]o: ", C.AMBER
    )).strip().upper()
    if choice in ("J", "T", "H", "C"):
        export_phish_report(results, choice)


def module_url_scan():
    print_header("URL Analyser — Deep Phishing Detection")
    section("Enter URL(s) to analyse")
    print(color("  [i] Enter one URL per line. Empty line to start scan.", C.DIM))
    print(color("  [i] Accepts: full URLs, domains, IP addresses.\n", C.DIM))

    urls = []
    while True:
        raw = input(color("  [»] URL: ", C.CYAN)).strip()
        if not raw:
            break
        urls.append(raw)

    if not urls:
        print(color("  [i] No URLs entered.", C.DIM))
        return

    deep_mode_raw = input(color(
        "  [?] Run deep network checks? [Y/n]: ", C.AMBER)).strip().lower()
    deep = deep_mode_raw != "n"

    for url in urls:
        print(color(f"\n  [*] Analysing: {url[:65]}...", C.DIM))
        result = with_spinner(
            f"Analysing {url[:40]}...",
            _url_analyser.analyse, url, deep
        )
        _session_results.append(result)
        _print_url_result(result)

    _prompt_export([r for r in _session_results[-len(urls):]])


def module_sms_scan():
    print_header("SMS / Smishing Analyser")
    print(f"  {color('[1]', C.GREEN)} Paste SMS text manually")
    print(f"  {color('[2]', C.GREEN)} Load from file (CSV / JSON / TXT / XML)")
    print(f"  {color('[3]', C.CYAN)} Load from OMOBILESCAN backup")
    print()
    choice = input(color("  [»] Select: ", C.CYAN)).strip()

    if choice == "1":
        print(color("\n  Paste SMS message (Enter twice to finish):", C.DIM))
        lines = []
        empty = 0
        while True:
            line = input()
            if not line:
                empty += 1
                if empty >= 2:
                    break
            else:
                empty = 0
                lines.append(line)
        text = "\n".join(lines)
        if not text.strip():
            return
        sender = input(color("  [»] Sender number/ID (Enter to skip): ", C.CYAN)).strip()
        result = _sms_analyser.analyse_text(text, sender or "unknown")
        _session_results.append(result)
        _print_sms_result(result)
        _prompt_export([result])

    elif choice in ("2", "3"):
        path = input(color("  [»] File path: ", C.CYAN)).strip().strip('"')
        if not os.path.exists(path):
            print(color(f"  [✘] File not found: {path}", C.RED))
            return
        print(color(f"  [*] Loading messages from {path}...", C.DIM))
        try:
            msgs = _sms_analyser.load_from_file(path)
        except ValueError:
            return
        print(color(f"  [✔] Loaded {len(msgs)} messages", C.GREEN))
        results = _sms_analyser.analyse_bulk(msgs, min_score=20)

        _session_results.extend(results)
        section(f"Found {len(results)} suspicious message(s)")
        for r in results:
            _print_sms_result(r)
            print()
        if results:
            _prompt_export(results)


def module_email_scan():
    print_header("Email Phishing Analyser — SPF/DMARC Aware")
    print(f"  {color('[1]', C.GREEN)} Analyse .eml file")
    print(f"  {color('[2]', C.GREEN)} Paste raw email headers + body")
    print()
    choice = input(color("  [»] Select: ", C.CYAN)).strip()

    if choice == "1":
        path = input(color("  [»] .eml file path: ", C.CYAN)).strip().strip('"')
        if not os.path.exists(path):
            print(color(f"  [✘] File not found: {path}", C.RED))
            return
        result = with_spinner("Analysing email file...",
                              _email_analyser.analyse_file, path)
    elif choice == "2":
        print(color("  Paste raw email (Enter twice to finish):", C.DIM))
        lines = []
        empty = 0
        while True:
            line = input()
            if not line:
                empty += 1
                if empty >= 2:
                    break
            else:
                empty = 0
                lines.append(line)
        result = _email_analyser.analyse_text("\n".join(lines))
    else:
        return

    if result.get("error"):
        print(color(f"  [✘] {result['error']}", C.RED))
        return
    _session_results.append(result)
    _print_email_result(result)
    _prompt_export([result])


def module_qr_scan():
    print_header("QR Code Analyser — QRishing Detection")
    path = input(color("  [»] Image file path (PNG/JPG): ", C.CYAN)).strip().strip('"')
    if not os.path.exists(path):
        print(color(f"  [✘] File not found: {path}", C.RED))
        return
    result = with_spinner("Decoding QR code...", _qr_analyser.analyse_image, path)

    if result.get("error"):
        print(color(f"  [✘] {result['error']}", C.RED))
        return

    section("QR Code Decoded")
    for i, data in enumerate(result["decoded"], 1):
        print(f"  {color(f'Code {i}:', C.CYAN)} {color(data[:80], C.WHITE)}")

    for r in result.get("analyses", []):
        if r.get("verdict") != "TEXT":
            _print_url_result(r)
            _session_results.append(r)


def module_bulk_scan():
    print_header("Bulk Domain / URL Scanner — Threaded")
    print(f"  {color('[1]', C.GREEN)} Scan from text file (one URL per line)")
    print(f"  {color('[2]', C.GREEN)} Scan from OMOBILESCAN network log")
    print(f"  {color('[3]', C.GREEN)} Scan from OMOBILESCAN report JSON")
    print()
    choice = input(color("  [»] Select: ", C.CYAN)).strip()
    path   = input(color("  [»] File path: ", C.CYAN)).strip().strip('"')
    if not os.path.exists(path):
        print(color(f"  [✘] File not found: {path}", C.RED))
        return

    min_raw = input(color("  [»] Min risk score to show (Enter = 25): ", C.CYAN)).strip()
    min_score = int(min_raw) if min_raw.isdigit() else 25

    threads_raw = input(color(
        f"  [»] Threads (Enter = {_bulk_scanner.threads}): ", C.CYAN)).strip()
    if threads_raw.isdigit():
        _bulk_scanner.threads = max(1, min(int(threads_raw), 100))

    print(color(f"\n  [*] Scanning with {_bulk_scanner.threads} threads...\n", C.DIM))

    if choice == "3":
        report = _bridge.load_report(path)
        if "error" in report:
            print(color(f"  [✘] {report['error']}", C.RED))
            return
        urls = _bridge.extract_urls_from_report(report)
        print(color(f"  [✔] {len(urls)} URLs extracted from OMOBILESCAN report", C.GREEN))
        results = _bulk_scanner.scan_list(urls, min_score)
    else:
        try:
            results = _bulk_scanner.scan_file(path, min_score)
        except OSError:
            return

    _session_results.extend(results)

    section(f"{len(results)} suspicious entries (score ≥ {min_score})")
    print(f"\n  {color('SCORE', C.DIM):<14} {color('VERDICT', C.DIM):<18} "
          f"{color('URL', C.DIM)}")
    print(color("  " + "─" * 72, C.GREEN_DIM))

    for r in results:
        score   = r.get("risk_score", 0)
        verdict = r.get("verdict", "?")
        url     = r.get("input_url", "")[:55]
        clr_v   = {
            "PHISHING":     C.RED_BOLD,
            "SUSPICIOUS":   C.RED,
            "QUESTIONABLE": C.AMBER,
            "CLEAN":        C.GREEN,
        }.get(verdict, C.WHITE)
        bar = "█" * int(score / 10) + "░" * (10 - int(score / 10))
        print(f"  {color(bar, clr_v):<12} "
              f"{color(f'{score:3}/100', clr_v):<10} "
              f"{color(verdict, clr_v):<18} "
              f"{color(url, C.WHITE)}")

    print()
    print(f"  {color('Summary:', C.CYAN)}"
          f"  🔴 Phishing: {sum(1 for r in results if r['verdict']=='PHISHING')}"
          f"  🟡 Suspicious: {sum(1 for r in results if r['verdict']=='SUSPICIOUS')}"
          f"  🟢 Clean: {sum(1 for r in results if r['verdict']=='CLEAN')}")

    if results:
        _prompt_export(results)


def module_omobilescan_bridge():
    print_header("OMOBILESCAN Integration — Full Report Analysis")
    print(color("  [i] Loads an OMOBILESCAN report and runs OPHISH on all data.", C.DIM))
    print()
    path = input(color("  [»] OMOBILESCAN report path (.json): ", C.CYAN)).strip().strip('"')
    if not os.path.exists(path):
        print(color(f"  [✘] Not found: {path}", C.RED))
        return

    report = _bridge.load_report(path)
    if "error" in report:
        print(color(f"  [✘] {report['error']}", C.RED))
        return

    section("Report Overview")
    print(f"  {cell('Platform:', 22, C.CYAN)} {color(report.get('platform','unknown'), C.WHITE)}")
    print(f"  {cell('Apps scanned:', 22, C.CYAN)} {color(str(len(report.get('apps',[]))), C.WHITE)}")
    print(f"  {cell('IOC findings:', 22, C.CYAN)} {color(str(len(report.get('ioc',[]))), C.WHITE)}")
    print(f"  {cell('Connections:', 22, C.CYAN)} {color(str(len(report.get('connections',[]))), C.WHITE)}")

    urls = _bridge.extract_urls_from_report(report)
    print(color(f"\n  [✔] {len(urls)} URL(s) extracted from report", C.GREEN))

    if not urls:
        print(color("  [i] No URLs found in report.", C.DIM))
        return

    print(color("  [*] Running OPHISH analysis on all URLs...\n", C.DIM))
    analysis = _bridge.full_report_analysis(report)
    results  = analysis["url_results"]
    _session_results.extend(results)

    if results:
        section(f"OPHISH Summary — {analysis['phishing_count']} Phishing, "
                f"{analysis['high_risk_count']} High-Risk")
        for r in results[:20]:
            clr = r["_rs"].verdict_color
            score_str = f"{r.get('risk_score', 0):3}/100"
            print(f"  {color('⚑', C.RED)}  {r.get('input_url','')[:58]:<60} "
                  f"{color(score_str, clr)}  "
                  f"{color(r.get('verdict','?'), clr)}")
        if len(results) > 20:
            print(color(f"  ... and {len(results)-20} more results", C.DIM))
        _prompt_export(results)
    else:
        print(color("  [✔] No suspicious URLs found in report.", C.GREEN_BOLD))


def module_ioc_manager():
    """Manage the own blacklist and the trusted domains."""
    print_header("Blacklist & Trusted Domains")
    print(color(f"  [i] File: {IOC_FILE}", C.DIM))
    print()
    print(f"  {color('[1]', C.GREEN)} Add phishing domain or URL")
    print(f"  {color('[2]', C.GREEN)} Add trusted domain")
    print(f"  {color('[3]', C.GREEN)} View both lists")
    print(f"  {color('[4]', C.GREEN)} Remove an entry")
    print()
    choice = input(color("  [»] Select: ", C.CYAN)).strip()
    try:
        custom = read_custom_ioc()
    except (OSError, ValueError) as e:
        print(color(f"  [✘] {IOC_FILE}: {e}", C.RED))
        return
    bad, good = custom["known_phish_domains"], custom["legit_domains"]
    entries = [(bad, d) for d in bad] + [(good, d) for d in good]

    if choice == "1":
        entry = input(color("  [»] Domain or URL to block: ", C.CYAN)).strip().lower()
        if not entry or entry in bad:
            print(color("  [i] Already in list or empty input.", C.DIM))
            return
        bad.append(entry)
        add_known_bad(entry)
    elif choice == "2":
        entry = registered_domain(re.sub(r"^[a-z]+://", "", input(
            color("  [»] Domain to trust: ", C.CYAN)).strip().lower()).split("/")[0])
        if "." not in entry or entry in TRUSTED_DOMAINS:
            print(color("  [i] Already trusted or not a domain.", C.DIM))
            return
        good.append(entry)
        TRUSTED_DOMAINS.add(entry)
    elif choice in ("3", "4"):
        for title, items, clr in (("Blacklist", bad, C.RED), ("Trusted", good, C.GREEN)):
            section(f"{title} ({len(items)} own entries)")
            for d in items:
                print(f"  {color(str(entries.index((items, d)) + 1).rjust(3), C.DIM)}  {color(d, clr)}")
        if choice == "3" or not entries:
            return
        raw = input(color("  [»] Entry number to remove: ", C.CYAN)).strip()
        if not raw.isdigit() or not 1 <= int(raw) <= len(entries):
            print(color("  [✘] No such entry.", C.RED))
            return
        items, entry = entries[int(raw) - 1]
        items.remove(entry)
        print(color("  [i] Takes effect at the next start.", C.DIM))
    else:
        return
    try:
        IOC_FILE.parent.mkdir(parents=True, exist_ok=True)
        IOC_FILE.write_text(json.dumps(custom, indent=2, ensure_ascii=False), encoding="utf-8")
        print(color(f"  [✔] Saved: {entry}", C.GREEN_BOLD))
    except OSError as e:
        print(color(f"  [✘] Not saved: {e}", C.RED))


def module_config():
    """View and edit configuration."""
    print_header("Configuration")
    print(color(f"  [i] Config file: {CONFIG_FILE}", C.DIM))
    print()
    for section_name in _cfg.sections():
        print(color(f"  [{section_name}]", C.GREEN_BOLD))
        for key, val in _cfg.items(section_name):
            val_display = "***" if "key" in key.lower() and val else val
            print(f"    {color(key, C.CYAN):<25} = {color(val_display or '(not set)', C.WHITE)}")
        print()
    print(color(f"  [i] Edit {CONFIG_FILE} to configure API keys and settings.", C.DIM))
    print(color(f"  [i] Threat feeds: place .txt files in {FEED_DIR}", C.DIM))


def _print_help():
    print_header(f"OPHISH v{VERSION} — Help & Reference")
    print(color(f"""
  OPHISH v{VERSION} detects phishing URLs, smishing SMS, email threats,
  and QR code attacks. Part of the O-toolkit / owlsec.org.

  ── Analysis Modules ───────────────────────────────────────────────

  [1] URL Analyser     Full 30+ check deep scan on any URL
  [2] SMS Smishing     Analyses SMS messages for smishing
  [3] Email Phishing   Analyses .eml files or pasted email headers
  [4] QR Code          Decodes QR images and analyses URLs (QRishing)
  [5] Bulk Scanner     Threaded scan of hundreds of URLs
  [6] OMOBILESCAN      Analyses URLs from OMOBILESCAN reports
  [7] IOC Manager      Own blacklist and trusted domains
  [8] Configuration    View/edit settings and API keys

  ── What OPHISH Checks ──────────────────────────────────────────────

  URL Analysis (30+ heuristics):
    · Shannon entropy (obfuscation detection)
    · IDN / Punycode homoglyph detection
    · Unicode mixed-script attack detection
    · Typosquatting (Levenshtein distance scoring)
    · Brand impersonation (16+ brands)
    · Own blacklist and threat feeds, trusted domains
    · Suspicious TLD detection (30+ bad TLDs)
    · WHOIS domain age (new = high risk)
    · Certificate Transparency log history
    · SSL certificate validity + self-signed check
    · DNS anomalies (private IP, no resolution)
    · Redirect chain analysis + cross-domain hops
    · HTML: credential forms, JS obfuscation, keylogger patterns
    · VirusTotal API (configure key in ophish.conf)
    · Google Safe Browsing API (configure key in ophish.conf)
    · AbuseIPDB IP reputation (configure key in ophish.conf)

  SMS Analysis:
    · 19 smishing language pattern matchers
    · Urgency / reward / prize language scoring
    · URL extraction + analysis from message body
    · Sender ID anomaly detection

  Email Analysis:
    · SPF / DMARC records of the sender domain
    · Reply-To / Return-Path mismatch detection
    · Authentication-Results header parsing
    · Dangerous attachment detection + double-extension trick
    · Subject line alarm pattern matching
    · Social engineering body content analysis
    · Embedded link extraction and full URL analysis

  QR Code:
    · Decodes QR image files (Pillow + pyzbar)
    · Analyses decoded URLs for QRishing attacks

  ── Risk Score Scale ────────────────────────────────────────────────

     0–29   CLEAN         Likely safe
    30–54   QUESTIONABLE  Proceed with caution
    55–79   SUSPICIOUS    Likely phishing
    80–100  PHISHING      Do not open — high confidence threat

  ── Configuration ───────────────────────────────────────────────────
    Config:  {CONFIG_FILE}
    Feeds:   {FEED_DIR}/*.txt
    Logs:    {LOG_FILE}

  ── Dependencies ────────────────────────────────────────────────────
    pip install requests dnspython python-whois
                beautifulsoup4 Pillow pyzbar   (QR also: libzbar0)
    """, C.GREEN_DIM))
