from .deps import List, csv, datetime, html, io, json, Path
from .config import VERSION
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .ui import C, color

# ══════════════════════════════════════════════════════════════════════════════
#   REPORT EXPORT
# ══════════════════════════════════════════════════════════════════════════════

VERDICT_SEVERITY = {"PHISHING": "critical", "SUSPICIOUS": "high", "QUESTIONABLE": "medium",
                    "CLEAN": "good", "ERROR": "info", "TEXT": "info"}


def result_title(r: dict) -> str:
    """What was analysed: a URL, the text of an SMS or a mail."""
    return str(r.get("input_url") or r.get("text") or "?")


def _clean(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k != "_rs"}
    if "url_analyses" in out:
        out["url_analyses"] = [_clean(x) for x in out["url_analyses"]]
    return out


def _to_json(results: List[dict]) -> str:
    return json.dumps([_clean(r) for r in results], indent=2, ensure_ascii=False, default=str) + "\n"


def _to_txt(results: List[dict]) -> str:
    lines = [f"OPHISH Report — OPHISH v{VERSION} — {datetime.datetime.now():%Y-%m-%d %H:%M:%S}", "=" * 74, ""]
    for r in results:
        lines += [f"Item   : {result_title(r)}", f"Score  : {r.get('risk_score', 0)}/100",
                  f"Verdict: {r.get('verdict', '?')}"]
        if r.get("error"):
            lines.append(f"Error  : {r['error']}")
        for f in r.get("findings", []):
            if f["points"] >= 0:
                lines.append(f"  +{f['points']:3}  {f['label']}  {f.get('detail') or ''}".rstrip())
        for link in r.get("url_analyses", []):
            lines.append(f"  link {link['risk_score']:3}/100 {link['verdict']:<13} {link['input_url']}")
        lines += ["", "-" * 60, ""]
    return "\n".join(lines)


def _to_csv(results: List[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["item", "score", "verdict", "findings", "error"])
    for r in results:
        cells = [result_title(r), r.get("risk_score", 0), r.get("verdict", "?"),
                 "; ".join(f["label"] for f in r.get("findings", []) if f["points"] > 0), r.get("error") or ""]
        # a spreadsheet must not run a text as a formula
        w.writerow(["'" + c if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c for c in cells])
    return buf.getvalue()


def _facts(r: dict) -> list:
    """The measured facts of one result as name / value rows."""
    rows = []
    if r.get("kind") == "email":
        h, spf, dmarc = r["headers"], r.get("spf") or {}, r.get("dmarc") or {}
        state = lambda x, text: "not checked" if not x.get("checked") else text if x.get("found") else "missing"
        rows += [["From", h["from"]], ["To", h["to"]], ["Reply-To", h["reply_to"]], ["Return-Path", h["return_path"]],
                 ["Date", h["date"]], ["Mailer", h["x_mailer"]], ["Received hops", len(h["received"])],
                 ["Authentication-Results", h["auth_results"]],
                 ["SPF of the sender domain", state(spf, spf.get("record", ""))],
                 ["DMARC of the sender domain", state(dmarc, dmarc.get("record", ""))]]
        rows += [["Attachment", f"{a['name']} ({a['type']}, {a['size']:,} bytes)"] for a in r.get("attachments", [])]
    if r.get("sender"):
        rows.append(["Sender", r["sender"]])
    whois, tls, chain = r.get("whois") or {}, r.get("ssl") or {}, r.get("redirects") or []
    if (r.get("dns") or {}).get("ips"):
        rows.append(["Addresses", ", ".join(r["dns"]["ips"])])
    if whois.get("created"):
        rows.append(["Registered", f"{whois['created'][:10]} ({whois['age_days']} days ago), {whois.get('registrar') or ''}"])
    if tls.get("valid"):
        rows.append(["Certificate", f"valid, {tls['issuer'].get('organizationName', '')}, {tls['days_left']} days left"])
    if len(chain) > 1:
        rows.append(["Redirects", " → ".join(chain)])
    if (r.get("html_analysis") or {}).get("title"):
        rows.append(["Page title", r["html_analysis"]["title"]])
    return [[k, v] for k, v in rows if v not in ("", None)]


def _to_html(results: List[dict]) -> str:
    e = html.escape
    count = lambda v: sum(r.get("verdict") == v for r in results)
    body = html_tiles([("Analysed", len(results), ""), ("Phishing", count("PHISHING"), "score 80 and more"),
                       ("Suspicious", count("SUSPICIOUS"), "55 – 79"),
                       ("Questionable", count("QUESTIONABLE"), "30 – 54"), ("Clean", count("CLEAN"), "below 30")])
    body += html_search("Filter…")
    # suspicious addresses are shown as text, never as links to click on
    body += "<h2>Overview</h2>" + html_table(["Item", "Verdict", "Score"], [
        [(e(result_title(r)[:300]), "b"), (html_chip(r.get("verdict", "?"), VERDICT_SEVERITY.get(r.get("verdict"), "info")), "n"),
         r.get("risk_score", 0)] for r in results], find=True)
    if len(results) <= 200:
        body += "<h2>Details</h2>"
        for r in results:
            body += (f'<details class="find"{" open" if len(results) == 1 else ""}><summary>'
                     f'{html_chip(r.get("verdict", "?"), VERDICT_SEVERITY.get(r.get("verdict"), "info"))} '
                     f'{r.get("risk_score", 0)}/100 — {e(result_title(r)[:120])}</summary>')
            if r.get("error"):
                body += f"<p>{e(r['error'])}</p>"
            facts = _facts(r)
            if facts:
                body += "<p></p>" + html_table(["Fact", "Value"], [[k, (e(str(v)), "b")] for k, v in facts])
            found = [f for f in r.get("findings", []) if f["points"] >= 0]
            if found:
                body += "<p></p>" + html_table(["Points", "Finding", "Detail"], [
                    [f"+{f['points']}" if f["points"] else "·", f["label"], f.get("detail") or ""] for f in found])
            links = r.get("url_analyses", [])
            if links:
                body += "<p></p>" + html_table(["Link", "Verdict", "Score", "Main reasons"], [
                    [(e(x["input_url"]), "b"), x["verdict"], x["risk_score"],
                     "; ".join(f["label"] for f in x["findings"] if f["points"] > 0)[:200]] for x in links])
            body += "</details>\n"
    return html_page("OPhish", VERSION, "khaled.s.haddad · owlsec.org", "phishing analysis",
                     [("Generated", f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}")], body,
                     "a score is a hint, not a proof")


FORMATS = {"J": ("json", _to_json), "T": ("txt", _to_txt), "H": ("html", _to_html), "C": ("csv", _to_csv)}


def export_phish_report(results: List[dict], mode: str = "J",
                        output_path: str = None) -> bool:
    """Export results to JSON, TXT, HTML or CSV; False when it could not be saved."""
    ext, render = FORMATS[mode]
    path = Path(output_path).expanduser() if output_path else \
        Path(f"ophish_report_{datetime.datetime.now():%Y%m%d_%H%M%S}.{ext}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(render(results))
    except OSError as e:
        print(color(f"  [✘] Report not saved: {e}", C.RED))
        return False
    print(color(f"  [✔] {ext.upper()} report saved: {path}", C.GREEN_BOLD))
    return True
