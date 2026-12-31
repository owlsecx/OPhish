from .deps import List
from .config import _cfg
from .ui import C, color

# ══════════════════════════════════════════════════════════════════════════════
#   RISK SCORE ENGINE v1
# ══════════════════════════════════════════════════════════════════════════════

THRESHOLDS = {
    "phishing":     int(_cfg.get("thresholds", "phishing",     fallback="80")),
    "suspicious":   int(_cfg.get("thresholds", "suspicious",   fallback="55")),
    "questionable": int(_cfg.get("thresholds", "questionable", fallback="30")),
}

class RiskScore:
    """
    Accumulates evidence and produces a 0-100 risk score.
    Supports weighted findings with severity levels and categories.
    """
    _SEVERITY_COLORS = {
        "critical": C.RED_BOLD,
        "high":     C.RED,
        "medium":   C.AMBER,
        "low":      C.GREEN_DIM,
        "info":     C.CYAN,
    }
    _SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

    def __init__(self):
        self._points  : int         = 0
        self._findings: List[dict]  = []
        self._tags    : set         = set()

    def add(self, points: int, label: str, detail: str = "",
            severity: str = "medium", tag: str = ""):
        self._points += points
        if tag:
            self._tags.add(tag)
        self._findings.append({
            "label":    label,
            "detail":   detail,
            "points":   points,
            "severity": severity,
            "tag":      tag,
        })

    def has_tag(self, tag: str) -> bool:
        return tag in self._tags

    @property
    def score(self) -> int:
        return max(0, min(100, self._points))

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= THRESHOLDS["phishing"]:    return "PHISHING"
        if s >= THRESHOLDS["suspicious"]:  return "SUSPICIOUS"
        if s >= THRESHOLDS["questionable"]:return "QUESTIONABLE"
        return "CLEAN"

    @property
    def verdict_color(self) -> str:
        return {
            "PHISHING":     C.RED_BOLD,
            "SUSPICIOUS":   C.RED,
            "QUESTIONABLE": C.AMBER,
            "CLEAN":        C.GREEN_BOLD,
        }[self.verdict]

    @property
    def findings(self) -> list:
        return sorted(
            self._findings,
            key=lambda x: (self._SEVERITY_ORDER.get(x["severity"], 0), x["points"]),
            reverse=True
        )

    def print_report(self, compact: bool = False):
        bar_n  = int(self.score / 5)
        bar    = "█" * bar_n + "░" * (20 - bar_n)
        vcolor = self.verdict_color

        print()
        print(f"  {color('Risk Score:', C.CYAN):<28} "
              f"{color(bar, vcolor)}  "
              f"{color(str(self.score) + '/100', C.WHITE + C.BOLD)}")
        print(f"  {color('Verdict:',    C.CYAN):<28} "
              f"{color('[ ' + self.verdict + ' ]', vcolor + C.BOLD)}")
        if not compact:
            print()
            shown = 0
            for f in self.findings:
                if f["points"] < 0:
                    continue
                sev = f["severity"]
                clr = self._SEVERITY_COLORS.get(sev, C.WHITE)
                pts_str = (f"+{f['points']}" if f["points"] else "·").rjust(4)
                icon = {"critical": "⛔", "high": "🔴", "medium": "🟡",
                        "low": "🟢", "info": "ℹ"}.get(sev, "·")
                label = f["label"][:42]
                detail = (f["detail"] or "")[:46]
                print(f"  {color(pts_str, clr)}  {icon} {color(f'{label:<44}', C.WHITE)}"
                      f"{color(detail, C.DIM)}")
                shown += 1
                if shown >= 15:
                    remaining = sum(1 for x in self.findings
                                    if x["points"] >= 0) - shown
                    if remaining > 0:
                        print(f"  {color(f'  ... and {remaining} more findings', C.DIM)}")
                    break

    def to_dict(self) -> dict:
        return {
            "score":    self.score,
            "verdict":  self.verdict,
            "findings": self.findings,
        }
