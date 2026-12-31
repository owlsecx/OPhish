from .deps import List, ThreadPoolExecutor, as_completed, sys, threading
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

    def scan_file(self, path: str, min_score: int = 25, deep: bool = True) -> List[dict]:
        entries = []
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        entries.append(line)
        except OSError as e:
            print(color(f"  [✘] Cannot read file: {e}", C.RED), file=sys.stderr)
            raise
        return self.scan_list(entries, min_score, deep=deep)

    def scan_list(self, entries: List[str],
                  min_score: int = 0,
                  show_progress: bool = True,
                  deep: bool = True) -> List[dict]:
        show_progress = show_progress and sys.stdout.isatty()
        results: List[dict] = []
        total   = len(entries)
        done    = [0]
        lock    = threading.Lock()

        def _scan_one(entry: str) -> dict:
            r = self.url_analyser.analyse(entry, deep)
            with lock:
                done[0] += 1
                if show_progress:
                    pct  = done[0] / max(total, 1) * 100
                    bar  = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
                    print(f"\r  {color(bar, C.GREEN_DIM)} "
                          f"{color(f'{done[0]}/{total}', C.DIM)} "
                          f"{color(f'{entry[:35]:<36}', C.WHITE)}",
                          end="", flush=True)
            return r

        pool = ThreadPoolExecutor(max_workers=self.threads)
        try:
            futures = [pool.submit(_scan_one, e) for e in entries]
            for future in as_completed(futures):
                r = future.result()
                # what could not be checked is always shown
                if r["risk_score"] >= min_score or r["verdict"] == "ERROR":
                    results.append(r)
        finally:
            pool.shutdown(wait=True, cancel_futures=True)

        if show_progress:
            print()  # newline after progress bar

        return sorted(results, key=lambda x: x["risk_score"], reverse=True)
