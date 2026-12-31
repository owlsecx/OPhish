from .deps import Path, configparser, os, sys

# ── optional imports (graceful) ────────────────────────────────────────────
def _try(mod: str):
    try:
        return __import__(mod)
    except ImportError:
        return None


requests_mod   = _try("requests")
dns_mod        = _try("dns.resolver") and __import__("dns.resolver", fromlist=["resolve"])
whois_mod      = _try("whois")
if whois_mod:
    # this library prints every refused connection; the result says it already
    vars(sys.modules["whois.whois"])["print"] = lambda *args, **kw: None
bs4_mod        = _try("bs4")
PIL_mod        = _try("PIL")


def _load_pyzbar():
    """pyzbar needs the zbar library; a packaged OPhish brings its own copy."""
    own = Path(getattr(sys, "_MEIPASS", "/nonexistent")) / "libzbar.so.0"
    try:
        if own.exists():
            import ctypes
            from pyzbar import zbar_library
            zbar_library.load = lambda: (ctypes.cdll.LoadLibrary(str(own)), [])
        import pyzbar.pyzbar as module
        return module
    except (ImportError, OSError):
        return None

pyzbar_mod     = _load_pyzbar()

# ══════════════════════════════════════════════════════════════════════════════
#   CONFIGURATION & PATHS
# ══════════════════════════════════════════════════════════════════════════════

VERSION        = "2.0.0"
CONFIG_DIR     = Path.home() / ".config" / "ophish"
CONFIG_FILE    = CONFIG_DIR / "ophish.conf"
IOC_FILE       = CONFIG_DIR / "custom_ioc.json"
FEED_DIR       = CONFIG_DIR / "feeds"
LOG_FILE       = Path("/var/log/ophish.log") if os.access("/var/log", os.W_OK) \
                 else CONFIG_DIR / "ophish.log"

DEFAULT_CONFIG = {
    "general": {
        "timeout":          "8",
        "max_redirects":    "10",
        "max_html_bytes":   "512000",
        "bulk_threads":     "10",
        "min_score_bulk":   "25",
        "user_agent":       "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                            "Chrome/120.0.0.0 Safari/537.36",
        "enable_logging":   "true",
        "log_level":        "INFO",
    },
    "api": {
        "virustotal_key":      "",
        "safebrowsing_key":    "",
        "abuseipdb_key":       "",
    },
    "thresholds": {
        "phishing":     "80",
        "suspicious":   "55",
        "questionable": "30",
    },
}

def _ensure_config():
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        FEED_DIR.mkdir(parents=True, exist_ok=True)
        if not CONFIG_FILE.exists():
            cfg = configparser.ConfigParser(interpolation=None)
            for section, values in DEFAULT_CONFIG.items():
                cfg[section] = values
            # the file may hold API keys
            with open(os.open(CONFIG_FILE, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                cfg.write(f)
    except OSError:
        pass        # works with the defaults when the home folder is read-only

def load_config() -> configparser.ConfigParser:
    _ensure_config()
    cfg = configparser.ConfigParser(interpolation=None)
    for section, values in DEFAULT_CONFIG.items():
        cfg[section] = values
    try:
        cfg.read(CONFIG_FILE)
        for section, keys in (("general", ("timeout", "max_redirects", "max_html_bytes", "bulk_threads")),
                              ("thresholds", ("phishing", "suspicious", "questionable"))):
            for key in keys:
                cfg.getint(section, key)
    except (configparser.Error, ValueError, OSError) as e:
        sys.exit(f"[ophish] {CONFIG_FILE}: {e}")
    return cfg

_cfg = load_config()
