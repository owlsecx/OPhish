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

from .deps import logging, os, sys, threading, time
from .config import LOG_FILE, _cfg

# ══════════════════════════════════════════════════════════════════════════════
#   LOGGING
# ══════════════════════════════════════════════════════════════════════════════

def _setup_logger() -> logging.Logger:
    logger = logging.getLogger("ophish")
    if _cfg.getboolean("general", "enable_logging", fallback=True):
        level = getattr(logging, _cfg.get("general", "log_level", fallback="INFO"), logging.INFO)
        logger.setLevel(level)
        try:
            fh = logging.FileHandler(LOG_FILE)
            fh.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S"
            ))
            logger.addHandler(fh)
        except (PermissionError, OSError):
            pass
    return logger

log = _setup_logger()

# ══════════════════════════════════════════════════════════════════════════════
#   COLOUR / TERMINAL
# ══════════════════════════════════════════════════════════════════════════════

_NO_COLOR = not sys.stdout.isatty() or os.environ.get("NO_COLOR")

class C:
    GREEN       = "" if _NO_COLOR else "\033[92m"
    GREEN_DIM   = "" if _NO_COLOR else "\033[32m"
    GREEN_BOLD  = "" if _NO_COLOR else "\033[1;92m"
    RED         = "" if _NO_COLOR else "\033[91m"
    RED_BOLD    = "" if _NO_COLOR else "\033[1;91m"
    AMBER       = "" if _NO_COLOR else "\033[93m"
    CYAN        = "" if _NO_COLOR else "\033[96m"
    CYAN_BOLD   = "" if _NO_COLOR else "\033[1;96m"
    MAGENTA     = "" if _NO_COLOR else "\033[95m"
    BLUE        = "" if _NO_COLOR else "\033[94m"
    WHITE       = "" if _NO_COLOR else "\033[97m"
    DIM         = "" if _NO_COLOR else "\033[2m"
    BOLD        = "" if _NO_COLOR else "\033[1m"
    RESET       = "" if _NO_COLOR else "\033[0m"
    UNDERLINE   = "" if _NO_COLOR else "\033[4m"
    BLINK       = "" if _NO_COLOR else "\033[5m"
    BG_RED      = "" if _NO_COLOR else "\033[41m"
    BG_GREEN    = "" if _NO_COLOR else "\033[42m"

def color(text: str, *codes) -> str:
    return "".join(codes) + str(text) + C.RESET

def section(title: str):
    print(f"\n  {color('┌─', C.GREEN_DIM)} {color(title, C.GREEN_BOLD)}")

def print_header(title: str):
    bar = "─" * 74
    print(f"\n{color(bar, C.GREEN_DIM)}")
    print(f"  {color(title, C.GREEN_BOLD)}")
    print(f"{color(bar, C.GREEN_DIM)}")

def pause():
    input(color("\n  [↩] Press Enter to return to main menu...", C.DIM))

def _spinner(msg: str, done_event: threading.Event):
    """Simple CLI spinner for long operations."""
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    i = 0
    while not done_event.is_set():
        print(f"\r  {color(frames[i % len(frames)], C.CYAN)} {color(msg, C.DIM)}",
              end="", flush=True)
        time.sleep(0.1)
        i += 1
    print(f"\r  {color('✔', C.GREEN_BOLD)} {color(msg, C.DIM)}{' ' * 10}")

def with_spinner(msg: str, fn, *args, **kwargs):
    """Run fn(*args, **kwargs) with a spinner animation."""
    done = threading.Event()
    t = threading.Thread(target=_spinner, args=(msg, done), daemon=True)
    t.start()
    try:
        result = fn(*args, **kwargs)
    finally:
        done.set()
        t.join()
    return result
