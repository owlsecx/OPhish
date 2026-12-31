from .deps import Any, Dict, json, re, sys
from .config import FEED_DIR, IOC_FILE

# ══════════════════════════════════════════════════════════════════════════════
#   IOC / THREAT DATABASE
# ══════════════════════════════════════════════════════════════════════════════

PHISH_IOC_DB: Dict[str, Any] = {
    "suspicious_tlds": [
        ".xyz", ".top", ".club", ".tk", ".ml", ".ga", ".cf", ".gq",
        ".buzz", ".live", ".online", ".site", ".website", ".press",
        ".click", ".link", ".download", ".zip", ".mov", ".cyou",
        ".icu", ".vip", ".work", ".life", ".fun", ".uno", ".fit",
        ".rest", ".best", ".cam", ".mom", ".hair", ".beauty",
    ],
    "brand_keywords": {
        "paypal":    ["paypal", "paypai", "paypa1", "paypel", "pay-pal"],
        "apple":     ["apple", "icloud", "appleid", "itunes", "applestore"],
        "google":    ["google", "gmail", "g00gle", "g0ogle", "googl"],
        "microsoft": ["microsoft", "office365", "outlook", "micros0ft", "ms-office"],
        "amazon":    ["amazon", "amaz0n", "amazn", "amzon", "amazon-prime"],
        "netflix":   ["netflix", "netfl1x", "netfix", "net-flix"],
        "facebook":  ["facebook", "faceb00k", "faceboook", "fb-login"],
        "whatsapp":  ["whatsapp", "whatsap", "whasapp", "whats-app"],
        "instagram": ["instagram", "instagr4m", "insta-gram"],
        "twitter":   ["twitter", "tw1tter", "twittter"],
        "bank":      ["bank", "secure", "verify", "account", "login",
                      "signin", "update", "confirm", "suspended", "portal"],
        "crypto":    ["bitcoin", "crypto", "wallet", "binance",
                      "coinbase", "metamask", "ledger", "trezor"],
        "gov":       ["irs", "hmrc", "gov", "customs", "police", "court",
                      "fine", "penalty", "warrant", "tax-authority"],
        "delivery":  ["fedex", "dhl", "ups", "usps", "parcel",
                      "delivery", "shipment", "tracking", "royal-mail"],
        "ebay":      ["ebay", "ebay-", "-ebay"],
        "steam":     ["steam", "steampowered", "steamcommunity"],
        "discord":   ["discord", "disc0rd", "discordapp"],
        "linkedin":  ["linkedin", "linked-in", "1inkedin"],
    },
    "url_patterns": [
        r"secure[-.]?\w+\.(com|net|org)",
        r"account[-.]?verify",
        r"login[-.]?confirm",
        r"update[-.]?info",
        r"\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}",
        r"//[^/]*@",
        r"[a-z0-9]{25,}\.(com|net|ru|cn|xyz)",
        r"^[^/]*//[^/]*\.(ru|cn|top|tk)(/|$)",
    ],
    "smishing_patterns": [
        r"click here to (avoid|prevent|confirm|verify|update)",
        r"your account (has been|will be) (suspended|locked|closed|blocked)",
        r"(won|win|winner|prize|reward|gift)\s+\$?\d",
        r"urgent[:\s].*action required",
        r"verify your (identity|account|information|number)",
        r"parcel.*awaiting.*customs",
        r"you have.*unclaimed\s+(package|parcel|reward)",
        r"final notice",
        r"tax (refund|rebate|return)",
        r"(login|signin|sign-in) attempt from",
        r"otp.*do not share",
        r"\$\d+.*reward.*claim",
        r"congratulations.*selected",
        r"debt.*owed.*immediately",
        r"your (card|account|subscription) (expires?|will expire)",
        r"(free|complimentary)\s+(gift|iphone|ipad|prize)",
        r"ref:\s*[A-Z0-9]{6,}",   # fake reference numbers
        r"password.*reset.*link",
        r"banking.*suspended",
        r"unusual.*activity.*account",
    ],
    # filled from the own blacklist and the feeds folder
    "known_phish_domains": [],
    "homoglyphs": {
        "0": "o", "1": "l", "3": "e", "4": "a",
        "5": "s", "6": "b", "7": "t", "8": "b",
        "vv": "w", "rn": "m",
    },
    "unicode_homoglyphs": {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
        "у": "y", "х": "x", "ԁ": "d", "ɡ": "g", "ị": "i",
        "ɑ": "a", "ʂ": "s",
    },
    "email_red_flags": [
        r"X-Mailer:.*mass",
        r"From:.*@(mail|noreply|info|admin|support)\d+\.",
        r"Content-Type:.*base64",
    ],
    "dangerous_attachment_ext": {
        ".exe", ".dll", ".bat", ".cmd", ".vbs", ".js", ".jar",
        ".ps1", ".wsf", ".hta", ".scr", ".com", ".pif", ".lnk",
        ".iso", ".img", ".msi", ".reg", ".doc", ".xls", ".ppt",
        ".docm", ".xlsm", ".pptm",
    },
    "open_redirect_params": [
        "redirect", "url", "next", "goto", "return",
        "returnTo", "callback", "target", "dest", "destination",
        "forward", "continue", "redirect_uri", "return_url",
    ],
}

URL_SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly",
    "short.link", "rebrand.ly", "cutt.ly", "is.gd",
    "buff.ly", "adf.ly", "j.mp", "tiny.cc", "su.pr",
    "bl.ink", "lnkd.in", "snip.ly", "v.gd", "qr.ae",
    "hyperurl.co", "trib.al", "urlz.fr", "shorten.com",
}

LEGIT_DOMAINS = {
    "paypal.com", "apple.com", "icloud.com", "google.com",
    "gmail.com", "microsoft.com", "amazon.com", "netflix.com",
    "facebook.com", "instagram.com", "whatsapp.com", "twitter.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com",
    "fedex.com", "dhl.com", "ups.com", "usps.com",
    "irs.gov", "gov.uk", "binance.com", "coinbase.com",
    "ebay.com", "steam.com", "steampowered.com", "discord.com",
    "linkedin.com", "github.com", "dropbox.com", "adobe.com",
    "spotify.com", "twitch.tv", "reddit.com", "youtube.com",
    "tiktok.com", "snapchat.com", "telegram.org", "signal.org",
}

# Further domains of the same companies, with sign-in pages of their own
TRUSTED_DOMAINS = LEGIT_DOMAINS | {
    "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com",
    "steamcommunity.com", "x.com", "amazon.de", "amazon.co.uk", "amazon.fr", "amazon.it",
    "amazon.es", "amazon.ca", "amazon.co.jp", "amazon.ae", "amazon.sa", "paypal.me", "irs.gov",
    "googleapis.com", "gstatic.com", "googleblog.com", "android.com", "gravatar.com", "discordapp.com", "ebay.de", "ebay.co.uk",
}

# On these hosts anybody can publish pages: the owner's good name says nothing
USER_CONTENT_HOSTS = (
    "sites.google.com", "docs.google.com", "drive.google.com", "script.google.com",
    "storage.googleapis.com", "firebasestorage.googleapis.com", "1drv.ms", "onedrive.live.com",
    "forms.office.com", "sway.office.com", "gist.github.com", "dl.dropboxusercontent.com",
)

# Free hosting: every name in front of these belongs to somebody else
FREE_HOSTING = {
    "pages.dev", "workers.dev", "r2.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "github.io", "gitlab.io", "blogspot.com", "weebly.com", "wixsite.com", "webflow.io", "gitbook.io",
    "bolt.host", "amplify.app", "amplifyapp.com", "ondigitalocean.app", "herokuapp.com", "glitch.me",
    "repl.co", "replit.app", "onrender.com", "surge.sh", "000webhostapp.com", "azurewebsites.net",
    "trycloudflare.com", "ngrok.io", "ngrok-free.app", "s3.amazonaws.com", "wordpress.com", "carrd.co",
    "framer.app", "lovable.app", "godaddysites.com", "square.site", "hostingersite.com", "myshopify.com",
}

# Words about sensitive topics, not brands
GENERIC_BRANDS = {"bank", "crypto", "gov", "delivery"}


def read_custom_ioc() -> Dict[str, Any]:
    """The user's own lists; a damaged file is reported, not overwritten."""
    data: Dict[str, Any] = {}
    if IOC_FILE.exists():
        data = json.loads(IOC_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("expected an object with lists")
    for key in ("known_phish_domains", "suspicious_tlds", "legit_domains"):
        value = data.setdefault(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"{key} must be a list of texts")
    return data


def _load_custom_ioc():
    try:
        custom = read_custom_ioc()
    except (OSError, ValueError) as e:
        print(f"[ophish] {IOC_FILE} not used: {e}", file=sys.stderr)
        return
    for key in ("known_phish_domains", "suspicious_tlds"):
        PHISH_IOC_DB[key].extend(v.strip().lower() for v in custom[key] if v.strip())
    TRUSTED_DOMAINS.update(v.strip().lower() for v in custom["legit_domains"] if v.strip())

_load_custom_ioc()

# ── Threat feed loader ─────────────────────────────────────────────────────
def _load_threat_feeds():
    """Load plain-text feeds (domains or URLs, one per line) from FEED_DIR."""
    for feed_file in sorted(FEED_DIR.glob("*.txt")):
        try:
            with open(feed_file, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        PHISH_IOC_DB["known_phish_domains"].append(line.lower())
        except OSError as e:
            print(f"[ophish] {feed_file} not used: {e.strerror}", file=sys.stderr)

_load_threat_feeds()

# Whole hosts and single pages are looked up separately: a feed entry such as
# https://github.com/x/evil must not condemn all of github.com
KNOWN_HOSTS: set = set()
KNOWN_PAGES: set = set()


def add_known_bad(entry: str) -> None:
    text = re.sub(r"^[a-z]+://", "", entry.strip().lower()).split("#")[0].rstrip("/")
    host, slash, path = text.partition("/")
    if slash and path:
        KNOWN_PAGES.add(re.sub(r"^www\.", "", text))
    elif host:
        KNOWN_HOSTS.add(re.sub(r"^www\.", "", host))


for _entry in PHISH_IOC_DB["known_phish_domains"]:
    add_known_bad(_entry)
