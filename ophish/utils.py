from .deps import Counter, math, unicodedata
from .ioc import FREE_HOSTING, PHISH_IOC_DB, TRUSTED_DOMAINS, USER_CONTENT_HOSTS

# ══════════════════════════════════════════════════════════════════════════════
#   UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string (higher = more random/obfuscated)."""
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

def levenshtein(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1,
                            prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]

def punycode_decode(domain: str) -> str:
    """Decode punycode/IDN domain to unicode."""
    out = []
    for label in domain.split("."):
        try:
            out.append(label[4:].encode("ascii").decode("punycode") if label.startswith("xn--") else label)
        except UnicodeError:
            out.append(label)
    return ".".join(out)

def normalize_unicode(text: str) -> str:
    """Normalize unicode characters (NFKC) and replace known homoglyphs."""
    text = unicodedata.normalize("NFKC", text)
    for uc, replacement in PHISH_IOC_DB.get("unicode_homoglyphs", {}).items():
        text = text.replace(uc, replacement)
    return text

SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "gob", "nom", "mil", "gv"}


def registered_domain(host: str) -> str:
    """shop.example.co.uk → example.co.uk; IP addresses stay as they are."""
    host  = host.lower().strip(".")
    parts = host.split(".")
    if host.replace(".", "").isdigit() or ":" in host:
        return host
    if any(".".join(parts[-n:]) in FREE_HOSTING for n in (2, 3)):
        size = next(n for n in (2, 3) if ".".join(parts[-n:]) in FREE_HOSTING)
        return ".".join(parts[-size - 1:])      # each customer is on his own
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[-keep:])


def is_trusted(host: str) -> bool:
    """A domain of the trusted list, but not a place where anybody publishes."""
    host = host.lower().strip(".")
    if any(host == h or host.endswith("." + h) for h in USER_CONTENT_HOSTS):
        return False
    parts = host.split(".")
    return any(".".join(parts[n:]) in TRUSTED_DOMAINS for n in range(len(parts) - 1))

