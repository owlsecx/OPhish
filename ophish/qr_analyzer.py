from .deps import Any, Dict
from .config import PIL_mod, pyzbar_mod
from .url_analyzer import URLAnalyser

# ══════════════════════════════════════════════════════════════════════════════
#   QR CODE ANALYSER
# ══════════════════════════════════════════════════════════════════════════════

class QRAnalyser:
    """
    Decodes QR codes from image files and analyses decoded URLs/text.
    Requires: pip install Pillow pyzbar
    Detects QRishing (QR codes leading to phishing pages).
    """

    def __init__(self):
        self.url_analyser = URLAnalyser()

    def analyse_image(self, path: str, deep: bool = True) -> dict:
        result: Dict[str, Any] = {
            "path": path, "decoded": [], "analyses": [], "error": None,
        }
        if not PIL_mod or not pyzbar_mod:
            result["error"] = (
                "Missing dependencies: pip install Pillow pyzbar, and the library libzbar0"
            )
            return result
        try:
            from PIL import Image
            from pyzbar.pyzbar import decode
            img   = Image.open(path)
            codes = decode(img)
            if not codes:
                result["error"] = "No QR code detected in image"
                return result
            for code in codes:
                data = "".join(c if c.isprintable() else " " for c in code.data.decode("utf-8", errors="replace")).strip()
                result["decoded"].append(data)
                if data.lower().startswith(("http://", "https://", "www.")):
                    analysis = self.url_analyser.analyse(data, deep)
                    result["analyses"].append(analysis)
                else:
                    result["analyses"].append({
                        "input_url":  data,
                        "kind":       "qr-text",
                        "verdict":    "TEXT",
                        "risk_score": 0,
                        "findings":   [],
                    })
        except Exception as e:
            result["error"] = str(e)
        return result
