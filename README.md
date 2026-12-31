<h1 align="center">🦉 OPhish</h1>

<p align="center"><b>Phishing & Smishing Detection Engine</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.9%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPhish/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OPhish is a detection engine for phishing, smishing, QRishing and email-based threats. It analyses individual URLs, bulk URL lists, SMS messages, .eml emails and QR-code images, scoring them with heuristic analysis and optional threat-intelligence APIs. Results can be exported as JSON, TXT or HTML.


## ✨ Features

- Analyses single URLs, bulk URL files, SMS messages, .eml emails and QR images
- Heuristic risk scoring with typosquatting, IDN/punycode homoglyph and entropy analysis
- Optional VirusTotal, Google Safe Browsing and AbuseIPDB integrations with graceful fallback
- **Trusted domains** — well-known services are not mistaken for their imitators; add your own. Places where anybody can publish (Google Sites, shared files …) are never trusted
- **Own blacklist and threat feeds** — text files with domains or URLs in `~/.config/ophish/feeds`
- What could not be checked is reported as not checked, never as a danger
- Threaded bulk scanning with a configurable thread count and minimum-score filter
- STDIN pipeline mode and a fast offline mode that skips network checks
- Self-contained **HTML**, JSON, CSV and TXT reports — for emails with headers, SPF/DMARC and every link — and an offline self-test


## ⚙️ Requirements

- **Linux**
- **Python 3.9+**; optional packages add features: `requests`, `dnspython`, `python-whois`, `beautifulsoup4`, `Pillow`, `pyzbar` with the system library `libzbar0` (each has a graceful fallback)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPhish.git
cd OPhish
pip install .          # installs the `OPhish` command
# or run it without installing:
python3 -m ophish
```

## 🚀 Usage

```bash
OPhish                                  # interactive menu
OPhish -u https://example.com
OPhish -f urls.txt --threads 10 --min-score 50
OPhish -e message.eml -o report.html
OPhish -f urls.txt --fast -o report.csv        # no page is opened
OPhish -u https://intranet.example --trust intranet.example
OPhish --self-test
OPhish --help

# without installing:
python3 -m ophish --help
```

## 🗂️ Project layout

A Python package (`ophish/`): `bridge`, `bulk`, `config`, `deps`, `email_analyzer`, `entry_point`, `export`, `htmlkit`, `intel`, `ioc`, `menu`, `modules`, `qr_analyzer`, `risk`, `sms_analyzer`, `ui`, `url_analyzer`, `utils`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPhish/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
