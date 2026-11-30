"""Unified lexical URL feature pipeline used by both training and inference.

This module is the single source of truth for URL feature extraction.
All features are purely lexical (zero network/DNS I/O) for sub-millisecond
deterministic inference and SSRF safety.
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlparse

import pandas as pd

FEATURE_NAMES = [
    "URL_Length",
    "Host_Length",
    "Path_Length",
    "Query_Length",
    "URL_Depth",
    "TinyURL",
    "Prefix/Suffix",
    "No_Of_Dots",
    "Subdomain_Count",
    "Sensitive_Words",
    "Is_HTTPS",
    "Suspicious_TLD",
    "Has_IP",
    "Has_At_Symbol",
    "Has_Punycode",
    "Digit_Ratio",
    "Special_Char_Ratio",
    "URL_Entropy",
]

SHORTENER_DOMAINS = frozenset({
    "bit.ly",
    "goo.gl",
    "tinyurl.com",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "qrco.de",
    "q-r.to",
    "l.ead.me",
    "tiny.cc",
    "shorturl.at",
})

SENSITIVE_WORDS = (
    "login",
    "bank",
    "update",
    "security",
    "verify",
    "account",
    "signin",
    "password",
    "confirm",
    "suspend",
    "wallet",
    "billing",
    "paypal",
    "webscr",
)

SUSPICIOUS_TLDS = frozenset({
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "pw",
    "cc",
    "top",
    "click",
    "work",
    "club",
    "cfd",
    "icu",
})

_MULTI_PART_SUFFIXES = frozenset({
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.in",
    "co.jp",
    "com.br",
    "com.cn",
})

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SPECIAL_CHARS = frozenset("@-_~?=&%$")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_host_parts(hostname: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, tld) offline without network calls."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or _IPV4_RE.match(host):
        return "", host, ""

    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) < 2:
        return "", host, ""

    last_two = f"{labels[-2]}.{labels[-1]}"
    if len(labels) >= 3 and last_two in _MULTI_PART_SUFFIXES:
        tld = last_two
        reg_label = labels[-3]
        sub_labels = labels[:-3]
    else:
        tld = labels[-1]
        reg_label = labels[-2]
        sub_labels = labels[:-2]

    registered_domain = f"{reg_label}.{tld}" if tld else reg_label
    subdomain = ".".join(sub_labels)
    return subdomain, registered_domain, tld


def extract_feature_vector(url: str) -> list[float]:
    """Extract canonical lexical URL feature vector matching ``FEATURE_NAMES``."""
    raw = str(url).strip()
    u_lower = raw.lower()
    parsed = urlparse(u_lower)

    host = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    subdomain, registered_domain, tld = extract_host_parts(host)

    f_url_length = float(len(raw))
    f_host_length = float(len(host))
    f_path_length = float(len(path))
    f_query_length = float(len(query))
    f_url_depth = float(sum(1 for seg in path.split("/") if seg))
    f_is_tiny_url = 1.0 if registered_domain in SHORTENER_DOMAINS else 0.0
    f_prefix_suffix = 1.0 if "-" in registered_domain else 0.0
    f_num_dots = float(host.count("."))
    f_subdomain_count = float(len([s for s in subdomain.split(".") if s])) if subdomain else 0.0
    f_sensitive_words = float(sum(1 for w in SENSITIVE_WORDS if w in u_lower))
    f_is_https = 1.0 if parsed.scheme == "https" else 0.0
    f_suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    f_has_ip = 1.0 if _IPV4_RE.match(host) else 0.0
    f_has_at = 1.0 if "@" in parsed.netloc else 0.0
    f_has_punycode = 1.0 if "xn--" in host else 0.0
    denom = max(len(raw), 1)
    f_digit_ratio = sum(1 for c in raw if c.isdigit()) / denom
    f_special_ratio = sum(1 for c in raw if c in _SPECIAL_CHARS) / denom
    f_entropy = _shannon_entropy(u_lower)

    return [
        f_url_length,
        f_host_length,
        f_path_length,
        f_query_length,
        f_url_depth,
        f_is_tiny_url,
        f_prefix_suffix,
        f_num_dots,
        f_subdomain_count,
        f_sensitive_words,
        f_is_https,
        f_suspicious_tld,
        f_has_ip,
        f_has_at,
        f_has_punycode,
        f_digit_ratio,
        f_special_ratio,
        f_entropy,
    ]


def build_feature_frame(url: str) -> pd.DataFrame:
    """Build a one-row DataFrame with canonical feature names."""
    return pd.DataFrame([extract_feature_vector(url)], columns=FEATURE_NAMES)
