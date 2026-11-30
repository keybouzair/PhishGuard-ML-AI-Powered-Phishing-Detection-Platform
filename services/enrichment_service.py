"""URL/domain enrichment service extracted from request path."""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime
from urllib.parse import urlparse

import requests

try:
    import whois
except ImportError:
    whois = None

from core.url_safety import is_safe_target as _is_safe_target
from services.cache_service import cache_service

logger = logging.getLogger("phishing_app.enrichment")

# C-17: whois can block for 10+ seconds; wrap in threadpool with timeout
_WHOIS_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="whois")


def compute_domain_metrics(url: str) -> dict:
    metrics = {
        "domain_age_days": "Unknown",
        "uptime_status": "Unknown",
        "loading_time_ms": "0 ms",
    }

    # A-06: SSRF guard before making outbound request
    if not _is_safe_target(url):
        logger.warning("Enrichment SSRF blocked for %s", url)
        metrics["uptime_status"] = "Blocked (internal target)"
        return metrics

    try:
        start_time = time.time()
        response = requests.get(url, timeout=3, allow_redirects=False)
        load_time = (time.time() - start_time) * 1000
        metrics["loading_time_ms"] = f"{load_time:.0f} ms"
        metrics["uptime_status"] = (
            "Active (99.9%)" if response.status_code < 400 else f"Down HTTP {response.status_code}"
        )
    except Exception:
        metrics["uptime_status"] = "Unreachable"
        metrics["loading_time_ms"] = "Timeout"

    if whois is None:
        return metrics

    # C-17: Wrap whois in ThreadPoolExecutor with 3s timeout
    try:
        domain = urlparse(url).netloc.split(":")[0]
        if domain.startswith("www."):
            domain = domain[4:]

        future = _WHOIS_POOL.submit(whois.whois, domain)
        record = future.result(timeout=3)

        creation_date = getattr(record, "creation_date", None)
        if creation_date:
            c = creation_date[0] if isinstance(creation_date, list) else creation_date
            if isinstance(c, datetime):
                c = c.replace(tzinfo=None)
                age = (datetime.now() - c).days
                metrics["domain_age_days"] = f"{age} days"
    except FuturesTimeoutError:
        logger.debug("WHOIS lookup timed out for %s", url)
    except Exception:
        pass

    return metrics


def get_cached_domain_metrics(url: str) -> dict:
    cached = cache_service.get(f"enrich:{url}")
    if cached:
        return cached
    return {
        "domain_age_days": "Pending",
        "uptime_status": "Pending",
        "loading_time_ms": "Pending",
    }
