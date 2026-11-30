"""Shared URL & SSRF safety validation helpers."""

from __future__ import annotations

import ipaddress
import logging
import socket
from urllib.parse import urlparse

logger = logging.getLogger("security")


def is_safe_target(url: str) -> bool:
    """Validate that a URL uses http/https and resolves only to public IPs.

    Blocks private, loopback, link-local, reserved, multicast, and unspecified IPs.
    """
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            logger.warning("SSRF check: rejected scheme %r", parsed.scheme)
            return False

        hostname = parsed.hostname
        if not hostname:
            return False

        for _fam, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            ip = ipaddress.ip_address(sockaddr[0])
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            ):
                logger.warning(
                    "SSRF check: rejected %s -> %s (private/reserved)",
                    hostname,
                    ip,
                )
                return False
        return True
    except Exception as e:
        logger.warning("SSRF check: error resolving %r: %s", url, e)
        return False
