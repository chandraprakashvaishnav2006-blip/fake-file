"""Optional ClamAV malware scanner behind ENABLE_CLAMAV feature flag."""

from __future__ import annotations

import logging
import socket
import struct

from app.core.config import get_settings
from app.services.types import RawFinding

logger = logging.getLogger(__name__)


def scan_bytes_with_clamav(data: bytes) -> list[RawFinding]:
    """Stream bytes to clamd via INSTREAM when ENABLE_CLAMAV=true; otherwise no-op."""
    settings = get_settings()
    if not settings.ENABLE_CLAMAV:
        return []

    try:
        with socket.create_connection(
            (settings.CLAMAV_HOST, settings.CLAMAV_PORT), timeout=10
        ) as sock:
            sock.sendall(b"zINSTREAM\x00")
            chunk_size = 65536
            for offset in range(0, len(data), chunk_size):
                chunk = data[offset : offset + chunk_size]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            response = sock.recv(4096).decode("utf-8", errors="replace").strip("\x00\n ")
    except Exception as exc:
        logger.warning("ClamAV scan unavailable: %s", exc)
        return []

    if "FOUND" in response:
        signature = response.replace("stream:", "").replace("FOUND", "").strip()
        return [
            RawFinding(
                rule_code="malware.clamav_detected",
                category="malware",
                severity="critical",
                title=f"Malware signature detected by ClamAV ({signature})",
                detail={"signature": signature, "raw_response": response},
            )
        ]
    return []
