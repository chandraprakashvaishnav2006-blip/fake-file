#!/usr/bin/env python3
"""
FileGuard CLI folder scanner.

Usage:
    python scan_folder.py --token <JWT> --folder /path/to/folder [--url http://...]

Walks the folder recursively, uploads allowed file types to the FileGuard API,
and prints live scan results.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

import httpx

ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".pdf", ".docx", ".txt", ".zip"}
DEFAULT_API = "http://localhost:8000/api"
MAX_SIZE_MB = 25


def upload_file(client: httpx.Client, path: Path, api_url: str) -> dict | None:
    """Upload *path* and return the scan dict or None on error."""
    size_mb = path.stat().st_size / (1024 * 1024)
    if size_mb > MAX_SIZE_MB:
        print(f"  ⚠ SKIP (>{MAX_SIZE_MB} MB): {path}")
        return None

    with path.open("rb") as fh:
        try:
            resp = client.post(
                f"{api_url}/files/upload",
                files={"file": (path.name, fh, "application/octet-stream")},
                timeout=60,
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPStatusError as exc:
            print(f"  ✗ Upload error ({exc.response.status_code}): {path.name}")
            return None
        except Exception as exc:  # noqa: BLE001
            print(f"  ✗ Upload failed: {exc}")
            return None


def poll_scan(client: httpx.Client, scan_id: str, api_url: str, timeout: int = 120) -> dict:
    """Poll GET /scans/{id} until status != processing/pending."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = client.get(f"{api_url}/scans/{scan_id}", timeout=10)
            resp.raise_for_status()
            data = resp.json()
            if data.get("status") not in {"pending", "processing"}:
                return data
        except Exception:  # noqa: BLE001
            pass
        time.sleep(2)
    return {"status": "timeout", "risk_score": None, "risk_level": None}


def level_icon(level: str) -> str:
    return {"safe": "✅", "suspicious": "⚠️ ", "high_risk": "🔴"}.get(level, "❓")


def main() -> None:
    parser = argparse.ArgumentParser(description="FileGuard CLI folder scanner")
    parser.add_argument("--token", required=True, help="JWT access token")
    parser.add_argument("--folder", required=True, help="Folder path to scan")
    parser.add_argument("--url", default=DEFAULT_API, help="API base URL")
    parser.add_argument(
        "--concurrency", type=int, default=4, help="Max concurrent uploads (default 4)"
    )
    args = parser.parse_args()

    folder = Path(args.folder)
    if not folder.is_dir():
        print(f"Error: {folder} is not a directory.", file=sys.stderr)
        sys.exit(1)

    headers = {"Authorization": f"Bearer {args.token}"}
    client = httpx.Client(base_url=args.url, headers=headers)

    # Collect files
    files = [
        p
        for p in folder.rglob("*")
        if p.is_file() and p.suffix.lower() in ALLOWED_EXTENSIONS
    ]
    print(f"FileGuard CLI — scanning {len(files)} file(s) in {folder}\n")

    results: list[tuple[Path, str, int | None, str | None]] = []
    for idx, path in enumerate(files, 1):
        rel = path.relative_to(folder)
        print(f"[{idx}/{len(files)}] Uploading {rel}…", end=" ", flush=True)
        resp_data = upload_file(client, path, args.url)
        if resp_data is None:
            results.append((path, "skip", None, None))
            continue

        scan_id: str = resp_data.get("scan_id", "")
        print(f"scan={scan_id[:8]}… polling…", end=" ", flush=True)
        scan = poll_scan(client, scan_id, args.url)
        level = scan.get("risk_level", "unknown")
        score = scan.get("risk_score")
        icon = level_icon(level)
        print(f"{icon} {level} ({score})")
        results.append((path, level, score, scan_id))

    print("\n─── Summary ───────────────────────────────")
    for path, level, score, scan_id in results:
        icon = level_icon(level) if level != "skip" else "⏭ "
        sid = f" scan={scan_id[:8]}" if scan_id else ""
        print(f"  {icon} [{score or '—':>3}]{sid}  {path.name}")

    high_risk = sum(1 for _, l, _, _ in results if l == "high_risk")
    suspicious = sum(1 for _, l, _, _ in results if l == "suspicious")
    print(
        f"\nTotal: {len(files)} scanned | {high_risk} high-risk | {suspicious} suspicious"
    )
    client.close()


if __name__ == "__main__":
    main()
