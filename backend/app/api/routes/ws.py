"""WebSocket route for real-time scan progress notifications."""

from __future__ import annotations

import asyncio
import json
import uuid

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import UnauthorizedError
from app.core.security import decode_token
from app.models.scan import Scan

router = APIRouter(tags=["websocket"])


def _snapshot(scan: Scan) -> dict:
    return {
        "scan_id": str(scan.id),
        "status": scan.status,
        "stage": scan.current_stage,
        "progress": scan.progress,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "error": scan.error_message,
    }


@router.websocket("/ws/scans/{scan_id}")
async def scan_progress_ws(
    websocket: WebSocket,
    scan_id: uuid.UUID,
    token: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> None:
    """Stream live scan progress updates over WebSocket using JWT query auth."""
    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        claims = decode_token(token, expected_type="access")
        user_id = uuid.UUID(claims["sub"])
    except (UnauthorizedError, ValueError, TypeError):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user_id:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    await websocket.send_json(_snapshot(scan))

    if scan.status in ("completed", "failed"):
        await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)
        return

    settings = get_settings()
    if settings.APP_ENV != "test" and not settings.USE_SYNC_PIPELINE:
        try:
            r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
            pubsub = r.pubsub()
            await pubsub.subscribe(f"scan_progress:{scan_id}")
            try:
                while True:
                    msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                    if msg and msg.get("data"):
                        payload = json.loads(msg["data"])
                        await websocket.send_json(payload)
                        if payload.get("status") in ("completed", "failed"):
                            break
                    else:
                        db.expire_all()
                        fresh = db.get(Scan, scan_id)
                        if fresh and fresh.status in ("completed", "failed"):
                            await websocket.send_json(_snapshot(fresh))
                            break
            finally:
                await pubsub.unsubscribe(f"scan_progress:{scan_id}")
                await pubsub.close()
                await r.close()
            await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)
            return
        except WebSocketDisconnect:
            return
        except Exception:
            pass

    # Polling fallback if Redis Pub/Sub is unavailable
    try:
        for _ in range(30):
            await asyncio.sleep(0.5)
            db.expire_all()
            fresh = db.get(Scan, scan_id)
            if fresh is None:
                break
            await websocket.send_json(_snapshot(fresh))
            if fresh.status in ("completed", "failed"):
                break
        await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)
    except WebSocketDisconnect:
        return
