"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { ScanProgressEvent } from "@/lib/types";

const WS_BASE = (process.env.NEXT_PUBLIC_WS_URL ?? "ws://localhost:8000") + "/ws/scans";

export function useScanProgress(scanId: string | null, token: string | null) {
  const [event, setEvent] = useState<ScanProgressEvent | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const doneRef = useRef(false);

  const connect = useCallback(() => {
    if (!scanId || !token || doneRef.current) return;
    const url = `${WS_BASE}/${scanId}?token=${encodeURIComponent(token)}`;
    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data) as ScanProgressEvent;
        if (data.status === "completed" || data.status === "failed") {
          doneRef.current = true;
        }
        setEvent(data);
      } catch {
        // ignore malformed
      }
    };

    ws.onerror = () => ws.close();
    ws.onclose = () => {
      if (!doneRef.current && wsRef.current === ws) {
        setTimeout(() => {
          if (!doneRef.current && wsRef.current === ws) {
            connect();
          }
        }, 1500);
      }
    };
  }, [scanId, token]);

  useEffect(() => {
    doneRef.current = false;
    connect();
    return () => {
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connect]);

  return event;
}
