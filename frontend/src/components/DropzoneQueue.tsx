"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { Upload, FolderOpen, X, CheckCircle2, AlertTriangle, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { Progress } from "@/components/ui";
import { useScanProgress } from "@/hooks/useScanProgress";
import { api, extractErrorMessage } from "@/lib/api";
import type { AxiosProgressEvent } from "axios";

interface QueueEntry {
  id: string;
  file: File;
  status: "pending" | "uploading" | "scanning" | "done" | "error";
  progress: number;
  scanId: string | null;
  riskLevel: string | null;
  riskScore: number | null;
  errorMsg: string | null;
}

interface DropzoneQueueProps {
  token: string | null;
  onScanComplete?: (scanId: string) => void;
}

const ALLOWED_EXTENSIONS = ["jpg", "jpeg", "png", "webp", "pdf", "docx", "txt", "zip"];

function getExt(name: string): string {
  return name.split(".").pop()?.toLowerCase() ?? "";
}

function allowed(file: File): boolean {
  return ALLOWED_EXTENSIONS.includes(getExt(file.name));
}

function makeId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function QueueRow({
  entry,
  token,
  onDone,
  onRemove,
}: {
  entry: QueueEntry;
  token: string | null;
  onDone: (id: string, scanId: string, riskScore: number, riskLevel: string) => void;
  onRemove: (id: string) => void;
}) {
  const event = useScanProgress(entry.scanId, token);

  useEffect(() => {
    if (event?.status === "completed" && entry.scanId) {
      onDone(entry.id, entry.scanId, event.risk_score ?? 0, event.risk_level ?? "Safe");
    } else if (event?.status === "failed" && entry.scanId) {
      onDone(entry.id, entry.scanId, 0, "failed");
    }
  }, [event, entry.id, entry.scanId, onDone]);

  const wsProgress = event?.progress ?? 0;
  const displayProgress =
    entry.status === "scanning"
      ? Math.max(50, wsProgress)
      : entry.status === "done"
        ? 100
        : entry.progress;

  const isHighRisk = entry.riskLevel === "High Risk" || entry.riskLevel === "high_risk";
  const isSuspicious = entry.riskLevel === "Suspicious" || entry.riskLevel === "suspicious";

  const statusColor =
    entry.status === "done"
      ? isHighRisk
        ? "text-red-400"
        : isSuspicious
          ? "text-yellow-400"
          : "text-green-400"
      : entry.status === "error"
        ? "text-red-400"
        : "text-muted-foreground";

  return (
    <div className="flex items-center gap-3 rounded-lg border bg-card px-4 py-3">
      <div className="flex-1 min-w-0">
        <p className="truncate text-sm font-medium">{entry.file.name}</p>
        <p className={cn("text-xs mt-0.5", statusColor)}>
          {entry.status === "done"
            ? `Risk ${entry.riskScore} · ${entry.riskLevel}`
            : entry.status === "error"
              ? entry.errorMsg
              : entry.status === "scanning"
                ? event?.stage
                  ? `Scanning (${event.stage})…`
                  : "Scanning…"
                : entry.status === "uploading"
                  ? "Uploading…"
                  : "Pending"}
        </p>
        {entry.status !== "pending" && <Progress value={displayProgress} className="mt-2 h-1" />}
      </div>

      <div className="flex-shrink-0">
        {entry.status === "done" ? (
          isHighRisk ? (
            <AlertTriangle className="h-5 w-5 text-red-400" />
          ) : (
            <CheckCircle2 className="h-5 w-5 text-green-400" />
          )
        ) : entry.status === "error" ? (
          <AlertTriangle className="h-5 w-5 text-red-400" />
        ) : entry.status === "pending" ? (
          <button
            onClick={() => onRemove(entry.id)}
            className="text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          <Loader2 className="h-5 w-5 animate-spin text-primary" />
        )}
      </div>
    </div>
  );
}

export default function DropzoneQueue({ token, onScanComplete }: DropzoneQueueProps) {
  const [queue, setQueue] = useState<QueueEntry[]>([]);
  const [dragging, setDragging] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const uploadEntry = useCallback(async (entry: QueueEntry) => {
    try {
      const form = new FormData();
      form.append("files", entry.file);
      const { data } = await api.post<{ items: Array<{ scan_id: string }> }>(
        "/api/files/upload",
        form,
        {
          headers: { "Content-Type": "multipart/form-data" },
          onUploadProgress: (ev: AxiosProgressEvent) => {
            const pct = ev.total ? Math.round((ev.loaded / ev.total) * 50) : 10;
            setQueue((q) => q.map((x) => (x.id === entry.id ? { ...x, progress: pct } : x)));
          },
        }
      );
      const scanId = data.items?.[0]?.scan_id ?? null;
      if (!scanId) {
        throw new Error("No scan_id returned from server.");
      }
      setQueue((q) =>
        q.map((x) => (x.id === entry.id ? { ...x, status: "scanning", scanId, progress: 50 } : x))
      );
    } catch (err: unknown) {
      const msg = extractErrorMessage(err);
      setQueue((q) =>
        q.map((x) => (x.id === entry.id ? { ...x, status: "error", errorMsg: msg } : x))
      );
    }
  }, []);

  const addFiles = useCallback(
    (files: File[]) => {
      if (!files.length) return;
      const valid = files.filter(allowed);
      const rejected = files.length - valid.length;
      if (rejected > 0) {
        setNotice(
          `${rejected} file(s) skipped — allowed extensions: ${ALLOWED_EXTENSIONS.join(", ")}`
        );
      } else {
        setNotice(null);
      }
      if (!valid.length) return;

      const entries: QueueEntry[] = valid.map((f) => ({
        id: makeId(),
        file: f,
        status: "uploading",
        progress: 5,
        scanId: null,
        riskLevel: null,
        riskScore: null,
        errorMsg: null,
      }));
      setQueue((prev) => [...prev, ...entries]);
      entries.forEach((entry) => {
        void uploadEntry(entry);
      });
    },
    [uploadEntry]
  );

  const handleDone = useCallback(
    (id: string, scanId: string, riskScore: number, riskLevel: string) => {
      setQueue((q) =>
        q.map((x) =>
          x.id === id ? { ...x, status: "done", riskScore, riskLevel, progress: 100 } : x
        )
      );
      onScanComplete?.(scanId);
    },
    [onScanComplete]
  );

  const handleRemove = useCallback((id: string) => {
    setQueue((q) => q.filter((x) => x.id !== id));
  }, []);

  const pickFolder = useCallback(async () => {
    if (typeof window === "undefined") return;
    const picker = (window as unknown as Record<string, Function>).showDirectoryPicker;
    if (!picker) {
      alert("Folder picker is not supported in this browser. Use Chrome/Edge.");
      return;
    }
    try {
      const dir: FileSystemDirectoryHandle = await picker({ mode: "read" });
      const files: File[] = [];
      const walk = async (handle: FileSystemDirectoryHandle): Promise<void> => {
        const iter = (
          handle as unknown as { entries(): AsyncIterable<[string, FileSystemHandle]> }
        ).entries();
        for await (const [, entry] of iter) {
          if (entry.kind === "file") {
            const f: File = await (entry as FileSystemFileHandle).getFile();
            if (allowed(f)) files.push(f);
          } else if (entry.kind === "directory") {
            await walk(entry as FileSystemDirectoryHandle);
          }
        }
      };
      await walk(dir);
      addFiles(files);
    } catch {
      // user cancelled
    }
  }, [addFiles]);

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragging(false);
      const files = Array.from(e.dataTransfer.files);
      addFiles(files);
    },
    [addFiles]
  );

  return (
    <div className="space-y-4">
      <div
        className={cn(
          "relative flex flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed p-10 transition-colors",
          dragging
            ? "border-primary bg-primary/5"
            : "border-border hover:border-primary/50 hover:bg-muted/30"
        )}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
      >
        <Upload className="h-10 w-10 text-muted-foreground" />
        <p className="text-center text-sm text-muted-foreground">
          Drag & drop files here, or{" "}
          <button
            type="button"
            className="text-primary hover:underline"
            onClick={() => fileInputRef.current?.click()}
          >
            browse
          </button>
        </p>
        <p className="text-xs text-muted-foreground/70">
          Supported: jpg, png, webp, pdf, docx, txt, zip — max 25 MB
        </p>
        <input
          ref={fileInputRef}
          type="file"
          multiple
          accept=".jpg,.jpeg,.png,.webp,.pdf,.docx,.txt,.zip"
          className="hidden"
          onChange={(e) => {
            addFiles(Array.from(e.target.files ?? []));
            e.target.value = "";
          }}
        />

        <button
          type="button"
          onClick={pickFolder}
          className="mt-2 inline-flex items-center gap-2 rounded-md border border-border bg-background px-4 py-2 text-sm hover:bg-muted"
        >
          <FolderOpen className="h-4 w-4" />
          Scan Folder
        </button>
      </div>

      {notice && (
        <p className="rounded-md bg-yellow-500/10 px-3 py-2 text-xs text-yellow-400">{notice}</p>
      )}

      {queue.length > 0 && (
        <div className="space-y-2">
          {queue.map((entry) => (
            <QueueRow
              key={entry.id}
              entry={entry}
              token={token}
              onDone={handleDone}
              onRemove={handleRemove}
            />
          ))}
        </div>
      )}
    </div>
  );
}
