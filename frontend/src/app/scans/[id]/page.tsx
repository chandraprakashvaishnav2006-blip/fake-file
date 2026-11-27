"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import Link from "next/link";
import { AlertTriangle, CheckCircle2, Download, Info, RefreshCw, Copy } from "lucide-react";
import { scansApi, filesApi } from "@/lib/api";
import { useAuthContext } from "@/app/providers";
import RiskGauge from "@/components/RiskGauge";
import ElaSlider from "@/components/ElaSlider";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Progress,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui";
import { useScanProgress } from "@/hooks/useScanProgress";
import type { ScanDetail, Finding } from "@/lib/types";

const SEVERITY_VARIANT: Record<string, "safe" | "suspicious" | "high_risk" | "outline"> = {
  info: "outline",
  low: "safe",
  medium: "suspicious",
  high: "high_risk",
  critical: "high_risk",
};

function riskLevelVariant(level: string | null): "safe" | "suspicious" | "high_risk" {
  if (!level) return "safe";
  const lower = level.toLowerCase().replace(/\s+/g, "_");
  if (lower === "high_risk" || lower === "high risk") return "high_risk";
  if (lower === "suspicious") return "suspicious";
  return "safe";
}

export default function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user, token, loading } = useAuthContext();
  const router = useRouter();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [fetching, setFetching] = useState(true);
  const [copied, setCopied] = useState(false);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [elaUrl, setElaUrl] = useState<string | null>(null);

  const wsEvent = useScanProgress(
    scan?.status === "processing" || scan?.status === "queued" ? id : null,
    token
  );

  const fetchScan = useCallback(() => {
    scansApi
      .detail(id)
      .then((data) => setScan(data))
      .catch(() => {})
      .finally(() => setFetching(false));
  }, [id]);

  useEffect(() => {
    if (!loading && !user) router.push("/login");
  }, [user, loading, router]);

  useEffect(() => {
    if (user) fetchScan();
  }, [user, fetchScan]);

  useEffect(() => {
    if (wsEvent?.status === "completed") fetchScan();
  }, [wsEvent, fetchScan]);

  useEffect(() => {
    if (!scan?.has_ela_heatmap || !scan.file.mime_real.startsWith("image/")) return;
    let active = true;
    let pUrl: string | null = null;
    let eUrl: string | null = null;
    Promise.all([filesApi.fetchPreviewObjectUrl(scan.file.id), scansApi.fetchElaObjectUrl(scan.id)])
      .then(([p, e]) => {
        if (!active) {
          URL.revokeObjectURL(p);
          URL.revokeObjectURL(e);
          return;
        }
        pUrl = p;
        eUrl = e;
        setPreviewUrl(p);
        setElaUrl(e);
      })
      .catch(() => {});
    return () => {
      active = false;
      if (pUrl) URL.revokeObjectURL(pUrl);
      if (eUrl) URL.revokeObjectURL(eUrl);
    };
  }, [scan?.id, scan?.file.id, scan?.file.mime_real, scan?.has_ela_heatmap]);

  if (loading || fetching) {
    return (
      <div className="mx-auto max-w-4xl px-4 py-10 space-y-6">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="mx-auto max-w-4xl px-4 py-20 text-center">
        <p className="text-muted-foreground">Scan not found.</p>
      </div>
    );
  }

  const isProcessing = scan.status === "processing" || scan.status === "queued";
  const rlv = riskLevelVariant(scan.risk_level);
  const f = scan.file;

  const copySha = () => {
    navigator.clipboard.writeText(f.sha256).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  };

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 space-y-8">
      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold break-all">{f.original_filename}</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Scan ID: {scan.id} · {new Date(scan.created_at).toLocaleString()}
          </p>
        </div>
        <div className="flex gap-2">
          {!isProcessing && (
            <button
              onClick={() =>
                scansApi.downloadReportPdf(id, `fileguard_report_${f.original_filename}.pdf`)
              }
              className="inline-flex items-center gap-2 rounded-md border px-3 py-2 text-sm hover:bg-muted"
            >
              <Download className="h-4 w-4" /> Report
            </button>
          )}
          <button
            onClick={fetchScan}
            className="inline-flex items-center gap-2 rounded-md border px-3 py-2 text-sm hover:bg-muted"
          >
            <RefreshCw className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Live progress bar during scan */}
      {isProcessing && (
        <Card>
          <CardContent className="pt-6 space-y-3">
            <div className="flex items-center gap-3">
              <RefreshCw className="h-5 w-5 animate-spin text-primary" />
              <span className="text-sm font-medium">{scan.current_stage || "Scanning…"}</span>
            </div>
            <Progress value={wsEvent?.progress ?? scan.progress ?? 0} />
          </CardContent>
        </Card>
      )}

      {/* Risk gauge + summary */}
      {!isProcessing && (
        <Card>
          <CardContent className="flex flex-col items-center gap-6 pt-6 sm:flex-row">
            <RiskGauge score={scan.risk_score ?? 0} level={rlv} size={180} />
            <div className="space-y-3 flex-1">
              <div className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
                {(
                  [
                    ["MIME (declared)", f.mime_claimed],
                    ["MIME (actual)", f.mime_real],
                    ["Size", `${(f.size / 1024).toFixed(1)} KB`],
                    ["Status", scan.status],
                  ] as const
                ).map(([k, v]) => (
                  <React.Fragment key={k}>
                    <span className="text-muted-foreground">{k}</span>
                    <span className="font-mono text-xs break-all">{v}</span>
                  </React.Fragment>
                ))}
              </div>
              <div className="flex items-center gap-2 text-xs font-mono text-muted-foreground break-all">
                SHA-256: {f.sha256.slice(0, 16)}…
                <button onClick={copySha} className="hover:text-foreground">
                  <Copy className="h-3 w-3" />
                </button>
                {copied && <span className="text-green-400">Copied!</span>}
              </div>
              <Link href={`/scans/${id}/duplicates`}>
                <button className="mt-2 text-sm text-primary hover:underline">
                  View duplicate matches →
                </button>
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ELA heatmap slider */}
      {scan.has_ela_heatmap && f.mime_real.startsWith("image/") && previewUrl && elaUrl && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Error Level Analysis (ELA)</CardTitle>
          </CardHeader>
          <CardContent>
            <ElaSlider originalSrc={previewUrl} elaSrc={elaUrl} className="max-h-96" />
            <p className="mt-2 text-xs text-muted-foreground">
              Drag the slider to compare the original image with its ELA heatmap. Bright areas
              indicate potential tampering.
            </p>
          </CardContent>
        </Card>
      )}

      {/* Findings */}
      {!isProcessing && scan.findings.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Findings ({scan.findings.length})</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Category</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scan.findings.map((fd: Finding) => (
                  <TableRow key={fd.id}>
                    <TableCell className="text-xs font-mono">{fd.category}</TableCell>
                    <TableCell>
                      <Badge variant={SEVERITY_VARIANT[fd.severity] ?? "outline"}>
                        {fd.severity}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <p className="text-sm font-medium">{fd.title}</p>
                      {fd.detail && Object.keys(fd.detail).length > 0 && (
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          {JSON.stringify(fd.detail)}
                        </p>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {!isProcessing && scan.findings.length === 0 && (
        <Card>
          <CardContent className="flex items-center gap-3 pt-6">
            {rlv === "safe" ? (
              <CheckCircle2 className="h-6 w-6 text-green-400" />
            ) : (
              <Info className="h-6 w-6 text-muted-foreground" />
            )}
            <p className="text-sm text-muted-foreground">No suspicious findings detected.</p>
          </CardContent>
        </Card>
      )}

      {/* Disclaimer */}
      <div className="flex items-start gap-2 rounded-lg border border-yellow-500/20 bg-yellow-500/5 p-4 text-xs text-muted-foreground">
        <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0 text-yellow-500" />
        Detection is probabilistic — results are indicators, not proof.
      </div>
    </div>
  );
}
