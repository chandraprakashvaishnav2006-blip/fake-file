"use client";

import React, { useCallback, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Upload, GitCompare, AlertTriangle } from "lucide-react";
import { compareApi } from "@/lib/api";
import { useAuthContext } from "@/app/providers";
import type { CompareResponse } from "@/lib/types";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle } from "@/components/ui";

function FileDrop({
  label,
  file,
  onFile,
}: {
  label: string;
  file: File | null;
  onFile: (f: File) => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  const [drag, setDrag] = useState(false);
  return (
    <div
      className={`flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed p-8 cursor-pointer transition-colors ${
        drag ? "border-primary bg-primary/5" : "border-border hover:border-primary/50"
      }`}
      onDragOver={(e) => {
        e.preventDefault();
        setDrag(true);
      }}
      onDragLeave={() => setDrag(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDrag(false);
        const f = e.dataTransfer.files[0];
        if (f) onFile(f);
      }}
      onClick={() => ref.current?.click()}
    >
      <Upload className="h-8 w-8 text-muted-foreground" />
      <p className="text-sm font-medium">{label}</p>
      {file ? (
        <p className="text-xs text-primary truncate max-w-xs">{file.name}</p>
      ) : (
        <p className="text-xs text-muted-foreground">Drop or click to select</p>
      )}
      <input
        ref={ref}
        type="file"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) onFile(f);
        }}
      />
    </div>
  );
}

export default function ComparePage() {
  const { user, loading } = useAuthContext();
  const router = useRouter();
  const [fileA, setFileA] = useState<File | null>(null);
  const [fileB, setFileB] = useState<File | null>(null);
  const [result, setResult] = useState<CompareResponse | null>(null);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  React.useEffect(() => {
    if (!loading && !user) router.push("/login");
  }, [user, loading, router]);

  const compare = useCallback(async () => {
    if (!fileA || !fileB) return;
    setError(null);
    setResult(null);
    setComparing(true);
    try {
      const data = await compareApi.compare(fileA, fileB);
      setResult(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Compare failed");
    } finally {
      setComparing(false);
    }
  }, [fileA, fileB]);

  return (
    <div className="mx-auto max-w-3xl px-4 py-10 space-y-8">
      <div>
        <h1 className="text-3xl font-bold">File Compare Tool</h1>
        <p className="mt-1 text-muted-foreground">Upload two files to compare their similarity.</p>
      </div>

      <div className="grid gap-6 sm:grid-cols-2">
        <FileDrop label="File A" file={fileA} onFile={setFileA} />
        <FileDrop label="File B" file={fileB} onFile={setFileB} />
      </div>

      <div className="flex justify-center">
        <Button
          size="lg"
          disabled={!fileA || !fileB || comparing}
          onClick={compare}
          className="gap-2"
        >
          <GitCompare className="h-5 w-5" />
          {comparing ? "Comparing…" : "Compare Files"}
        </Button>
      </div>

      {error && (
        <div className="rounded-lg bg-destructive/10 p-4 text-sm text-destructive">{error}</div>
      )}

      {result && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Comparison Result</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center gap-4">
              <div className="text-5xl font-bold tabular-nums text-primary">
                {result.similarity_pct.toFixed(1)}%
              </div>
              <div>
                <p className="text-sm text-muted-foreground">Similarity</p>
                <Badge
                  variant={
                    result.verdict === "exact_duplicate"
                      ? "high_risk"
                      : result.verdict === "near_duplicate"
                        ? "suspicious"
                        : "safe"
                  }
                  className="mt-1"
                >
                  {result.verdict.replace(/_/g, " ")}
                </Badge>
              </div>
            </div>

            {/* Detail breakdown */}
            {result.details && Object.keys(result.details).length > 0 && (
              <div className="rounded-lg bg-muted/30 p-4 font-mono text-xs space-y-1">
                {Object.entries(result.details).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-4">
                    <span className="text-muted-foreground">{k}</span>
                    <span>{String(v)}</span>
                  </div>
                ))}
              </div>
            )}

            <div className="flex items-start gap-2 rounded-lg border border-yellow-500/20 bg-yellow-500/5 p-3 text-xs text-muted-foreground">
              <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0 text-yellow-500" />
              Detection is probabilistic — results are indicators, not proof.
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
