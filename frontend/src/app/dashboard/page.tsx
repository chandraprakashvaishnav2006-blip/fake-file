"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { useAuthContext } from "@/app/providers";
import DropzoneQueue from "@/components/DropzoneQueue";
import { Card, CardContent, CardHeader, CardTitle, Skeleton } from "@/components/ui";
import { scansApi } from "@/lib/api";
import type { ScanSummary } from "@/lib/types";

export default function DashboardPage() {
  const { user, token, loading } = useAuthContext();
  const router = useRouter();
  const [recent, setRecent] = useState<ScanSummary[]>([]);
  const [fetching, setFetching] = useState(true);

  useEffect(() => {
    if (!loading && !user) router.push("/login");
  }, [user, loading, router]);

  useEffect(() => {
    if (!user) return;
    scansApi
      .list({ page: 1, page_size: 5 })
      .then((data) => setRecent(data.items))
      .catch(() => {})
      .finally(() => setFetching(false));
  }, [user]);

  if (loading) {
    return (
      <div className="mx-auto max-w-4xl px-4 py-10 space-y-6">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-56 w-full" />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 space-y-8">
      <div>
        <h1 className="text-3xl font-bold">Upload Dashboard</h1>
        <p className="mt-1 text-muted-foreground">
          Drop files or select a folder — results update live.
        </p>
      </div>

      <DropzoneQueue token={token} onScanComplete={(id) => router.push(`/scans/${id}`)} />

      {/* Recent scans */}
      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Recent Scans</CardTitle>
        </CardHeader>
        <CardContent>
          {fetching ? (
            <div className="space-y-3">
              {[...Array(3)].map((_, i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : recent.length === 0 ? (
            <p className="text-sm text-muted-foreground">No scans yet. Upload a file above.</p>
          ) : (
            <div className="divide-y">
              {recent.map((s) => (
                <button
                  key={s.id}
                  onClick={() => router.push(`/scans/${s.id}`)}
                  className="flex w-full items-center justify-between py-3 text-left hover:bg-muted/30 px-2 rounded transition-colors"
                >
                  <span className="text-sm font-medium truncate max-w-xs">{s.filename}</span>
                  <span
                    className={`text-xs font-semibold uppercase ${
                      s.risk_level === "High Risk"
                        ? "text-red-400"
                        : s.risk_level === "Suspicious"
                          ? "text-yellow-400"
                          : "text-green-400"
                    }`}
                  >
                    {s.risk_level} · {s.risk_score}
                  </span>
                </button>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
