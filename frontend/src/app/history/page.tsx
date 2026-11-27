"use client";

import React, { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Search, ChevronLeft, ChevronRight, Trash2 } from "lucide-react";
import { scansApi, filesApi } from "@/lib/api";
import { useAuthContext } from "@/app/providers";
import type { ScanSummary, PaginatedResponse } from "@/lib/types";
import {
  Badge,
  Button,
  Card,
  CardContent,
  Input,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui";

const PAGE_SIZE = 20;

export default function HistoryPage() {
  const { user, loading } = useAuthContext();
  const router = useRouter();
  const [data, setData] = useState<PaginatedResponse<ScanSummary> | null>(null);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const [levelFilter, setLevelFilter] = useState("");
  const [fetching, setFetching] = useState(true);
  const debounce = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!loading && !user) router.push("/login");
  }, [user, loading, router]);

  const fetchData = React.useCallback((p: number, query: string, level: string) => {
    setFetching(true);
    scansApi
      .list({
        page: p,
        page_size: PAGE_SIZE,
        ...(query ? { q: query } : {}),
        ...(level ? { risk_level: level } : {}),
      })
      .then((result) => setData(result))
      .catch(() => {})
      .finally(() => setFetching(false));
  }, []);

  useEffect(() => {
    if (!user) return;
    if (debounce.current) clearTimeout(debounce.current);
    debounce.current = setTimeout(() => fetchData(page, q, levelFilter), 300);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user, page, q, levelFilter]);

  const deleteScan = async (fileId: string) => {
    if (!confirm("Delete this file and all scan data?")) return;
    try {
      await filesApi.deleteFile(fileId);
      fetchData(page, q, levelFilter);
    } catch {
      alert("Delete failed.");
    }
  };

  const totalPages = data ? Math.ceil(data.total / PAGE_SIZE) : 1;

  return (
    <div className="mx-auto max-w-6xl px-4 py-10 space-y-6">
      <h1 className="text-3xl font-bold">Scan History</h1>

      {/* Filters */}
      <div className="flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-48">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="Search filenames…"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setPage(1);
            }}
            className="pl-9"
          />
        </div>
        <select
          value={levelFilter}
          onChange={(e) => {
            setLevelFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-md border border-input bg-background px-3 py-2 text-sm"
        >
          <option value="">All levels</option>
          <option value="safe">Safe</option>
          <option value="suspicious">Suspicious</option>
          <option value="high_risk">High Risk</option>
        </select>
      </div>

      {/* Table */}
      <Card>
        <CardContent className="p-0">
          {fetching ? (
            <div className="space-y-3 p-6">
              {[...Array(5)].map((_, i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : !data || data.items.length === 0 ? (
            <div className="p-10 text-center text-sm text-muted-foreground">No scans found.</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Filename</TableHead>
                  <TableHead>Risk</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>Scanned</TableHead>
                  <TableHead></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.items.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      <Link
                        href={`/scans/${s.id}`}
                        className="font-medium hover:text-primary hover:underline truncate max-w-xs block"
                      >
                        {s.filename}
                      </Link>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          s.risk_level === "High Risk"
                            ? "high_risk"
                            : s.risk_level === "Suspicious"
                              ? "suspicious"
                              : "safe"
                        }
                      >
                        {s.risk_score} · {s.risk_level}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {(s.size / 1024).toFixed(1)} KB
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {new Date(s.created_at).toLocaleDateString()}
                    </TableCell>
                    <TableCell>
                      <button
                        onClick={() => deleteScan(s.file_id)}
                        className="text-muted-foreground hover:text-destructive"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Pagination */}
      {data && totalPages > 1 && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-muted-foreground">
            {data.total} results · Page {page} of {totalPages}
          </p>
          <div className="flex gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
            >
              <ChevronLeft className="h-4 w-4" />
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
