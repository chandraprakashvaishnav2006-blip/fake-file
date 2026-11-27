"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { scansApi } from "@/lib/api";
import { useAuthContext } from "@/app/providers";
import type { DuplicateMatch } from "@/lib/types";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui";

export default function DuplicatesPage() {
  const { id } = useParams<{ id: string }>();
  const { user, loading } = useAuthContext();
  const router = useRouter();
  const [matches, setMatches] = useState<DuplicateMatch[]>([]);
  const [fetching, setFetching] = useState(true);

  const fetchMatches = useCallback(() => {
    scansApi
      .duplicates(id)
      .then((data) => setMatches(data))
      .catch(() => {})
      .finally(() => setFetching(false));
  }, [id]);

  useEffect(() => {
    if (!loading && !user) router.push("/login");
  }, [user, loading, router]);

  useEffect(() => {
    if (user) fetchMatches();
  }, [user, fetchMatches]);

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 space-y-6">
      <Link
        href={`/scans/${id}`}
        className="inline-flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="h-4 w-4" /> Back to scan
      </Link>

      <h1 className="text-2xl font-bold">Duplicate Matches</h1>

      {fetching ? (
        <div className="space-y-3">
          {[...Array(3)].map((_, i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
      ) : matches.length === 0 ? (
        <Card>
          <CardContent className="pt-6">
            <p className="text-sm text-muted-foreground">No duplicate matches found.</p>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{matches.length} match(es) found</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Matched File</TableHead>
                  <TableHead>Match Type</TableHead>
                  <TableHead>Similarity</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {matches.map((m) => (
                  <TableRow key={m.id}>
                    <TableCell className="text-sm font-medium break-all">
                      {m.matched_filename}
                    </TableCell>
                    <TableCell>
                      <Badge variant={m.match_type === "exact" ? "high_risk" : "suspicious"}>
                        {m.match_type}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <div className="h-2 w-24 overflow-hidden rounded-full bg-secondary">
                          <div
                            className="h-full bg-primary"
                            style={{ width: `${m.similarity_pct}%` }}
                          />
                        </div>
                        <span className="text-sm tabular-nums">{m.similarity_pct.toFixed(1)}%</span>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
