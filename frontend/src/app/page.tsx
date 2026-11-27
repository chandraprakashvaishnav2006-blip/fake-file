"use client";

import React from "react";
import Link from "next/link";
import { Shield, Zap, GitCompare, FolderSearch, ArrowRight } from "lucide-react";
import { Button } from "@/components/ui";
import { useAuthContext } from "@/app/providers";

const features = [
  {
    icon: Shield,
    title: "Fake File Detection",
    desc: "Detect extension spoofing, EXIF anomalies, Error Level Analysis heatmaps, PDF JS/launch actions, and high-entropy payloads.",
    color: "text-blue-400",
  },
  {
    icon: Zap,
    title: "Duplicate Detection",
    desc: "SHA-256 exact matches, perceptual image hashing (pHash+dHash), and SimHash/MinHash LSH for near-duplicate text and PDFs.",
    color: "text-purple-400",
  },
  {
    icon: GitCompare,
    title: "Side-by-Side Compare",
    desc: "Upload any two files and get a similarity score with detailed breakdown — images, text, PDFs and DOCX all supported.",
    color: "text-cyan-400",
  },
  {
    icon: FolderSearch,
    title: "Folder Scanner",
    desc: "Scan entire folders on your PC (Browser File System Access API) or via the CLI tool — no data leaves your machine until upload.",
    color: "text-emerald-400",
  },
];

export default function LandingPage() {
  const { user } = useAuthContext();

  return (
    <div className="flex flex-col">
      {/* Hero */}
      <section className="relative flex min-h-[85vh] flex-col items-center justify-center overflow-hidden px-4 text-center">
        {/* Background gradient blobs */}
        <div className="pointer-events-none absolute inset-0 overflow-hidden">
          <div className="absolute -top-32 left-1/4 h-96 w-96 rounded-full bg-primary/20 blur-3xl" />
          <div className="absolute bottom-0 right-1/4 h-80 w-80 rounded-full bg-purple-500/15 blur-3xl" />
        </div>

        <div className="relative z-10 max-w-3xl space-y-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-primary/30 bg-primary/10 px-4 py-1.5 text-sm text-primary">
            <Shield className="h-4 w-4" />
            Production-grade file forensics
          </div>

          <h1 className="text-5xl font-extrabold leading-tight tracking-tight sm:text-6xl">
            Detect{" "}
            <span className="bg-gradient-to-r from-primary to-purple-400 bg-clip-text text-transparent">
              Fake
            </span>{" "}
            &{" "}
            <span className="bg-gradient-to-r from-cyan-400 to-primary bg-clip-text text-transparent">
              Duplicate
            </span>{" "}
            Files
          </h1>

          <p className="mx-auto max-w-xl text-lg text-muted-foreground">
            FileGuard combines magic-byte validation, perceptual hashing, Error Level Analysis, and
            entropy forensics to surface tampered, spoofed, and duplicate files — with explainable
            risk scores.
          </p>

          <div className="flex flex-wrap items-center justify-center gap-4">
            {user ? (
              <Link href="/dashboard">
                <Button size="lg" className="gap-2">
                  Go to Dashboard <ArrowRight className="h-4 w-4" />
                </Button>
              </Link>
            ) : (
              <>
                <Link href="/register">
                  <Button size="lg" className="gap-2">
                    Get Started Free <ArrowRight className="h-4 w-4" />
                  </Button>
                </Link>
                <Link href="/login">
                  <Button size="lg" variant="outline">
                    Sign In
                  </Button>
                </Link>
              </>
            )}
          </div>

          <p className="text-xs text-muted-foreground/60">
            Detection is probabilistic — results are indicators, not proof.
          </p>
        </div>
      </section>

      {/* Features */}
      <section className="bg-muted/30 py-20 px-4">
        <div className="mx-auto max-w-6xl">
          <h2 className="mb-12 text-center text-3xl font-bold">What FileGuard Detects</h2>
          <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {features.map(({ icon: Icon, title, desc, color }) => (
              <div
                key={title}
                className="rounded-xl border bg-card p-6 shadow-sm transition-shadow hover:shadow-md"
              >
                <Icon className={`mb-4 h-8 w-8 ${color}`} />
                <h3 className="mb-2 font-semibold">{title}</h3>
                <p className="text-sm text-muted-foreground">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Risk score legend */}
      <section className="py-20 px-4">
        <div className="mx-auto max-w-2xl text-center space-y-6">
          <h2 className="text-3xl font-bold">Explainable Risk Scores</h2>
          <p className="text-muted-foreground">
            Every scan produces a 0–100 risk score with categorised findings — so you always know
            why a file was flagged.
          </p>
          <div className="flex flex-wrap justify-center gap-4">
            {[
              { label: "Safe", range: "0–30", bg: "bg-green-500/15", text: "text-green-400" },
              {
                label: "Suspicious",
                range: "31–60",
                bg: "bg-yellow-500/15",
                text: "text-yellow-400",
              },
              { label: "High Risk", range: "61–100", bg: "bg-red-500/15", text: "text-red-400" },
            ].map(({ label, range, bg, text }) => (
              <div key={label} className={`rounded-xl ${bg} px-8 py-6`}>
                <p className={`text-2xl font-bold ${text}`}>{label}</p>
                <p className="text-sm text-muted-foreground">{range}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t py-8 text-center text-sm text-muted-foreground">
        FileGuard © {new Date().getFullYear()} — Detection is probabilistic; results are indicators,
        not legal proof.
      </footer>
    </div>
  );
}
