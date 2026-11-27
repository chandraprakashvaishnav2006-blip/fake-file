"use client";

import React, { useEffect, useRef } from "react";
import { cn } from "@/lib/utils";

interface RiskGaugeProps {
  score: number; // 0-100
  level: "safe" | "suspicious" | "high_risk";
  size?: number;
  className?: string;
}

const LEVEL_COLORS: Record<string, string> = {
  safe: "#22c55e",
  suspicious: "#f59e0b",
  high_risk: "#ef4444",
};

const LEVEL_LABELS: Record<string, string> = {
  safe: "Safe",
  suspicious: "Suspicious",
  high_risk: "High Risk",
};

export default function RiskGauge({ score, level, size = 160, className }: RiskGaugeProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const color = LEVEL_COLORS[level] ?? "#6b7280";
  const label = LEVEL_LABELS[level] ?? level;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;
    ctx.scale(dpr, dpr);

    const cx = size / 2;
    const cy = size / 2;
    const r = size * 0.38;
    const startAngle = Math.PI * 0.75;
    const fullArc = Math.PI * 1.5;

    // Background arc
    ctx.clearRect(0, 0, size, size);
    ctx.beginPath();
    ctx.arc(cx, cy, r, startAngle, startAngle + fullArc);
    ctx.lineWidth = size * 0.1;
    ctx.strokeStyle = "rgba(255,255,255,0.08)";
    ctx.lineCap = "round";
    ctx.stroke();

    // Filled arc
    const filled = startAngle + fullArc * (Math.min(100, Math.max(0, score)) / 100);
    ctx.beginPath();
    ctx.arc(cx, cy, r, startAngle, filled);
    ctx.lineWidth = size * 0.1;
    ctx.strokeStyle = color;
    ctx.lineCap = "round";
    ctx.stroke();
  }, [score, level, size, color]);

  return (
    <div className={cn("relative flex flex-col items-center", className)}>
      <canvas ref={canvasRef} style={{ width: size, height: size }} />
      <div
        className="absolute inset-0 flex flex-col items-center justify-center"
        style={{ top: "8%" }}
      >
        <span className="text-4xl font-bold tabular-nums" style={{ color }}>
          {score}
        </span>
        <span className="mt-1 text-xs font-medium uppercase tracking-widest text-muted-foreground">
          {label}
        </span>
      </div>
    </div>
  );
}
