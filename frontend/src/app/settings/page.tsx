"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Save, Trash2 } from "lucide-react";
import { authApi } from "@/lib/api";
import { useAuthContext } from "@/app/providers";
import type { UserSettings } from "@/lib/types";
import { Button, Card, CardContent, CardHeader, CardTitle, Label, Skeleton } from "@/components/ui";

function SliderRow({
  label,
  value,
  min,
  max,
  step,
  hint,
  onChange,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  step: number;
  hint: string;
  onChange: (v: number) => void;
}) {
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <Label>{label}</Label>
        <span className="text-sm font-mono tabular-nums">{value}</span>
      </div>
      <input
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        className="w-full accent-primary"
      />
      <p className="text-xs text-muted-foreground">{hint}</p>
    </div>
  );
}

export default function SettingsPage() {
  const { user, loading, logout } = useAuthContext();
  const router = useRouter();
  const [settings, setSettings] = useState<UserSettings>({
    image_hamming_threshold: 10,
    text_similarity_threshold: 0.75,
    ela_sensitivity: "standard",
  });
  const [saved, setSaved] = useState(false);
  const [fetching, setFetching] = useState(true);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    if (!loading && !user) router.push("/login");
  }, [user, loading, router]);

  useEffect(() => {
    if (!user) return;
    if (user.settings_json) {
      setSettings(user.settings_json);
    }
    setFetching(false);
  }, [user]);

  const saveSettings = async () => {
    try {
      await authApi.updateSettings(settings);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch {
      alert("Failed to save settings.");
    }
  };

  const deleteAccount = async () => {
    if (!confirm("This will permanently delete your account and all data. Continue?")) return;
    setDeleting(true);
    try {
      await authApi.deleteAccount();
      logout();
      router.push("/");
    } catch {
      alert("Delete failed.");
      setDeleting(false);
    }
  };

  if (loading || fetching) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-10 space-y-6">
        <Skeleton className="h-8 w-32" />
        <Skeleton className="h-56 w-full" />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-2xl px-4 py-10 space-y-8">
      <h1 className="text-3xl font-bold">Settings</h1>

      {/* Detection thresholds */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Detection Thresholds</CardTitle>
        </CardHeader>
        <CardContent className="space-y-6">
          <SliderRow
            label="Hamming Distance Threshold (images)"
            value={settings.image_hamming_threshold}
            min={1}
            max={32}
            step={1}
            hint="Lower = stricter near-duplicate detection for images. Default: 10."
            onChange={(v) => setSettings((s) => ({ ...s, image_hamming_threshold: v }))}
          />
          <SliderRow
            label="Text Similarity Threshold"
            value={settings.text_similarity_threshold}
            min={0.1}
            max={1.0}
            step={0.05}
            hint="Minimum similarity ratio (0.1–1.0) to flag near-duplicate text/PDF/DOCX. Default: 0.75."
            onChange={(v) => setSettings((s) => ({ ...s, text_similarity_threshold: v }))}
          />
          <div className="space-y-2">
            <Label htmlFor="ela-sensitivity">ELA Sensitivity</Label>
            <select
              id="ela-sensitivity"
              value={settings.ela_sensitivity}
              onChange={(e) =>
                setSettings((s) => ({
                  ...s,
                  ela_sensitivity: e.target.value as UserSettings["ela_sensitivity"],
                }))
              }
              className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
            >
              <option value="low">Low</option>
              <option value="standard">Standard</option>
              <option value="high">High</option>
            </select>
            <p className="text-xs text-muted-foreground">
              Controls Error Level Analysis tamper sensitivity.
            </p>
          </div>

          <Button onClick={saveSettings} className="gap-2">
            <Save className="h-4 w-4" />
            {saved ? "Saved!" : "Save Settings"}
          </Button>
        </CardContent>
      </Card>

      {/* Danger zone */}
      <Card className="border-destructive/30">
        <CardHeader>
          <CardTitle className="text-base text-destructive">Danger Zone</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm text-muted-foreground">
            Deleting your account will permanently remove all uploaded files, scans, and data. This
            cannot be undone.
          </p>
          <Button
            variant="destructive"
            onClick={deleteAccount}
            disabled={deleting}
            className="gap-2"
          >
            <Trash2 className="h-4 w-4" />
            {deleting ? "Deleting…" : "Delete Account & All Data"}
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
