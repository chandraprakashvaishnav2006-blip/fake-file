export interface UserSettings {
  image_hamming_threshold: number;
  text_similarity_threshold: number;
  ela_sensitivity: "low" | "standard" | "high";
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  settings_json: UserSettings;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

export interface UploadedFileScanItem {
  file_id: string;
  scan_id: string;
  filename: string;
  relative_path: string | null;
  size: number;
  sha256: string;
  status: string;
}

export interface UploadResponse {
  items: UploadedFileScanItem[];
  count: number;
}

export interface HashMatchItem {
  file_id: string;
  filename: string;
  relative_path: string | null;
  size: number;
  created_at: string;
}

export interface HashCheckResponse {
  matches: Record<string, HashMatchItem[]>;
}

export interface Finding {
  id: string;
  category: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  title: string;
  detail: Record<string, unknown>;
  score_impact: number;
  created_at: string;
}

export interface DuplicateMatch {
  id: string;
  matched_file_id: string;
  matched_filename: string;
  matched_relative_path: string | null;
  matched_size: number;
  matched_sha256: string;
  matched_created_at: string;
  match_type: string;
  similarity_pct: number;
  details: Record<string, unknown>;
}

export interface FileSummary {
  id: string;
  original_filename: string;
  sanitized_filename: string;
  relative_path: string | null;
  extension_claimed: string;
  mime_claimed: string;
  mime_real: string;
  size: number;
  sha256: string;
  created_at: string;
}

export interface ScanSummary {
  id: string;
  file_id: string;
  filename: string;
  relative_path: string | null;
  mime_real: string;
  size: number;
  sha256: string;
  status: "queued" | "processing" | "completed" | "failed";
  progress: number;
  current_stage: string;
  risk_score: number | null;
  risk_level: "Safe" | "Suspicious" | "High Risk" | null;
  duplicate_count: number;
  finding_count: number;
  created_at: string;
  completed_at: string | null;
}

export interface ScanDetail {
  id: string;
  status: "queued" | "processing" | "completed" | "failed";
  progress: number;
  current_stage: string;
  risk_score: number | null;
  risk_level: "Safe" | "Suspicious" | "High Risk" | null;
  metadata_json: Record<string, unknown> | null;
  ela_score: number | null;
  has_ela_heatmap: boolean;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  file: FileSummary;
  findings: Finding[];
  duplicate_matches: DuplicateMatch[];
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface ComparedFileInfo {
  filename: string;
  size: number;
  sha256: string;
  mime_real: string;
  is_spoofed: boolean;
}

export interface CompareResponse {
  exact_match: boolean;
  similarity_pct: number;
  match_type: string;
  verdict: string;
  details: Record<string, unknown>;
  file_a: ComparedFileInfo;
  file_b: ComparedFileInfo;
}

export interface ScanProgressEvent {
  scan_id: string;
  status: "queued" | "processing" | "completed" | "failed";
  stage: string;
  progress: number;
  risk_score: number | null;
  risk_level: "Safe" | "Suspicious" | "High Risk" | null;
  error?: string | null;
}
