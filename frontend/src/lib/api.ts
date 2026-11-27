import axios, { AxiosError, InternalAxiosRequestConfig } from "axios";
import type {
  CompareResponse,
  DuplicateMatch,
  HashCheckResponse,
  PaginatedResponse,
  ScanDetail,
  ScanSummary,
  TokenResponse,
  UploadResponse,
  User,
  UserSettings,
} from "./types";

export const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
export const WS_BASE_URL = process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:8000";

const ACCESS_KEY = "fg_access_token";
const REFRESH_KEY = "fg_refresh_token";

export function getStoredAccessToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(ACCESS_KEY);
}

export function getStoredRefreshToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(REFRESH_KEY);
}

export function setStoredTokens(access: string, refresh: string): void {
  if (typeof window === "undefined") return;
  localStorage.setItem(ACCESS_KEY, access);
  localStorage.setItem(REFRESH_KEY, refresh);
}

export function clearStoredTokens(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 60000,
});

api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = getStoredAccessToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let refreshPromise: Promise<string | null> | null = null;

async function refreshAccessToken(): Promise<string | null> {
  const refresh = getStoredRefreshToken();
  if (!refresh) return null;
  try {
    const res = await axios.post<TokenResponse>(`${API_BASE_URL}/api/auth/refresh`, {
      refresh_token: refresh,
    });
    setStoredTokens(res.data.access_token, res.data.refresh_token);
    return res.data.access_token;
  } catch {
    clearStoredTokens();
    return null;
  }
}

api.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    const original = error.config as InternalAxiosRequestConfig & { _retry?: boolean };
    if (error.response?.status === 401 && original && !original._retry) {
      original._retry = true;
      if (!refreshPromise) {
        refreshPromise = refreshAccessToken().finally(() => {
          refreshPromise = null;
        });
      }
      const newToken = await refreshPromise;
      if (newToken) {
        original.headers.Authorization = `Bearer ${newToken}`;
        return api(original);
      }
    }
    return Promise.reject(error);
  }
);

export function extractErrorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as
      { error?: { message?: string }; detail?: string } | undefined;
    if (data?.error?.message) return data.error.message;
    if (typeof data?.detail === "string") return data.detail;
    return err.message;
  }
  if (err instanceof Error) return err.message;
  return "An unexpected error occurred.";
}

export const authApi = {
  async register(email: string, password: string, full_name: string): Promise<User> {
    const res = await api.post<User>("/api/auth/register", { email, password, full_name });
    return res.data;
  },
  async login(email: string, password: string): Promise<TokenResponse> {
    const res = await api.post<TokenResponse>("/api/auth/login", { email, password });
    setStoredTokens(res.data.access_token, res.data.refresh_token);
    return res.data;
  },
  async me(): Promise<User> {
    const res = await api.get<User>("/api/auth/me");
    return res.data;
  },
  async updateSettings(patch: Partial<UserSettings>): Promise<User> {
    const res = await api.patch<User>("/api/auth/settings", patch);
    return res.data;
  },
  async deleteAccount(): Promise<void> {
    await api.delete("/api/auth/me");
    clearStoredTokens();
  },
};

export const filesApi = {
  async upload(files: File[], relativePaths?: string[]): Promise<UploadResponse> {
    const form = new FormData();
    files.forEach((f) => form.append("files", f));
    if (relativePaths && relativePaths.length === files.length) {
      relativePaths.forEach((p) => form.append("relative_paths", p));
    }
    const res = await api.post<UploadResponse>("/api/files/upload", form, {
      headers: { "Content-Type": "multipart/form-data" },
    });
    return res.data;
  },
  async checkHashes(hashes: string[]): Promise<HashCheckResponse> {
    const res = await api.post<HashCheckResponse>("/api/files/check-hashes", { hashes });
    return res.data;
  },
  async deleteFile(fileId: string): Promise<void> {
    await api.delete(`/api/files/${fileId}`);
  },
  async fetchPreviewObjectUrl(fileId: string): Promise<string> {
    const res = await api.get(`/api/files/${fileId}/preview`, { responseType: "blob" });
    return URL.createObjectURL(res.data as Blob);
  },
};

export const scansApi = {
  async list(params: {
    page?: number;
    page_size?: number;
    status?: string;
    risk_level?: string;
    mime_real?: string;
    q?: string;
  }): Promise<PaginatedResponse<ScanSummary>> {
    const res = await api.get<PaginatedResponse<ScanSummary>>("/api/scans", { params });
    return res.data;
  },
  async detail(scanId: string): Promise<ScanDetail> {
    const res = await api.get<ScanDetail>(`/api/scans/${scanId}`);
    return res.data;
  },
  async duplicates(scanId: string): Promise<DuplicateMatch[]> {
    const res = await api.get<DuplicateMatch[]>(`/api/scans/${scanId}/duplicates`);
    return res.data;
  },
  async fetchElaObjectUrl(scanId: string): Promise<string> {
    const res = await api.get(`/api/scans/${scanId}/ela-heatmap`, { responseType: "blob" });
    return URL.createObjectURL(res.data as Blob);
  },
  async downloadReportPdf(scanId: string, filename = "fileguard-report.pdf"): Promise<void> {
    const res = await api.get(`/api/scans/${scanId}/report`, { responseType: "blob" });
    const url = URL.createObjectURL(res.data as Blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};

export const compareApi = {
  async compare(fileA: File, fileB: File): Promise<CompareResponse> {
    const form = new FormData();
    form.append("file_a", fileA);
    form.append("file_b", fileB);
    const res = await api.post<CompareResponse>("/api/compare", form, {
      headers: { "Content-Type": "multipart/form-data" },
    });
    return res.data;
  },
};
