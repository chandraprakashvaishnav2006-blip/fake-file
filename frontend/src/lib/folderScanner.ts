/**
 * Permission-Gated PC Folder & Subfolder Scanner.
 * Uses the browser File System Access API (showDirectoryPicker) when available,
 * with a graceful fallback to <input webkitdirectory>.
 */

export const ALLOWED_UPLOAD_EXTENSIONS = new Set([
  "jpg",
  "jpeg",
  "png",
  "webp",
  "pdf",
  "docx",
  "txt",
  "zip",
]);

const DANGEROUS_EXTS = new Set([
  "exe",
  "dll",
  "scr",
  "bat",
  "cmd",
  "ps1",
  "vbs",
  "js",
  "jse",
  "msi",
  "com",
  "pif",
  "sh",
  "jar",
]);

export interface ScannedLocalFile {
  file: File;
  relativePath: string;
  extension: string;
  size: number;
  sha256: string | null;
  localStatus:
    | "ready"
    | "dangerous_extension"
    | "double_extension"
    | "unsupported_type"
    | "oversized"
    | "empty";
  localDuplicateOf?: string | null;
  serverMatchCount?: number;
}

interface DirHandleLike {
  name: string;
  values(): AsyncIterable<{
    kind: "file" | "directory";
    name: string;
    getFile?: () => Promise<File>;
  }>;
}

export async function sha256File(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const hashBuf = await crypto.subtle.digest("SHA-256", buf);
  const hashArray = Array.from(new Uint8Array(hashBuf));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

function classifyLocalFile(file: File, relativePath: string, maxBytes: number): ScannedLocalFile {
  const parts = file.name.toLowerCase().split(".").filter(Boolean);
  const ext = parts.length > 1 ? parts[parts.length - 1] : "";
  const hasDoubleExt =
    parts.length >= 3 &&
    parts.slice(1).some((p) => DANGEROUS_EXTS.has(p) || ALLOWED_UPLOAD_EXTENSIONS.has(p)) &&
    (DANGEROUS_EXTS.has(ext) || parts.slice(1, -1).some((p) => DANGEROUS_EXTS.has(p)));

  let localStatus: ScannedLocalFile["localStatus"] = "ready";
  if (file.size === 0) {
    localStatus = "empty";
  } else if (file.size > maxBytes) {
    localStatus = "oversized";
  } else if (DANGEROUS_EXTS.has(ext)) {
    localStatus = "dangerous_extension";
  } else if (hasDoubleExt && ALLOWED_UPLOAD_EXTENSIONS.has(ext)) {
    // Allow upload so server flags double-extension / spoofing in full forensic report
    localStatus = "double_extension";
  } else if (!ALLOWED_UPLOAD_EXTENSIONS.has(ext)) {
    localStatus = "unsupported_type";
  }

  return {
    file,
    relativePath,
    extension: ext,
    size: file.size,
    sha256: null,
    localStatus,
  };
}

async function walkDirectory(
  handle: DirHandleLike,
  prefix: string,
  out: Array<{ file: File; relativePath: string }>,
  limit = 1000
): Promise<void> {
  for await (const entry of handle.values()) {
    if (out.length >= limit) break;
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.kind === "file" && entry.getFile) {
      const f = await entry.getFile();
      out.push({ file: f, relativePath: rel });
    } else if (entry.kind === "directory") {
      await walkDirectory(entry as unknown as DirHandleLike, rel, out, limit);
    }
  }
}

export async function pickDirectoryWithPermission(): Promise<Array<{
  file: File;
  relativePath: string;
}> | null> {
  const win = window as unknown as {
    showDirectoryPicker?: (opts?: { mode?: "read" | "readwrite" }) => Promise<DirHandleLike>;
  };
  if (typeof win.showDirectoryPicker !== "function") {
    return null;
  }
  const root = await win.showDirectoryPicker({ mode: "read" });
  const collected: Array<{ file: File; relativePath: string }> = [];
  await walkDirectory(root, root.name, collected, 1000);
  return collected;
}

export async function analyzeLocalFolderEntries(
  entries: Array<{ file: File; relativePath: string }>,
  maxBytes = 25 * 1024 * 1024
): Promise<ScannedLocalFile[]> {
  const items = entries.map((e) => classifyLocalFile(e.file, e.relativePath, maxBytes));
  const seenHashes = new Map<string, string>();

  // Compute SHA-256 for files up to maxBytes so folder-wide duplicates are flagged immediately
  for (const item of items) {
    if (item.size > 0 && item.size <= maxBytes) {
      try {
        const digest = await sha256File(item.file);
        item.sha256 = digest;
        const firstPath = seenHashes.get(digest);
        if (firstPath) {
          item.localDuplicateOf = firstPath;
        } else {
          seenHashes.set(digest, item.relativePath);
        }
      } catch {
        item.sha256 = null;
      }
    }
  }

  return items;
}
