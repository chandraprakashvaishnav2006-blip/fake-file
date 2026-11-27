"""Duplicate and near-duplicate detection engine (SHA-256, pHash/dHash, SimHash, MinHash+LSH)."""

from __future__ import annotations

import hashlib
import io
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

import imagehash
import numpy as np
import pytesseract
from datasketch import MinHash, MinHashLSH
from docx import Document
from PIL import Image, ImageOps
from pypdf import PdfReader
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.file import FileRecord
from app.models.fingerprint import Fingerprint

IMAGE_MIMES: set[str] = {"image/jpeg", "image/png", "image/webp"}
DOCUMENT_MIMES: set[str] = {
    "text/plain",
    "text/csv",
    "text/markdown",
    "application/json",
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


@dataclass(slots=True)
class NearDuplicateCandidate:
    """Represents a near-duplicate match found in the user's file library."""

    matched_file: FileRecord
    match_type: str
    similarity_pct: float
    details: dict[str, Any] = field(default_factory=dict)


def compute_sha256(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def find_exact_duplicates(
    db: Session,
    user_id: uuid.UUID,
    exclude_file_id: uuid.UUID,
    sha256: str,
) -> list[FileRecord]:
    """Find previously uploaded files owned by `user_id` with identical SHA-256."""
    stmt = (
        select(FileRecord)
        .where(
            FileRecord.user_id == user_id,
            FileRecord.sha256 == sha256,
            FileRecord.id != exclude_file_id,
        )
        .order_by(FileRecord.created_at.desc())
    )
    return list(db.scalars(stmt).all())


def check_known_hashes(
    db: Session,
    user_id: uuid.UUID,
    hashes: list[str],
) -> dict[str, list[dict[str, Any]]]:
    """Batch-check a list of SHA-256 hashes against a user's existing files."""
    normalized = [h.strip().lower() for h in hashes if h and len(h.strip()) == 64]
    if not normalized:
        return {}

    stmt = (
        select(FileRecord)
        .where(
            FileRecord.user_id == user_id,
            FileRecord.sha256.in_(normalized),
        )
        .order_by(FileRecord.created_at.desc())
    )
    matches: dict[str, list[dict[str, Any]]] = {}
    for record in db.scalars(stmt).all():
        matches.setdefault(record.sha256, []).append(
            {
                "file_id": str(record.id),
                "filename": record.sanitized_filename,
                "relative_path": record.relative_path,
                "size": record.size,
                "created_at": record.created_at.isoformat(),
            }
        )
    return matches


# ---------------------------------------------------------------------------
# Image Perceptual Hashing (pHash + dHash + orientation & flatness guards)
# ---------------------------------------------------------------------------


def _load_normalized_image(data: bytes) -> Image.Image:
    img = Image.open(io.BytesIO(data))
    img = ImageOps.exif_transpose(img)
    return img.convert("RGB")


def compute_image_hashes(data: bytes) -> dict[str, Any] | None:
    """Compute canonical pHash, dHash, and texture std-dev for an image."""
    try:
        img = _load_normalized_image(data)
    except Exception:
        return None

    gray_arr = np.asarray(img.convert("L"), dtype=np.float32)
    luma_std = float(np.std(gray_arr))

    phash = str(imagehash.phash(img))
    dhash = str(imagehash.dhash(img))

    # Orientation variants for rotation/flip-invariant comparison against stored hashes
    variants: list[dict[str, str]] = []
    for angle in (0, 90, 180, 270):
        rotated = img if angle == 0 else img.rotate(angle, expand=True)
        variants.append(
            {
                "orientation": f"rot_{angle}",
                "phash": str(imagehash.phash(rotated)),
                "dhash": str(imagehash.dhash(rotated)),
            }
        )
    flipped = ImageOps.mirror(img)
    variants.append(
        {
            "orientation": "flip_h",
            "phash": str(imagehash.phash(flipped)),
            "dhash": str(imagehash.dhash(flipped)),
        }
    )

    return {
        "phash": phash,
        "dhash": dhash,
        "luma_std": round(luma_std, 2),
        "variants": variants,
    }


def compare_image_hashes(
    hashes_a: dict[str, Any],
    hashes_b_phash: str,
    hashes_b_dhash: str,
) -> tuple[float, float, str]:
    """Compare query image orientation variants against target canonical pHash+dHash.

    Returns (best_avg_hamming, similarity_pct, matched_orientation).
    """
    target_p = imagehash.hex_to_hash(hashes_b_phash)
    target_d = imagehash.hex_to_hash(hashes_b_dhash)

    best_avg = 64.0
    best_orientation = "rot_0"
    for variant in hashes_a.get("variants", []):
        dp = imagehash.hex_to_hash(variant["phash"]) - target_p
        dd = imagehash.hex_to_hash(variant["dhash"]) - target_d
        avg = (dp + dd) / 2.0
        if avg < best_avg:
            best_avg = avg
            best_orientation = str(variant["orientation"])

    similarity_pct = round(max(0.0, (1.0 - best_avg / 64.0) * 100.0), 2)
    return best_avg, similarity_pct, best_orientation


# ---------------------------------------------------------------------------
# Document Text Extraction, OCR Fallback, SimHash & MinHash+LSH
# ---------------------------------------------------------------------------


def extract_text_from_bytes(data: bytes, mime_real: str) -> tuple[str, bool]:
    """Extract normalized text from TXT, DOCX, or PDF (with OCR fallback for scanned PDFs).

    Returns (text, used_ocr).
    """
    if mime_real.startswith("text/") or mime_real == "application/json":
        return data.decode("utf-8", errors="replace"), False

    if mime_real == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
        try:
            doc = Document(io.BytesIO(data))
            parts = [p.text for p in doc.paragraphs if p.text.strip()]
            for table in doc.tables:
                for row in table.rows:
                    parts.append(" ".join(cell.text.strip() for cell in row.cells if cell.text))
            return "\n".join(parts), False
        except Exception:
            return "", False

    if mime_real == "application/pdf":
        text_parts: list[str] = []
        used_ocr = False
        try:
            reader = PdfReader(io.BytesIO(data), strict=False)
            for page in reader.pages[:50]:
                extracted = page.extract_text() or ""
                if extracted.strip():
                    text_parts.append(extracted)
            combined = "\n".join(text_parts).strip()

            # OCR fallback if PDF contains embedded images without text layer
            if len(combined) < 40:
                ocr_chunks: list[str] = []
                for page in reader.pages[:5]:
                    for img_file in getattr(page, "images", [])[:3]:
                        try:
                            with Image.open(io.BytesIO(img_file.data)) as pil_img:
                                ocr_text = pytesseract.image_to_string(pil_img)
                                if ocr_text.strip():
                                    ocr_chunks.append(ocr_text)
                                    used_ocr = True
                        except Exception:
                            # Gracefully degrade if tesseract binary is absent or image unreadable
                            continue
                if ocr_chunks:
                    combined = "\n".join([combined, *ocr_chunks]).strip()
            return combined, used_ocr
        except Exception:
            return "", False

    return "", False


def tokenize_text(text: str) -> list[str]:
    """Extract lowercase alphanumeric tokens of length >= 2."""
    return _TOKEN_RE.findall(text.lower())


def _stable_token_hash64(token: str) -> int:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


def compute_simhash(tokens: list[str]) -> str:
    """Compute a deterministic 64-bit SimHash hex digest from tokens."""
    if not tokens:
        return "0" * 16

    weights = [0] * 64
    for tok in tokens:
        h = _stable_token_hash64(tok)
        for bit in range(64):
            if (h >> bit) & 1:
                weights[bit] += 1
            else:
                weights[bit] -= 1

    fingerprint = 0
    for bit, score in enumerate(weights):
        if score > 0:
            fingerprint |= 1 << bit
    return f"{fingerprint:016x}"


def simhash_similarity_pct(hex_a: str, hex_b: str) -> float:
    """Compute similarity percentage between two 64-bit SimHash hex digests."""
    int_a = int(hex_a, 16)
    int_b = int(hex_b, 16)
    dist = (int_a ^ int_b).bit_count()
    return round((1.0 - dist / 64.0) * 100.0, 2)


def _build_shingles(tokens: list[str], k: int = 3) -> list[str]:
    if len(tokens) < k:
        return tokens
    return [" ".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1)]


def compute_minhash(tokens: list[str], num_perm: int = 128) -> MinHash:
    """Compute a datasketch MinHash over 3-word shingles (or unigrams for short text)."""
    mh = MinHash(num_perm=num_perm)
    shingles = _build_shingles(tokens, k=3)
    for shingle in shingles:
        mh.update(shingle.encode("utf-8"))
    return mh


def serialize_minhash(mh: MinHash) -> str:
    """Serialize MinHash hashvalues to JSON for DB storage."""
    return json.dumps(mh.hashvalues.tolist())


def deserialize_minhash(payload: str) -> MinHash:
    """Reconstruct a MinHash from JSON-serialized hashvalues."""
    values = json.loads(payload)
    arr = np.array(values, dtype=np.uint64)
    return MinHash(num_perm=len(arr), hashvalues=arr)


def compute_document_similarity(
    tokens_a: list[str],
    simhash_a: str,
    minhash_a: MinHash,
    simhash_b: str,
    minhash_b: MinHash,
) -> tuple[float, dict[str, Any]]:
    """Combine MinHash Jaccard and SimHash similarity for high-precision document matching."""
    simhash_pct = simhash_similarity_pct(simhash_a, simhash_b)
    jaccard_pct = round(minhash_a.jaccard(minhash_b) * 100.0, 2)

    if len(tokens_a) >= 500:
        combined = round(0.60 * jaccard_pct + 0.40 * simhash_pct, 2)
    else:
        combined = round(0.50 * jaccard_pct + 0.50 * simhash_pct, 2)

    return combined, {
        "simhash_similarity_pct": simhash_pct,
        "minhash_jaccard_pct": jaccard_pct,
        "token_count": len(tokens_a),
    }


# ---------------------------------------------------------------------------
# Database-backed Near-Duplicate Search & Persistence
# ---------------------------------------------------------------------------


def store_and_find_near_duplicates(
    db: Session,
    *,
    user_id: uuid.UUID,
    file_rec: FileRecord,
    data: bytes,
    mime_real: str,
    exact_file_ids: set[uuid.UUID],
    hamming_threshold: int = 10,
    text_similarity_threshold: float = 0.75,
) -> list[NearDuplicateCandidate]:
    """Compute perceptual/document fingerprints, persist them, and find user-scoped matches."""
    candidates: list[NearDuplicateCandidate] = []

    if mime_real in IMAGE_MIMES:
        img_hashes = compute_image_hashes(data)
        if img_hashes is None:
            return candidates

        # Persist canonical pHash & dHash
        db.add_all(
            [
                Fingerprint(
                    file_id=file_rec.id,
                    user_id=user_id,
                    type="phash",
                    value=img_hashes["phash"],
                ),
                Fingerprint(
                    file_id=file_rec.id,
                    user_id=user_id,
                    type="dhash",
                    value=img_hashes["dhash"],
                ),
            ]
        )

        # Flatness / near-blank image guard to prevent solid-color false positives
        if img_hashes["luma_std"] < 4.0:
            db.flush()
            return candidates

        stmt = (
            select(Fingerprint, FileRecord)
            .join(FileRecord, Fingerprint.file_id == FileRecord.id)
            .where(
                Fingerprint.user_id == user_id,
                Fingerprint.file_id != file_rec.id,
                Fingerprint.type.in_(["phash", "dhash"]),
            )
        )
        by_file: dict[uuid.UUID, dict[str, Any]] = {}
        for fp, other_file in db.execute(stmt).all():
            if other_file.id in exact_file_ids:
                continue
            entry = by_file.setdefault(other_file.id, {"file": other_file})
            entry[fp.type] = fp.value

        for item in by_file.values():
            if "phash" not in item or "dhash" not in item:
                continue
            avg_dist, sim_pct, orientation = compare_image_hashes(
                img_hashes,
                item["phash"],
                item["dhash"],
            )
            if avg_dist <= hamming_threshold:
                candidates.append(
                    NearDuplicateCandidate(
                        matched_file=item["file"],
                        match_type="image_phash_dhash",
                        similarity_pct=sim_pct,
                        details={
                            "avg_hamming_distance": round(avg_dist, 2),
                            "threshold": hamming_threshold,
                            "matched_orientation": orientation,
                        },
                    )
                )
        db.flush()
        return sorted(candidates, key=lambda c: c.similarity_pct, reverse=True)

    if mime_real in DOCUMENT_MIMES:
        text, used_ocr = extract_text_from_bytes(data, mime_real)
        tokens = tokenize_text(text)
        if len(tokens) < 5:
            return candidates

        simhash_val = compute_simhash(tokens)
        minhash_obj = compute_minhash(tokens)
        minhash_json = serialize_minhash(minhash_obj)

        db.add_all(
            [
                Fingerprint(
                    file_id=file_rec.id, user_id=user_id, type="simhash", value=simhash_val
                ),
                Fingerprint(
                    file_id=file_rec.id, user_id=user_id, type="minhash", value=minhash_json
                ),
            ]
        )

        stmt = (
            select(Fingerprint, FileRecord)
            .join(FileRecord, Fingerprint.file_id == FileRecord.id)
            .where(
                Fingerprint.user_id == user_id,
                Fingerprint.file_id != file_rec.id,
                Fingerprint.type.in_(["simhash", "minhash"]),
            )
        )
        by_file_doc: dict[uuid.UUID, dict[str, Any]] = {}
        for fp, other_file in db.execute(stmt).all():
            if other_file.id in exact_file_ids:
                continue
            entry = by_file_doc.setdefault(other_file.id, {"file": other_file})
            entry[fp.type] = fp.value

        # Use MinHashLSH for candidate indexing when large document sets exist
        lsh = MinHashLSH(threshold=max(0.2, text_similarity_threshold * 0.6), num_perm=128)
        minhash_map: dict[str, MinHash] = {}
        for fid, item in by_file_doc.items():
            if "minhash" in item:
                mh_other = deserialize_minhash(item["minhash"])
                key = str(fid)
                minhash_map[key] = mh_other
                lsh.insert(key, mh_other)

        candidate_keys = set(lsh.query(minhash_obj)) if len(tokens) >= 500 else set(minhash_map)
        threshold_pct = text_similarity_threshold * 100.0

        for fid_str in candidate_keys:
            fid = uuid.UUID(fid_str)
            item = by_file_doc[fid]
            if "simhash" not in item:
                continue
            combined_pct, detail = compute_document_similarity(
                tokens,
                simhash_val,
                minhash_obj,
                item["simhash"],
                minhash_map[fid_str],
            )
            if combined_pct >= threshold_pct:
                candidates.append(
                    NearDuplicateCandidate(
                        matched_file=item["file"],
                        match_type="text_minhash" if len(tokens) >= 500 else "text_simhash",
                        similarity_pct=combined_pct,
                        details={**detail, "used_ocr": used_ocr},
                    )
                )

        db.flush()
        return sorted(candidates, key=lambda c: c.similarity_pct, reverse=True)

    return candidates


def compare_two_files(
    data_a: bytes,
    filename_a: str,
    mime_a: str,
    data_b: bytes,
    filename_b: str,
    mime_b: str,
) -> dict[str, Any]:
    """Compare two in-memory files for exact or near-duplicate similarity."""
    sha_a = compute_sha256(data_a)
    sha_b = compute_sha256(data_b)

    if sha_a == sha_b:
        return {
            "exact_match": True,
            "similarity_pct": 100.0,
            "match_type": "exact_sha256",
            "verdict": "Exact Duplicate",
            "details": {"sha256": sha_a},
        }

    if mime_a in IMAGE_MIMES and mime_b in IMAGE_MIMES:
        ha = compute_image_hashes(data_a)
        hb = compute_image_hashes(data_b)
        if ha is not None and hb is not None:
            avg_dist, sim_pct, orientation = compare_image_hashes(ha, hb["phash"], hb["dhash"])
            if avg_dist <= 10:
                verdict = "Near Duplicate"
            elif sim_pct >= 65.0:
                verdict = "Moderately Similar"
            else:
                verdict = "Distinct Files"
            return {
                "exact_match": False,
                "similarity_pct": sim_pct,
                "match_type": "image_phash_dhash",
                "verdict": verdict,
                "details": {
                    "avg_hamming_distance": round(avg_dist, 2),
                    "matched_orientation": orientation,
                    "phash_a": ha["phash"],
                    "phash_b": hb["phash"],
                },
            }

    if mime_a in DOCUMENT_MIMES and mime_b in DOCUMENT_MIMES:
        text_a, ocr_a = extract_text_from_bytes(data_a, mime_a)
        text_b, ocr_b = extract_text_from_bytes(data_b, mime_b)
        tokens_a = tokenize_text(text_a)
        tokens_b = tokenize_text(text_b)
        if tokens_a and tokens_b:
            sim_a = compute_simhash(tokens_a)
            sim_b = compute_simhash(tokens_b)
            mh_a = compute_minhash(tokens_a)
            mh_b = compute_minhash(tokens_b)
            combined_pct, detail = compute_document_similarity(
                tokens_a,
                sim_a,
                mh_a,
                sim_b,
                mh_b,
            )
            if combined_pct >= 75.0:
                verdict = "Near Duplicate"
            elif combined_pct >= 45.0:
                verdict = "Moderately Similar"
            else:
                verdict = "Distinct Files"
            return {
                "exact_match": False,
                "similarity_pct": combined_pct,
                "match_type": "text_minhash" if len(tokens_a) >= 500 else "text_simhash",
                "verdict": verdict,
                "details": {**detail, "used_ocr": ocr_a or ocr_b},
            }

    return {
        "exact_match": False,
        "similarity_pct": 0.0,
        "match_type": "distinct_or_incompatible",
        "verdict": "Distinct Files",
        "details": {
            "filename_a": filename_a,
            "filename_b": filename_b,
            "mime_a": mime_a,
            "mime_b": mime_b,
        },
    }
