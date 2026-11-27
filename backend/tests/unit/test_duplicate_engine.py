"""Unit tests for near-duplicate engine (pHash/dHash, orientation, SimHash, MinHash+LSH)."""

from __future__ import annotations

import io

import numpy as np
from docx import Document
from PIL import Image, ImageDraw

from app.services.duplicate_engine import (
    compare_two_files,
    compute_image_hashes,
    compute_minhash,
    compute_simhash,
    deserialize_minhash,
    serialize_minhash,
    simhash_similarity_pct,
    tokenize_text,
)


def _draw_textured_image(seed: int = 42, size: tuple[int, int] = (256, 256)) -> Image.Image:
    rng = np.random.default_rng(seed)
    base = rng.integers(30, 220, size=(size[1] // 8, size[0] // 8, 3), dtype=np.uint8)
    img = Image.fromarray(base, mode="RGB").resize(size, Image.Resampling.BILINEAR)
    draw = ImageDraw.Draw(img)
    draw.rectangle([30, 30, 120, 120], fill=(200, 50, 50))
    draw.ellipse([130, 90, 220, 190], fill=(40, 160, 210))
    return img


def test_near_duplicate_resized_and_recompressed_images() -> None:
    img = _draw_textured_image(seed=10)
    buf_a = io.BytesIO()
    img.save(buf_a, format="JPEG", quality=95)

    # Resize + lower quality recompression
    resized = img.resize((160, 160), Image.Resampling.LANCZOS)
    buf_b = io.BytesIO()
    resized.save(buf_b, format="JPEG", quality=60)

    res = compare_two_files(
        buf_a.getvalue(),
        "orig.jpg",
        "image/jpeg",
        buf_b.getvalue(),
        "compressed.jpg",
        "image/jpeg",
    )
    assert res["exact_match"] is False
    assert res["match_type"] == "image_phash_dhash"
    assert res["similarity_pct"] >= 85.0
    assert res["verdict"] == "Near Duplicate"


def test_near_duplicate_rotated_image_detected() -> None:
    img = _draw_textured_image(seed=77)
    buf_a = io.BytesIO()
    img.save(buf_a, format="PNG")

    rotated = img.rotate(90, expand=True)
    buf_b = io.BytesIO()
    rotated.save(buf_b, format="PNG")

    res = compare_two_files(
        buf_a.getvalue(),
        "orig.png",
        "image/png",
        buf_b.getvalue(),
        "rot90.png",
        "image/png",
    )
    assert res["similarity_pct"] >= 85.0
    assert res["details"]["matched_orientation"] == "rot_90"


def test_distinct_images_not_marked_duplicate() -> None:
    img_a = _draw_textured_image(seed=1)
    img_b = Image.new("RGB", (256, 256), color=(25, 25, 25))
    draw = ImageDraw.Draw(img_b)
    for x in range(0, 256, 32):
        draw.line([(x, 0), (255 - x, 255)], fill=(250, 250, 250), width=5)

    ba, bb = io.BytesIO(), io.BytesIO()
    img_a.save(ba, format="JPEG")
    img_b.save(bb, format="JPEG")

    res = compare_two_files(
        ba.getvalue(),
        "a.jpg",
        "image/jpeg",
        bb.getvalue(),
        "b.jpg",
        "image/jpeg",
    )
    assert res["verdict"] == "Distinct Files"


def test_simhash_and_minhash_large_document_near_duplicate() -> None:
    paragraphs = [
        f"Clause {i}: FileGuard performs forensic verification and near duplicate checks."
        for i in range(120)
    ]
    text_a = "\n".join(paragraphs)
    # Modify 3 out of 120 clauses
    modified = list(paragraphs)
    modified[5] = "Clause 5: Minor amendment inserted into the agreement."
    modified[40] = "Clause 40: Revised compliance schedule for audit."
    text_b = "\n".join(modified)

    tokens_a = tokenize_text(text_a)
    sh_a = compute_simhash(tokens_a)
    sh_b = compute_simhash(tokenize_text(text_b))
    assert simhash_similarity_pct(sh_a, sh_b) >= 80.0

    mh_a = compute_minhash(tokens_a)
    restored = deserialize_minhash(serialize_minhash(mh_a))
    assert mh_a.jaccard(restored) == 1.0

    doc = Document()
    doc.add_paragraph(text_b)
    docx_buf = io.BytesIO()
    doc.save(docx_buf)

    res = compare_two_files(
        text_a.encode("utf-8"),
        "contract_v1.txt",
        "text/plain",
        docx_buf.getvalue(),
        "contract_v2.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert res["exact_match"] is False
    assert res["similarity_pct"] >= 80.0
    assert res["verdict"] == "Near Duplicate"


def test_flat_image_luma_std_guard() -> None:
    solid = Image.new("RGB", (128, 128), color=(100, 100, 100))
    buf = io.BytesIO()
    solid.save(buf, format="PNG")
    hashes = compute_image_hashes(buf.getvalue())
    assert hashes is not None
    assert hashes["luma_std"] < 4.0
