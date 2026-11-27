# 🛡 FileGuard – Fake & Duplicate File Detector

> **Production-quality forensic web application** that detects tampered, spoofed, and duplicate files using multi-signal analysis. Results are probabilistic **indicators** — not conclusive legal proof.

---

## Architecture

```mermaid
flowchart LR
  subgraph Browser
    FE["Next.js Frontend\n(App Router + Tailwind)"]
  end

  subgraph API["FastAPI Backend (api)"]
    AUTH["Auth routes\n/api/auth"]
    FILES["Upload routes\n/api/files"]
    SCANS["Scan routes\n/api/scans"]
    COMPARE["Compare\n/api/compare"]
    WS["WebSocket\n/ws/scans/{id}"]
  end

  subgraph Worker["Celery Worker"]
    PIPE["9-stage pipeline"]
    SVC1["TypeValidator"]
    SVC2["MetadataAnalyzer"]
    SVC3["DuplicateEngine\n(SHA-256 · pHash · SimHash · MinHash)"]
    SVC4["ImageForensics\n(ELA · noise · quantization)"]
    SVC5["PDFForensics\n(JS · xref · producer)"]
    SVC6["RiskScorer"]
  end

  subgraph Infra
    PG[(PostgreSQL)]
    REDIS[(Redis\nBroker + Pub/Sub)]
    MINIO[(MinIO\nObject Store)]
  end

  FE -- HTTP --> API
  FE -- WS --> WS
  AUTH & FILES & SCANS & COMPARE --> PG
  FILES --> MINIO
  FILES -- enqueue --> REDIS
  REDIS -- task --> Worker
  PIPE --> SVC1 --> SVC2 --> SVC3 --> SVC4 --> SVC5 --> SVC6
  Worker --> PG
  Worker --> MINIO
  Worker -- publish --> REDIS
```

---

## Quick Start

### Prerequisites
- Docker ≥ 24 and Docker Compose v2
- 4 GB RAM recommended

### 1. Clone & configure

```bash
git clone https://github.com/your-org/fileguard.git
cd fileguard
cp .env.example .env          # review and edit secrets
```

### 2. Start all services

```bash
docker compose up --build
```

| Service | URL |
|---------|-----|
| Frontend | http://localhost:3000 |
| API + OpenAPI docs | http://localhost:8000/docs |
| MinIO console | http://localhost:9001 |

### 3. Run database migrations (first run)

```bash
docker compose exec api alembic upgrade head
```

---

## Configuration (`.env`)

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | — | JWT signing secret (generate with `openssl rand -hex 32`) |
| `DATABASE_URL` | `postgresql+psycopg://...` | PostgreSQL DSN |
| `REDIS_URL` | `redis://redis:6379/0` | Redis DSN |
| `MINIO_ENDPOINT` | `minio:9000` | MinIO host:port |
| `MINIO_ACCESS_KEY` | `minioadmin` | MinIO access key |
| `MINIO_SECRET_KEY` | `minioadmin` | MinIO secret key |
| `MINIO_BUCKET` | `fileguard` | MinIO bucket name |
| `MAX_UPLOAD_SIZE_MB` | `25` | Per-file upload limit |
| `HAMMING_THRESHOLD` | `10` | pHash Hamming distance for near-dup images |
| `TEXT_SIMILARITY_THRESHOLD` | `0.80` | SimHash/MinHash threshold (0–1) |
| `ELA_QUALITY` | `95` | JPEG quality used for ELA re-compression |
| `ENABLE_CLAMAV` | `false` | Enable ClamAV antivirus scan stage |
| `CLAMAV_HOST` | `clamav` | ClamAV daemon host |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | JWT access token lifetime |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | JWT refresh token lifetime |

Risk-score weights are in [`backend/app/core/scoring_config.py`](backend/app/core/scoring_config.py) — edit and restart the worker to apply.

---

## API Reference

### Authentication

```bash
# Register
curl -X POST http://localhost:8000/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","email":"alice@example.com","password":"s3cretP@ss"}'

# Login → get tokens
curl -X POST http://localhost:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"s3cretP@ss"}'
# → {"access_token":"...", "refresh_token":"...", "token_type":"bearer"}
```

### Upload & Scan

```bash
TOKEN="<access_token>"

# Upload a file (returns scan_id immediately; async scan starts in background)
curl -X POST http://localhost:8000/api/files/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@/path/to/invoice.pdf"
# → {"file_id":"...","scan_id":"...","status":"pending"}

# Poll scan status
curl http://localhost:8000/api/scans/<scan_id> \
  -H "Authorization: Bearer $TOKEN"

# WebSocket – live progress (open in a WS client)
# ws://localhost:8000/ws/scans/<scan_id>?token=<access_token>
```

### Scan Results

```bash
# List scans (paginated, filterable)
curl "http://localhost:8000/api/scans?page=1&page_size=20&risk_level=high_risk" \
  -H "Authorization: Bearer $TOKEN"

# Duplicate matches
curl http://localhost:8000/api/scans/<scan_id>/duplicates \
  -H "Authorization: Bearer $TOKEN"

# ELA heatmap PNG
curl http://localhost:8000/api/scans/<scan_id>/ela-heatmap \
  -H "Authorization: Bearer $TOKEN" --output ela.png

# Download PDF report
curl http://localhost:8000/api/scans/<scan_id>/report \
  -H "Authorization: Bearer $TOKEN" --output report.pdf
```

### Compare Two Files

```bash
curl -X POST http://localhost:8000/api/compare \
  -H "Authorization: Bearer $TOKEN" \
  -F "file_a=@original.jpg" \
  -F "file_b=@possible_duplicate.jpg"
# → {"similarity_pct":97.3,"verdict":"near_duplicate","details":{...}}
```

### Delete a File

```bash
curl -X DELETE http://localhost:8000/api/files/<file_id> \
  -H "Authorization: Bearer $TOKEN"
```

---

## Folder Scanner

### Browser (File System Access API)

Click **Scan Folder** in the Upload Dashboard and grant permission. The browser walks the directory tree, filters allowed extensions, and uploads matching files sequentially.

> Requires Chrome ≥ 86 / Edge ≥ 86 (Firefox not supported).

### CLI

```bash
pip install httpx   # or use the venv
python backend/cli/scan_folder.py \
  --token "<access_token>" \
  --folder /home/user/Documents \
  --url http://localhost:8000/api
```

---

## Detection Pipeline

| Stage | Method | What it catches |
|-------|--------|-----------------|
| **ClamAV** *(opt.)* | INSTREAM socket scan | Known malware signatures |
| **Type Validator** | `python-magic` magic bytes | Extension spoofing, double extensions, trailing payloads, ZIP bombs, abnormal entropy |
| **Metadata Analyzer** | Pillow/exifread, pypdf, python-docx | Date inversions, editing-software traces (Photoshop, etc.), missing/stripped metadata |
| **Exact Duplicate** | SHA-256 | Byte-identical copies across user's files |
| **Near-Dup Images** | pHash + dHash (imagehash), Hamming ≤ threshold | Visually identical/resized/cropped images |
| **Near-Dup Text** | SimHash (datasketch), MinHash+LSH | Near-identical text, PDF, DOCX (resilient to whitespace, minor edits) |
| **Image Forensics** | ELA (re-compression error delta), noise residual, quantization | Copy-paste, splicing, localised manipulation |
| **PDF Forensics** | pikepdf + regex | Embedded JS, `/OpenAction` launch, incremental updates, suspicious producer strings |
| **Risk Scorer** | Weighted sum with category caps | Aggregated 0–100 score with explainable findings |

---

## Risk Score Levels

| Level | Score | Meaning |
|-------|-------|---------|
| ✅ Safe | 0–30 | No significant anomalies |
| ⚠️ Suspicious | 31–60 | Some anomalies — review recommended |
| 🔴 High Risk | 61–100 | Strong indicators of tampering or spoofing |

Weights for each finding category are configurable in [`backend/app/core/scoring_config.py`](backend/app/core/scoring_config.py).

---

## Development

### Backend

```bash
cd backend
python -m venv .venv
.venv/Scripts/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn app.main:app --reload
```

### Run tests (requires no external services — all mocked)

```bash
pytest --cov=app --cov-report=term-missing
```

### Frontend

```bash
cd frontend
npm install
npm run dev      # http://localhost:3000
npm run build    # production build
npm run lint
npm run typecheck
```

---

## Project Structure

```
fileguard/
├── backend/
│   ├── app/
│   │   ├── api/routes/      auth, files, scans, compare, ws
│   │   ├── core/            config, security, database, exceptions, scoring_config
│   │   ├── models/          user, file, fingerprint, scan, finding, duplicate_match
│   │   ├── schemas/         auth, files, compare, common
│   │   ├── services/        storage, type_validator, metadata_analyzer,
│   │   │                    duplicate_engine, image_forensics, pdf_forensics,
│   │   │                    risk_scorer, report_generator, av_scanner
│   │   └── workers/         celery_app, tasks (9-stage pipeline)
│   ├── alembic/             migrations
│   ├── cli/                 scan_folder.py
│   └── tests/               unit/ integration/
├── frontend/
│   └── src/
│       ├── app/             layout, providers, pages (landing, dashboard, scans, history, compare, settings)
│       ├── components/      Navbar, RiskGauge, ElaSlider, DropzoneQueue, ui/
│       └── hooks/           useAuth, useScanProgress (WebSocket)
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## Security

- Uploaded files are **never executed** — only bytes are read.
- Storage keys are UUID-based; filenames are sanitized server-side.
- Per-user data isolation enforced on every query.
- Workers run as non-root (`appuser`) inside containers.
- CORS origin locked to `ALLOWED_ORIGINS` in `.env`.
- Rate limiting on upload endpoint (configurable).
- Optional ClamAV integration (`ENABLE_CLAMAV=true`).

---

## Limitations & Disclaimer

> ⚠️ **Detection is probabilistic.** FileGuard is a forensic *aid*, not an authoritative verdict system. All findings are indicators that warrant further investigation — they are not conclusive legal proof of tampering, forgery, or malicious intent.

- ELA is sensitive to JPEG generation parameters; false positives occur on heavily compressed originals.
- pHash near-duplicate detection may miss extreme crops or colour-space transforms.
- SimHash/MinHash operates on extracted text; binary or encrypted documents return no text signal.
- ClamAV signature database requires regular updates to remain effective.
- The entropy check flags legitimately compressed non-archive data (e.g., encrypted .txt).

---

## License

MIT © FileGuard Contributors
