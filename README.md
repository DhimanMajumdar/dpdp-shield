# DPDP Shield

Developer-first privacy middleware for AI applications.

DPDP Shield helps applications detect and mask sensitive personal information before sending prompts to external LLM providers.

## Core Capabilities

- Indian PII detection and masking.
- Privacy policy enforcement.
- Audit logging.
- Subject-level data deletion across connected storage systems.

## Technology Stack

- TypeScript + Fastify
- Python + FastAPI + Microsoft Presidio
- PostgreSQL
- Qdrant
- Redis + BullMQ
- Next.js + Tailwind CSS

## Project Status

Slices 1-5 are implemented: local infrastructure, Indian PII detection (`/detect`), irreversible PII masking (`/mask`), Fastify gateway (`/v1/mask`), and metadata-only PostgreSQL audit logging (`audit_logs`).

## Local Development Setup

### Prerequisites

- Node.js 22+ and npm
- Python 3.11+
- Docker Desktop (or Docker Engine + Docker Compose)

### 1. Configure Environment Variables

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

### 2. Start Infrastructure Services

Start PostgreSQL, Redis, and Qdrant:

```powershell
docker compose up -d
```

### 3. Run the Fastify API (`apps/api`)

```powershell
cd apps/api
npm install
npm run migrate
npm run dev
```

Verify health endpoint: `GET http://localhost:3000/health`

Test masking endpoint: `POST http://localhost:3000/v1/mask`

Run API tests:

```powershell
npm test
```

### 4. Run the FastAPI PII Detector (`services/pii-detector`)

```powershell
cd services/pii-detector
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Verify health endpoint: `GET http://localhost:8000/health`

Run Python tests:

```powershell
python -m pytest
```

## Important

DPDP Shield aims to support DPDP-aligned engineering practices. It does not guarantee legal compliance.