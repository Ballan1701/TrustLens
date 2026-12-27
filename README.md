# TrustLens AI
### AI-Powered Cyber Patrolling & Digital Threat Intelligence Platform
**Tagline:** *See the Risk. Verify the Trust.*

## Overview
TrustLens AI assists cybercrime investigation teams by automating passive domain/website analysis, extracting indicators from cybercrime complaint logs, correlating shared infrastructure and payment handles across cases, calculating explainable AI risk scores, and generating audit-ready PDF investigation reports.

## Architecture
- **Frontend:** React 18, Tailwind CSS, Recharts, Lucide Icons (`frontend/`)
- **Backend:** Node.js + Express (`backend/`)
- **Database:** Embedded SQLite via Node 22 `node:sqlite` out-of-the-box (`backend/data/trustlens.db`) + Reference MySQL schema (`backend/sql/mysql_schema.sql`)
- **PDF Reports:** `pdfkit` backend generation (`/api/investigations/:id/pdf`)

## Passive Integrations & API Configuration
Copy `.env.example` to `.env` (in root or `backend/.env`) and optionally add your keys:
- `VIRUSTOTAL_API_KEY` — VirusTotal API v3 domain reputation
- `URLSCAN_API_KEY` — URLScan.io domain/URL scan lookups
- `GEMINI_API_KEY` or `OPENAI_API_KEY` — Optional LLM narrative synthesis (always paired with the deterministic explainable evidence scorer)

ICANN/RDAP (`rdap.org`), DNS resolution, passive TLS certificate inspection, and passive read-only HTTP inspection work automatically without API keys. When an external API is unconfigured or unreachable, TrustLens AI explicitly displays `"Data unavailable"` and its reason rather than fabricating results.

## Running Locally
```bash
npm run install:all
npm run dev
```
- Frontend: `http://localhost:5173`
- Backend API: `http://localhost:4000`
