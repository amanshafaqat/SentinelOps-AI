# SentinelOps AI

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Vercel-22d3ee)](https://sentinelops-ai-amanshafaqat.vercel.app)
![Python](https://img.shields.io/badge/Python-FastAPI-green) ![Security](https://img.shields.io/badge/SOC-Incident%20Response-red)

## Problem
Small security teams get many raw events and alerts. They need one place to detect attacks, correlate events, and manage incidents with evidence.

## Features
- Detection rules: brute force, login after failures, privilege change, auth pattern, indicator match
- Correlation engine that groups related events into incidents
- Alerts, evidence, case notes and reports
- JWT auth, RBAC roles, and organisation/tenant isolation
- Audit logs and admin endpoints
- Demo data seeder for safe testing

## Live demo
https://sentinelops-ai-amanshafaqat.vercel.app
Static demo page showing a sample brute-force alert flow. Full backend runs with the setup below.

## Architecture
FastAPI backend (`backend/app`), SQLAlchemy models, Alembic migrations, PostgreSQL, detection and correlation engines, investigation service. Tests in `backend/tests` with pytest.

## Setup
```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp ../.env.example ../.env   # fill DATABASE_URL and secrets, never commit real keys
uvicorn app.main:app --reload --port 8001
pytest
```

## What I learned
Secure API design, RBAC and tenant isolation, detection engineering basics, and testing security workflows end to end.

## About
Built by Aman Shafaqat. Applying for MS in Cyber Security. Open to work onsite + remote.
