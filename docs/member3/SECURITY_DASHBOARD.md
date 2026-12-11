# CyberFirstAid X - Security Dashboard

## Objective

Provide unified visibility into stored cybersecurity findings,
platform risk, confirmed linked incidents and recovery progress.

## Backend

- backend/dashboard_service.py
- backend/dashboard_api.py

The dashboard reads existing central database records.
It does not create detections or modify incident assignments.

## Frontend

- frontend/app/dashboard/page.tsx
- frontend/app/dashboard/dashboard.module.css

The existing dashboard route is replaced with a responsive
dark navy and teal security command centre.

## Dashboard features

- Total stored threat findings
- Four detection categories
- Platform risk severity distribution
- Findings requiring review
- Confirmed linked active and resolved incidents
- Recent detection results
- Incident timeline activity
- Recovery plan and task progress
- Actual and simulation-specific data scopes
- Loading, error and empty states
- Navigation to existing security tools

## API

GET /api/platform/dashboard/summary?mode=actual

GET /api/platform/dashboard/summary?mode=simulated&simulation_id=SCENARIO

The API is read-only and disabled by default.

For local development only, enable CFA_LOCAL_DASHBOARD=1
and bind Uvicorn to 127.0.0.1 without proxy-header processing.

Do not expose this development endpoint through a public server,
reverse proxy, tunnel or shared network.

Full principal-based authorization must replace this temporary
development access mechanism during authentication integration.

## Data integrity

Dashboard statistics come from stored records.
No synthetic records are inserted to populate the dashboard.

Actual findings and simulation scenarios are filtered separately.

Incident counts include confirmed linked findings only.
Unmapped historical reports are excluded.

Legacy recovery records lack simulation provenance.
Recovery totals exclude incidents with known simulated activity.
Simulation recovery summaries are therefore unavailable.

Risk scores are heuristic assessments, not probabilities.

## Limitations

- Detector ingestion hooks still require teammate integration.
- Persistent incident assignment remains pending.
- Automatic timeline producer hooks remain pending.
- Historical report mappings require review.
- Large finding collections need optimized aggregate queries.
- Full authentication and authorization remain pending.
- PostgreSQL runtime verification remains pending.
- Existing npm security audit findings remain open.

## Tests

python -B -m unittest ai_module.tests.test_security_dashboard -v

python -B -m unittest discover -s ai_module/tests -t . -v

Frontend verification:

npm run lint
npm run build