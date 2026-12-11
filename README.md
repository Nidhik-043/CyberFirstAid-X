# CyberFirstAid-X

## Intelligent Cyber Threat Detection, Response and Recovery Platform

CyberFirstAid-X is an integrated cybersecurity assistance platform developed
for the CEATHERION-2026 hackathon under problem statement HST-14:
Intelligent Phishing, Malware and Ransomware Behaviour Detection Framework.

The platform combines threat analysis, explainable risk assessment,
incident management, personalized emergency assistance, evidence
preservation and guided recovery in a unified workspace.

## Core Features

- Multi-layer phishing URL analysis
- Email threat intelligence
- Static suspicious file and malware analysis
- Ransomware behaviour simulation and detection
- Watchdog-based live sandbox monitoring
- Unified threat intelligence and explainable risk scoring
- Incident correlation and management
- Security dashboard and incident timeline
- Personalized emergency response
- Recovery planning and progress tracking
- Backup restoration demonstration
- SHA-256 evidence integrity verification
- Security reports and PDF/JSON downloads
- User authentication and temporary guest sessions
- Account-level data isolation

## Technology Stack

### Frontend

- Next.js
- React
- TypeScript
- Tailwind CSS

### Backend

- Python
- FastAPI
- Pydantic
- SQLAlchemy
- SQLite
- Uvicorn

### Security and Analytics

- Scikit-learn
- Random Forest URL classification
- Rule-based threat analysis
- Local threat intelligence
- Domain reputation analysis
- Watchdog filesystem monitoring
- SHA-256 hashing
- Scrypt password hashing

### Testing

- Pytest
- HTTP integration testing
- ESLint
- TypeScript compiler
- npm audit
- pip-audit

## Installation

Clone the repository:

```powershell
git clone https://github.com/Nidhik-043/CyberFirstAid-X.git
cd CyberFirstAid-X
```

### Backend Setup

```powershell
python -m venv backend/venv
.\backend\venv\Scripts\python.exe -m pip install -r backend/requirements.txt
```

### Run Backend

From the repository root:

```powershell
$env:CFA_LOCAL_DASHBOARD = "1"
.\backend\venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

### Frontend Setup and Execution

In a separate terminal:

```powershell
cd frontend
npm.cmd ci
npm.cmd run dev -- --hostname 127.0.0.1 --port 3000
```

Open http://127.0.0.1:3000 in a browser.

Register an account or start a temporary guest session.

## Testing

Install development testing dependencies:

```powershell
.\backend\venv\Scripts\python.exe -m pip install pytest httpx
```

Use an isolated test database and the required test environment
configuration when running backend and HTTP integration tests.

See docs/FINAL_TESTING_REPORT.md for verified results.

## Safety and Limitations

The platform is an educational cybersecurity assistance prototype.

Suspicious URLs are not visited automatically.
Uploaded files are analyzed without execution.
Ransomware demonstrations use harmless sample files.
Live monitoring is restricted to a temporary sandbox.
Backup restoration demonstrates verified sample-file recovery,
not actual ransomware decryption.

Detection results are advisory and do not guarantee that a file,
email or website is safe.

The local deployment configuration is not intended for direct
public internet exposure.

## Documentation

- docs/FINAL_IMPLEMENTATION.md
- docs/FINAL_TESTING_REPORT.md
- docs/member1/THREAT_INTELLIGENCE_HANDOVER.md
- docs/member3/FINAL_CONTRIBUTION.md
- MEMBER2_README.md


## Final Verification Results

| Verification | Result |
|---|---|
| Backend automated tests | 439 passed |
| Backend subtests | 100 passed |
| Authentication HTTP tests | 22/22 passed |
| Final security HTTP tests | 13/13 passed |
| Threat scanner HTTP tests | 17/17 passed |
| Total HTTP integration tests | 52/52 passed |
| Frontend ESLint | Passed |
| TypeScript verification | Passed |
| Production build | 23/23 pages |
| Frontend dependency audit | Zero reported vulnerabilities |
| Backend dependency audit | No known vulnerabilities reported |
| Original database preservation | Passed |

All recorded final HTTP test suites passed without
disabling authentication rate limiting.

These results apply to the tested local prototype and
do not constitute production security certification.


## Final Merge Compatibility Verification

All five merge conflicts were resolved while preserving
the tested integrated application implementation.

| Verification | Result |
|---|---|
| Existing backend regression tests | 439 passed |
| Backend subtests | 100 passed |
| Member 2 compatibility tests | 52 passed |
| Previously completed HTTP integration tests | 52 passed |
| Total recorded automated tests | 543 passed |
| Frontend ESLint | Passed |
| TypeScript verification | Passed |
| Production build | 23/23 pages |
| Original database preservation | Passed |

Member 2 compatibility testing completed successfully
with all 52 tests passing in 6.98 seconds.

The original 46 Member 2 tests were preserved.
Six additional tests were introduced:

- Anonymous simulation rejection.
- Anonymous recovery rejection.
- Anonymous guidance rejection.
- Invalid session rejection.
- Simulation persistence response verification.
- Restoration persistence response verification.

The original API tests were updated to use the integrated
FastAPI application and authenticated guest sessions.

No application authentication controls were disabled.

The HTTP integration suite passed before the final merge.
The existing backend regression suite and frontend build
were repeated after conflict resolution.

Six additional legacy frontend components were retained
for compatibility but are not automatically active features.

Live filesystem monitoring remains restricted to an
isolated demonstration sandbox. Backup restoration uses
harmless sample files rather than actual ransomware recovery.

These results represent local prototype verification,
not production security certification.
