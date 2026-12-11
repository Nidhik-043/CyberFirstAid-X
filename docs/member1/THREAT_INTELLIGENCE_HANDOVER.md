# CyberFirstAid X - Member 1 Handover

## Role

Threat Detection and File Intelligence.

## Implemented Modules

### URL Intelligence

- Static URL structure analysis.
- Suspicious keyword detection.
- IP-based hostname detection.
- Embedded credential detection.
- Punycode and URL shortening indicators.
- Explainable risk scoring.
- No submitted website is visited.

Source: ai_module/url_intelligence.py

### Email Intelligence

- Sender and Reply-To analysis.
- Suspicious language detection.
- Embedded URL extraction.
- Suspicious attachment extension detection.
- Explainable phishing risk scoring.
- No attachment execution or link navigation.

Source: ai_module/email_intelligence.py

### File Intelligence

- Maximum upload size of 10 MB.
- Filename validation.
- SHA-256 hashing.
- Preliminary file signature recognition.
- File extension mismatch detection.
- Misleading double extension detection.
- Executable signature indicators.
- WebP image recognition.
- No file execution or archive extraction.

Source: ai_module/file_intelligence.py

## Backend Integration

Source: backend/threat_detection_api.py

Base URL: http://127.0.0.1:8000/api/threats

### Endpoints

| Method | Endpoint | Input |
|---|---|---|
| GET | /health | None |
| POST | /url | JSON containing url |
| POST | /email | JSON containing email |
| POST | /file | Raw file bytes |

File uploads require:

- Content-Type: application/octet-stream
- X-Filename: original filename
- Maximum file size: 10 MB

## Response Contract

Successful responses contain:

- success: true
- schema_version: 1.0
- data: analysis result

Common fields inside data:

- module
- threat_type
- risk_score
- severity
- indicators
- analysis_method
- limitations
- network_access
- simulated

Each indicator contains:

- code
- explanation
- weight

## Risk Classification

| Score | Severity |
|---|---|
| 0-29 | low |
| 30-69 | medium |
| 70-100 | high |

Scores are heuristic and are not calibrated probabilities.

## Member 3 Integration

Use the data object from successful API responses.

Preserve the original module name, threat type,
risk score, severity and explainable indicators.

Supported threat types:

- url_phishing
- email_phishing
- file_analysis

Keep source-specific results distinguishable.

Do not treat low risk as a guarantee of safety.

Do not combine these heuristic scores with other
model scores without an agreed risk aggregation policy.

Avoid storing sensitive email contents, URLs containing
credentials or uploaded file contents unnecessarily.

The response contract is locally verified.
Final cross-member compatibility requires confirmation.

## Frontend

Source: frontend/app/threat-scanner/page.tsx

Route: http://127.0.0.1:3000/threat-scanner

Available scanners:

- URL Scanner
- Email Scanner
- File Scanner

The interface displays risk scores, severity,
file metadata, indicators and limitations.

## Verification Results

- Permanent unit tests: 20/20 passed.
- HTTP security validation: 6/6 passed.
- API response contract verification: 3/3 passed.
- ML feature extraction: 3/3 passed.
- TypeScript verification: passed.
- Member 1 scanner lint: passed.
- URL and email browser verification: passed.
- WebP browser verification: passed.
- File signature mismatch browser verification: passed.

## Run Member 1 Tests

From repository root:

    .\backend\venv\Scripts\python.exe -m unittest ai_module.tests.test_member1_threat_intelligence -v

## Existing Machine Learning Engine

The original phishing implementation is preserved.

Existing architecture:

- Rule-based URL analysis.
- OpenPhish threat intelligence.
- Random Forest classification.
- Tranco domain reputation.

The existing ML feature extractor produces 16 features.

Model integrity and dependencies were verified.

Model origin remains unconfirmed. Therefore, the
saved Joblib model was not deliberately loaded during
Member 1 prediction testing.

Runtime ML verification and new scanner ML integration
remain pending trusted model confirmation.

## Known Limitations

- Static file intelligence is not a complete antivirus.
- No real malware was used during testing.
- File signatures are preliminary format indicators.
- SHA-256 alone does not establish maliciousness.
- Email analysis does not authenticate the sender.
- No antivirus signature database is integrated.
- YARA and ClamAV are not integrated.
- Unicode filename handling requires further verification.
- Production authentication and rate limiting require review.
- Existing unrelated frontend lint errors require team review.
- Full cross-member integration remains pending.

## Safety

All Member 1 scanner tests use harmless synthetic inputs.

No suspicious websites are deliberately visited.

No uploaded files are executed.

The original phishing implementation is preserved.

## Branch

feature/threat-detection

Git submission requires approval.

## Final Extended Verification

### Homepage Navigation

- Threat Intelligence Scanner card added to homepage.
- Existing phishing scanner preserved.
- Homepage link verified through HTTP.
- Threat Scanner interface verified in browser.
- TypeScript verification passed.

### High-Risk Scenario Testing

| Scanner | Risk Score | Severity | Status |
|---|---|---|---|
| URL | 90/100 | High | Passed |
| Email | 100/100 | High | Passed |
| File | 80/100 | High | Passed |

All samples were harmless synthetic inputs.

### Edge-Case Testing

All 10 edge-case checks passed:

- Unsupported URL protocol.
- Invalid URL port.
- URL containing whitespace.
- Empty email.
- Oversized email.
- Unsafe file path.
- Empty file.
- Oversized file.
- Normal file analysis.
- WebP signature recognition.

### Final Testing Summary

- Permanent automated tests: 20/20 passed.
- HTTP security validation: 6/6 passed.
- API contract verification: 3/3 passed.
- ML feature extraction: 3/3 passed.
- High-risk scenario tests: 3/3 passed.
- Additional edge-case checks: 10/10 passed.
- TypeScript verification: passed.
- Member 1 scanner lint: passed.
- Preliminary sensitive-data check: passed.

Some verification checks overlap with permanent unit tests.

### Final Implementation Status

Member 1 static threat intelligence implementation
and local verification are complete.

Existing ML model runtime verification and integration
remain pending trusted model confirmation.

Cross-member integration requires Member 3 verification.

The shared homepage and restored frontend libraries
require team coordination before merging.

No real malware was executed.
No suspicious websites were visited.
No model retraining was performed.
