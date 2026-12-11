# CyberFirstAid X - Authentication and Ownership

## Objective

Provide open registration and temporary guest access while
protecting private incidents, evidence and recovery information.

No administrator role is required.

## Technologies

- Next.js and React
- TypeScript
- FastAPI
- SQLAlchemy
- SQLite
- Python scrypt password hashing
- SHA-256 integrity verification
- HttpOnly session cookies

## Architecture

The frontend communicates with the backend through a
same-origin server-side API bridge.

The backend validates session tokens and applies ownership
restrictions to private records.

User sessions expire after eight hours.
Guest sessions expire after two hours.

Passwords are stored as salted scrypt hashes.
Session token digests are stored in the database.

## Database

Migration V4 introduces user accounts and authentication sessions.

Migration V5 introduces guest sessions, incident ownership
and detection ownership.

Existing unowned records are preserved without automatically
assigning them to newly registered accounts.

## Evidence security

Legacy filesystem records are separated by authenticated identity.

Evidence files have recorded SHA-256 fingerprints.

Verification compares the current file fingerprint against
the stored original fingerprint.

Audit records are maintained separately for each identity.

SHA-256 verification detects file changes but does not
independently establish legal authenticity.

## Authentication endpoints

POST /api/auth/register
POST /api/auth/login
GET /api/auth/me
POST /api/auth/logout
POST /api/auth/guest
GET /api/auth/session
POST /api/auth/guest/logout

## Frontend endpoints

POST /api/session/register
POST /api/session/login
POST /api/session/guest
GET /api/session/status
POST /api/session/logout

## User workflow

1. Open the public homepage.
2. Register or sign in.
3. Alternatively, continue as a temporary guest.
4. Open the private dashboard.
5. Create and manage cyber incidents.
6. Upload and verify evidence.
7. Access recovery guidance and security reports.
8. Log out to revoke the session.

## Automated verification

Previously passed:
- 383 backend regression tests.
- 22 HTTP authentication integration tests.
- Frontend production build: 20/20.
- ESLint: zero errors and warnings.

Additional verification:
- 13 final security integration tests.
- Legacy incident isolation.
- Evidence upload ownership.
- Cross-owner evidence access rejection.
- SHA-256 verification and modification detection.
- Private audit history.
- Invalid evidence identifier rejection.
- Cross-origin verification rejection.
- Legacy assessment ownership.
- Guest session expiration.

Total tests passed across recorded runs: 418.

## Team integration requirements

All new persistent detection records must bind ownership
within a trusted creation transaction.

Use the shared detection contract.

Never accept an arbitrary client-supplied owner identifier.

Do not commit private databases, credentials, evidence,
session tokens or runtime storage.

## Remaining limitations

Browser-level testing remains necessary.

The complete legacy emergency plan generation and recovery
task completion workflow requires further verification.

Legacy filesystem and canonical database incident identifiers
remain separate.

Guest data is not automatically transferred to user accounts.

Production deployment requires HTTPS, Secure cookies,
distributed rate limiting, retention policies, storage quotas,
email verification and account recovery.

This implementation is intended for local development
and hackathon demonstration, not production certification.
