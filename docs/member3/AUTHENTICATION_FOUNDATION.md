# Step 13 Part 1 - Authentication Foundation

## Scope

- 13.2 User database and Migration V4
- 13.3 Secure password hashing
- 13.4 Registration, login and logout APIs

## Account policy

Registration is open. There is no administrator role.
Existing platform routes remain unchanged in Part 1.

## Database

Migration V4 creates:

- user_accounts
- auth_sessions

Existing migrations and historical records are preserved.

## Password security

Passwords use scrypt with N=131072, r=8 and p=1.
Each password receives a random 128-bit salt.
The stored derived key is 256 bits.
Passwords must contain 12 to 128 characters.

## Authentication endpoints

POST /api/auth/register
POST /api/auth/login
GET /api/auth/me
POST /api/auth/logout

Login returns an opaque random bearer token.
Only the SHA-256 token digest is stored in the database.
Sessions expire after eight hours.
Logout revokes the selected session.

## Temporary abuse protection

Registration and login have process-local IP rate limits
and bounded concurrent password hashing.

## Verification

Tests use disposable SQLite databases.
The original tracked database must remain unchanged.

## Limitations

This is an authentication foundation, not complete platform privacy.

Part 2 must enforce incident and detection ownership and
dashboard/report authorization.

Part 3 must enforce evidence and recovery ownership and
integrate secure browser session handling.

Existing public records are not isolated by this part.

Production deployment requires HTTPS, distributed rate limiting,
request-size limits, session cleanup, email verification and
appropriate account recovery controls.

Do not deploy this intermediate implementation publicly.