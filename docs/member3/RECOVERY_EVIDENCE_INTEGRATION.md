# Recovery, Backup and Evidence Integration

## Objective

Provide one incident-specific recovery view using existing
response, recovery, evidence and restoration records.

## Architecture

Managed Incident
-> Reviewed Findings
-> Evidence References
-> Advanced Response Plan
-> Existing Recovery Plan
-> Backup Verification Records
-> Restoration Records
-> Recovery and Evidence Centre
-> Incident Timeline

## API operations

GET /api/platform/recovery/{incident_id}

POST /api/platform/recovery/{incident_id}/sync-timeline

Both operations require the local development access guard.
Timeline synchronization additionally requires the permitted
local Origin and X-CFA-Local-Action header.

## Frontend

/recovery-centre

Navigation is available from the dashboard, incident management
and advanced emergency response centre.

## Response and recovery progress

Progress is calculated from the latest persisted checklist tasks.

The advanced response and legacy recovery workflows are shown
separately to prevent double-counting.

Updates remain owned by their original services.

The legacy recovery workflow is excluded from simulated views
because its original schema does not provide simulation scope.

## Evidence references

Only evidence references from reviewed findings assigned to
the selected managed incident are displayed.

Recorded SHA-256 values are not treated as live verification.

Evidence file content, ownership and current integrity must be
confirmed by the trusted evidence producer.

## Backup and restoration

Restoration records must match the selected incident and scope.

Backup verification records are included through explicit
restoration references, with matching backup and copy IDs.

Stored hash equality is displayed separately from live integrity.

Unassociated backup records are excluded.

No file copying, deletion, restoration or device operation is
performed by the integration service.

## Timeline

Eligible stored recovery and restoration records can be
synchronized into the existing incident timeline.

Deterministic event identifiers prevent duplicate events
during repeated synchronization.

RECOVERY_STARTED records the first synchronization of an
existing recovery plan, not its historical creation time.

Existing finding-linked evidence events remain owned by the
incident assignment and timeline services.

## Database

No new migration is introduced.

The service reuses existing migration V1, V2 and V3 tables.

## Tests

Thirty integration tests use disposable SQLite databases.

The complete backend regression suite is run after the
new tests.

Frontend lint and production build are verified.

## Remaining integration boundaries

Member 2 owns actual evidence collection, live SHA-256
verification, backup verification and safe restoration.

The shared producer interfaces must be connected during
team integration.

Standalone backup verification records need an explicit
incident association contract before they can be displayed
without a restoration record.

The integration centre does not write to the legacy recovery
checklist or automatically mirror advanced response tasks.

Evidence verification outcomes and recovery task completion
events require trusted producer integration.

The legacy filesystem evidence vault is not automatically
mapped to managed incidents.

Production authentication, resource ownership authorization,
HTTP-level security testing and full team integration remain
pending.

The frontend reads one API page of managed incidents and
supports explicit numeric incident selection.