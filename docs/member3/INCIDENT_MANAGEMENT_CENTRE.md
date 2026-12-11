# CyberFirstAid X - Incident Management Centre

## Implementation

- Persistent managed incidents with unique public identifiers.
- Explicit actual or simulated provenance.
- Reviewed finding assignment.
- Active, resolved and reopened incident lifecycle.
- Incident risk calculated from reviewed findings.
- Chronological incident events.
- Evidence references and recovery associations.
- Responsive incident management interface.
- Dashboard incident count integration.

## Database

Migration version 2 adds:

- managed_incidents
- reviewed_finding_assignments

Existing incident IDs and detection submission digests
are preserved. No historical incidents are automatically
classified or mapped.

## API

GET /api/platform/incidents
POST /api/platform/incidents
GET /api/platform/incidents/available-findings
GET /api/platform/incidents/{incident_id}
POST /api/platform/incidents/{incident_id}/assign
PATCH /api/platform/incidents/{incident_id}/status

## Frontend

/incidents

The Security Dashboard provides a navigation link.

Regular scoped CSS is used to avoid the previous CSS
module rendering issue.

## Assignment policy

A finding must be stored, eligible, unlinked, in the
same provenance scope and explicitly reviewed.

Assignments are not automatic merges.

Existing producer-supplied incident links are not silently
converted into reviewed managed assignments.

Original submission digests remain unchanged for retries.

## Risk

The maximum assessed reviewed finding score is used.
An incident without assessed findings remains unassessed.

Scores are heuristic and not probabilities.

## Security limitations

The API is restricted to opt-in local development.
Mutations require an approved local origin and action header.

The current review confirmation is not authenticated
reviewer identity or independent evidence verification.

Use only non-sensitive development data.

Existing legacy incident routes require additional lifecycle,
authorization and provenance safeguards during integration.

Evidence references are not proof of vault ownership
or successful integrity verification.

Recovery links do not yet automatically select the incident.

No automatic legacy incident mapping is performed.

Full authentication, ownership checks, stronger concurrency
controls, PostgreSQL verification and release security
review remain pending.

## Migration safety

The tracked database must remain unchanged.
Run migrations only on disposable test databases during
development verification.

Before migrating a working database, stop writers and
create a verified backup.

## Tests

python -B -m unittest ai_module.tests.test_incident_management -v

python -B -m unittest discover -s ai_module/tests -t . -v