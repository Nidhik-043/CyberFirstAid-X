# CyberFirstAid X - Incident Timeline Engine

## Objective

Maintain a chronological record of confirmed cybersecurity
incident events.

## Implementation

- backend/timeline_policy.py
- backend/timeline_engine.py
- backend/timeline_service.py
- ai_module/tests/test_incident_timeline.py

## Database

Reuses the existing incident_timeline_events table introduced
by migration v1.

No new tables or schema migrations are required.

Each event contains an opaque event identifier, canonical
incident identifier, controlled event code, UTC timestamp,
actual or simulated provenance and optional detection reference.

## Event groups

- Incident lifecycle
- Threat detection
- Threat analysis
- Risk assessment
- Incident correlation
- Evidence management
- Incident response
- Recovery and restoration

## Service operations

IncidentTimelineService provides:

- record_event: persist a confirmed event.
- record_batch: atomically persist events in one incident scope.
- sync_detection: derive events from a stored linked finding.
- get_timeline: chronological history, filters and pagination.

## Detection integration

The detection synchronization operation records observation,
analysis outcome and evidence-reference events using timestamps
from the stored finding.

Failed or partial analysis is never presented as successful.

An evidence reference is not proof that the underlying evidence
was collected or independently verified.

Unlinked detections cannot create incident timeline events.

## Idempotency

Source-derived event identifiers use SHA-256 over the canonical
incident, provenance, event code and source identity.

Exact retries return the existing event.

Conflicting content under the same identifier is rejected.

Batch failures roll back the transaction.

## Authorization and provenance

All service operations require a trusted authorization callback.

Callers must authorize the exact incident and provenance scope.

Actual data and separate simulation scenarios remain isolated.

Trusted producers must verify underlying actions before recording
risk, correlation, evidence, response or recovery events.

The event vocabulary does not itself prove that an action occurred.

## Chronological ordering

Events are ordered by UTC timestamp and event identifier.

The read service provides event-group filters, pagination,
first and last event timestamps and group counts.

Reads do not create events or modify existing records.

## Privacy

Only controlled event codes and opaque identifiers are stored.

No raw email contents, passwords, private paths or executable
malware are stored in timeline events.

## Limitations and remaining integration

- Detection synchronization is an explicit internal operation.
- Automatic producer hooks remain pending.
- Risk assessment and correlation event hooks remain pending.
- Evidence Vault and recovery event producers remain pending.
- Existing historical records are not automatically backfilled.
- The current table does not store full historical risk snapshots.
- Timeline rows follow the existing incident deletion policy.
- This is not a tamper-proof forensic audit ledger.
- Principal-based authorization and public APIs remain pending.
- Dashboard and timeline frontend remain pending.
- Large histories need database-level pagination.
- PostgreSQL runtime verification remains pending.
- Existing npm audit findings remain unresolved.

## Testing

All new database tests use disposable SQLite databases.

Run:

python -B -m unittest ai_module.tests.test_incident_timeline -v

Full regression:

python -B -m unittest discover -s ai_module/tests -t . -v