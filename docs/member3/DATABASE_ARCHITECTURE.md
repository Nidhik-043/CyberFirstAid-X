# CyberFirstAid X database architecture

## Runtime configuration

FastAPI initializes the database in its lifespan. The default is `backend/.runtime/cyberfirstaid.db`, resolved from the source directory. On first startup, the initializer opens the checked-in `backend/cyberfirstaid.db` snapshot in SQLite read-only immutable mode and publishes a working copy using a temporary file and a same-directory hard link. This preserves existing incident IDs and recovery progress. Later startups reuse the working copy. The tracked snapshot is rejected as an engine target, including existing aliases resolved by the filesystem. If the snapshot is absent, initialization creates an empty working database.

Set `CYBERFIRSTAID_DATABASE_URL` before importing or starting the application to choose a different target. Relative SQLite filenames resolve under `backend`. An explicitly configured database starts from its own contents and does not import the snapshot. Use an absolute path to an existing parent directory for deployment. Keep credentials in runtime configuration and avoid printing the URL. SQLite is verified. PostgreSQL has a transactional migration path and requires an approved installed driver and deployment verification. Other databases are outside the migration runner's supported targets. Use disposable file-backed SQLite databases for tests and for concurrent local smoke checks.

The default runtime directory, test directories, and loose backend SQLite files and sidecars are ignored. Put other local databases under the ignored runtime directory. The tracked snapshot is deliberately exempted from the ignore rule.

## Tables and relationships

| Table | Identity, fields, and constraints |
| --- | --- |
| `incidents` | Existing integer PK and incident assessment, status, and timestamps. Canonical incident identity. |
| `emergency_recovery_plans` | Existing integer PK and unique incident FK. Keeps questionnaire answers and plan timestamps. Cascade on incident deletion. |
| `emergency_recovery_tasks` | Existing integer PK and plan FK. Unique plan and task ID. Cascade on plan deletion. |
| `detection_results` | Opaque result PK and unique detector name plus idempotency key. Stores contract version, source and run, subject reference, verdict and status, UTC observation, analysis and receipt times, optional confidence and native risk, limitations, submission digest, and optional incident FK. Indexes cover run, category, mode, scenario, analyzed time, and incident. |
| `detection_evidence_refs` | Composite PK of result and evidence IDs. Holds evidence kind and optional SHA-256. Cascade on result deletion. |
| `threat_indicators` | Integer PK, result FK, unique per-result position, indexed indicator code and source layer. Cascade on result deletion. |
| `indicator_evidence_links` | Composite PK linking indicator and evidence within the same result. Composite FKs enforce that both sides share the result. |
| `legacy_incident_mappings` | Composite PK of legacy system and report ID. Indexed nullable incident FK, linkage kind, opaque proof reference, and creation time. |
| `incident_timeline_events` | Opaque event PK, incident FK, optional detection FK, code, UTC time, and provenance. Indexes cover incident, time, mode, and detection. Incident deletion cascades to its timeline. |
| `backup_verifications` | Opaque verification PK, indexed backup ID and mode, phase, optional exact copy ID, expected and observed digests, outcome and UTC check timestamp. |
| `restorations` | Opaque restoration PK, indexed backup ID, mode, and optional incident FK. Holds copy ID, status, timestamp, and unique nullable verification FK. |
| `schema_migrations` | Integer migration version PK and UTC applied timestamp. |

Incident deletion clears its FK in detection and restoration rows. It also clears the mapping FK while retaining the reserved legacy key as a tombstone. Deletion of a referenced detection clears the timeline's optional detection FK. No platform table stores a second copy of the existing incident or recovery records.

```mermaid
erDiagram
    incidents ||--o| emergency_recovery_plans : has
    emergency_recovery_plans ||--o{ emergency_recovery_tasks : contains
    incidents o|--o{ detection_results : links
    incidents o|--o{ legacy_incident_mappings : maps
    incidents ||--o{ incident_timeline_events : tracks
    detection_results o|--o{ incident_timeline_events : references
    detection_results ||--o{ detection_evidence_refs : cites
    detection_results ||--o{ threat_indicators : explains
    threat_indicators ||--o{ indicator_evidence_links : cites
    detection_evidence_refs ||--o{ indicator_evidence_links : resolves
    incidents o|--o{ restorations : tracks
    backup_verifications o|--o| restorations : verifies
```

## Migration and recovery procedure

1. Stop application writers and verify the target is a working database. Use SQLite's backup API or a filesystem copy after all connections have closed. Verify the backup opens and keep it in controlled storage before applying a migration.
2. Set `CYBERFIRSTAID_DATABASE_URL` for the intended working database. From the project root run `.\backend\venv\Scripts\python.exe -m backend.migrations`. FastAPI startup runs the same initializer.
3. Verify the `schema_migrations` ledger in the target, check that existing incident and recovery records are present, then start the application. Re-running the command skips recorded versions. Future changes must append a new version.
4. If initialization fails, stop rollout. SQLite uses explicit transactions and `BEGIN IMMEDIATE` for migration serialization. PostgreSQL uses a transaction-scoped advisory lock. DDL and ledger entries roll back together on the tested SQLite path. If operational recovery requires rollback after a successful migration, stop writers and restore the verified backup to the working target.

Version 1 adds only platform tables. Initialization creates missing legacy tables on a fresh database and rejects existing legacy tables missing expected columns. The runner rejects unknown and non-contiguous migration histories. It performs no historical mapping or data transformation.

## Repository and service interfaces

- `database.get_db()` injects a session for existing routes that own their commits. `database.transaction(engine, write=...)` owns commit and rollback for one internal unit of work. SQLite enables foreign keys per connection and takes an immediate write transaction on first database access in a write unit of work.
- `create_detection`, `get_detection`, `list_detections`, and `detection_payload` validate shared results, persist indicators and evidence links together, and reconstruct the response. Exact retries of the normalized submission return the existing result. Different normalized content with the same detector name and key conflicts. The producer must reserve unique keys across modes and scenarios. Result IDs are globally unique. Detector-native risk remains separate from future platform scoring.
- `create_incident_mapping` requires a canonical incident that exists, a valid uppercase CFA report ID, an explicit proof kind and reference, and a trusted linkage verifier. A verified existing tuple can be replayed. An attempt to change its incident ID or provenance conflicts. `get_incident_mapping` returns no record for unresolved historical reports. Descriptions are never used as linkage proof. No records are backfilled here.
- `record_timeline_event` and `list_timeline` use typed event codes. A linked detection must belong to the same incident, mode, and scenario. `store_backup_verification`, `get_backup_verification`, `store_restoration`, and `get_restoration` keep verification separate and enforce matching copy and backup identity on completed restorations.
- `platform_service.authorized_transaction` requires a caller-supplied authorization check for the operation and resource scope before entering a transaction. It translates validation and SQLAlchemy failures to stable internal error codes. `serialize_response` emits JSON-compatible fields from validated Pydantic models. Repository calls are internal and assume trusted service callers. No platform endpoints are registered in this step.

## Data separation and privacy

Detection, timeline, backup, and restoration rows carry explicit mode and simulation fields. Database checks require a scenario for simulated rows and forbid it for actual rows. Repository reads require an explicit mode and, for simulated reads, an exact scenario ID. Queries for dashboard or reporting must keep those scopes separate.

Pydantic rejects unknown fields and validates opaque IDs and digests. Adapters must generate or map opaque references and must keep credentials, private email bodies, executables, and filesystem paths outside the payload. The repository drops producer-supplied indicator narrative and reconstructs a short explanation from the validated signal code. It stores structured fields and a normalized retry digest. Logs use event codes and migration versions. Legacy API response formats are preserved.

## Verification and remaining integration

The SQLite tests cover initialization, read-only seeding, legacy record preservation, migration repeatability, migration and transaction rollback, foreign keys, concurrent delivery, idempotency conflicts, explicit mapping proof, evidence links, timelines, recovery consistency, mode isolation, and invalid payloads. The suite is run with `python -B -m unittest discover -s ai_module/tests -t . -v`. Test counts after Step 3 are 16 database and repository tests and 45 existing backend tests.

Public ingestion, principal-based authorization, adapters for real producer and vault ownership checks, platform risk, automatic correlation, and historical mapping review remain separate integration work. PostgreSQL runtime behavior and production backup procedures still require deployment validation. The critical `cross-spawn` and low `minimatch` npm audit findings remain unresolved release blockers requiring review.
