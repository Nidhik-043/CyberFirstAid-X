# CyberFirstAid X shared integration contract v1.0

The Pydantic models in `backend/contracts.py` define the payloads producers can validate today. Existing scanner, assessment, emergency, recovery, and Evidence Vault routes retain their current responses. Central ingestion, persistence, correlation, timeline events, authorization, and platform risk calculation are planned work.

## Detection results

Validate at producer and consumer boundaries with `detection_result_adapter.validate_json(raw_json)` or `.validate_python(payload)`. Publish the validated result using `model_dump_json()`. The `category` discriminator selects `UrlPhishingResult`, `EmailPhishingResult`, `StaticMalwareResult`, or `RansomwareBehaviourResult`.

| Required field | Meaning and allowed values |
| --- | --- |
| `schema_version` | Literal string `1.0` |
| `result_id`, `idempotency_key` | Stable opaque IDs. Generate a unique result ID per finding and reuse both values on delivery retry. |
| `detector` | Producer `name`, algorithm or ruleset `version`, and `run_id`. A run can contain multiple results. |
| `category`, `subject` | `phishing` accepts `url` or `domain`, `email` accepts `message`, `malware` accepts `file`, and `ransomware` accepts `asset` or `behaviour_event`. Each subject includes an opaque `reference_id`. |
| `mode` | `actual` for ordinary analysis, or `simulated` for synthetic scenario observations. Mode describes provenance. |
| `status` | `completed`, `partial`, or `failed` |
| `observed_at`, `analyzed_at` | Observation and analysis timestamps in UTC. Analysis must be at or after observation. |
| `verdict` | `benign`, `suspicious`, `malicious`, or `inconclusive` |

| Conditionally required or optional field | Meaning |
| --- | --- |
| `simulation_id` | Required in simulated mode. Omit or use null in actual mode. |
| `confidence` | Nullable statistical detector confidence in `[0, 1]`. Leave absent or null when uncalibrated or unavailable. |
| `detector_risk` | Nullable detector-native assessment. If present, include integer `score` in `[0, 100]`, `policy_id: cfa_severity_v1`, and matching `severity`. The bands are low 0–29, medium 30–59, high 60–84, critical 85–100. The mapping labels the native score and leaves platform scoring for future ingestion. |
| `indicators` | Defaults to an empty array. Each item carries `code`, `source_layer`, a short redacted `explanation`, and optional `evidence_ids` that resolve within the same submission. |
| `evidence` | Defaults to an empty array. Evidence IDs must be unique within a result. |
| `limitations` | Stable machine-readable codes. Required and nonempty for partial and failed results. A failed result must be inconclusive and omit both scores or set them to null. A partial result may include any genuine available scores. |
| `incident_id` | Optional positive integer. Future ingestion verifies any supplied canonical reference. |

## Evidence, backup, and recovery

All standalone payloads carry `schema_version`. Nested evidence references inherit the enclosing version. Only fields marked optional may be omitted.

| Schema | Fields and invariants |
| --- | --- |
| `EvidenceReference` | `evidence_id`, `kind` (`vault_item`, `scan_artifact`, `verification_record`), optional `sha256` |
| `EvidenceIntegrityVerification` | `verification_id`, `evidence`, `checked_at`, expected and observed SHA-256 digests, `status` (`verified`, `modified`). Status must match the comparison. Any stored evidence digest must match the expected digest. |
| `EvidenceAuditEvent` | `event_id`, `evidence_id`, `occurred_at`, `event` and `status`. Upload accepts `success` or `failed`. Verification accepts `verified`, `modified`, or `failed`. |
| `BackupVerification` | `verification_id`, `backup_id`, `phase` (`backup`, `restored_copy`), `checked_at`, `expected_sha256`, optional `observed_sha256`, and `status` (`verified`, `mismatch`, `unavailable`). An absent digest requires `unavailable`. The `restored_copy_id` is required for `restored_copy` and must be absent or null for `backup`. |
| `SafeRestorationResult` | `restoration_id`, `backup_id`, `mode`, conditional `simulation_id`, `status` (`pending`, `in_progress`, `completed`, `failed`), and optional `restored_copy_id`, `verification`, `incident_id`. Completion requires verification of the exact restored copy and backup IDs. |
| `RansomwareBehaviourEvent` | `event_id`, `run_id`, `asset_id`, `observed_at`, `signal_code`, `mode`, conditional `simulation_id`, and optional `evidence`. A producer can use the event ID as a result's behaviour-event subject reference. |

Evidence verification checks an existing vault item against its recorded digest. Backup verification identifies the backup and the phase being verified. A successful backup check alone cannot complete a restoration.

## Validation, privacy, and error handling

- Unknown fields, missing required data, unsupported enum values, and coerced types are rejected. Use opaque IDs of up to 128 ASCII letters, digits, underscores, and hyphens, starting with a letter or digit. Versions also allow dots. SHA-256 digests use 64 lowercase hexadecimal characters.
- Send UTC timestamps ending in `Z` or `+00:00`, with optional fractional seconds up to six digits. Native Python datetime values require an explicit zero offset.
- Keep raw files, private email contents, credentials, raw URLs, internal paths, and command lines outside shared payloads. Generate or map opaque references at the producer boundary. Write indicator explanations from controlled redacted templates. Schema checks validate shape. Authorization and reference ownership require service-side checks.
- Catch Pydantic `ValidationError`. Report only an allowlisted field path and stable error code at external boundaries. Validation errors can contain original input. Omit raw payloads and field values from logs and client errors.

## Canonical incident IDs and planned ingestion

Use the positive SQLite `incidents.id` as the canonical platform incident identity. A future durable mapping should use `(legacy_system, legacy_report_id)` as a unique key with a foreign key to the canonical incident. For new reports, write the mapping when both IDs are known and verify retries against the original association. For historical reports, use an existing explicit linkage or a reviewed backfill with recorded provenance and supporting evidence. Leave ambiguous records unmapped and accessible through the legacy path. Descriptions alone provide insufficient evidence. This step creates no mapping rows or database changes.

The proposed `POST /api/v1/detection-results` is currently a documentation-only endpoint. Future ingestion will authenticate the producer, authorize incident and evidence references, deduplicate by producer scope and idempotency key, and reject same-key submissions with conflicting content. Plan HTTP 422 for invalid payloads, 409 for conflicting retries, and existing stored results for exact replays. Actual and simulated data stay distinct during correlation and dashboard aggregation. Platform risk will be stored separately with its own policy version and reasons.

Consumers should dispatch on `schema_version`. Because v1.0 rejects extra fields, new wire fields, values, or semantics need explicit version agreement and compatibility validation before rollout.

## Ownership and producer handoff

| Owner | Owns |
| --- | --- |
| Member 1 | URL and email phishing, static malware detection, scanner-specific APIs and UI |
| Member 2 | Ransomware behaviour detection, harmless simulated endpoint events, backup and recovery verification, Evidence Vault operations, feature-specific APIs and UI |
| Member 3 | Shared schemas, unified ingestion, central database, explainable platform risk, correlation, timeline, dashboard, incident management, emergency response integration, reports and history, authentication and authorization, final integration |

Member 1 should map the existing scanner output at a separate adapter boundary. Preserve the legacy response, assign opaque subject and run references, map the verdict explicitly, and use limitation codes for unavailable detector layers. Provide confidence only when the detector supports that interpretation.

Member 2 should produce schema-valid behaviour events and detection results from harmless fixtures, keeping the same simulation ID throughout a scenario. Emit vault integrity, backup verification, and restoration payloads independently. Keep legacy vault responses intact and pass opaque references to Member 3.

Keep feature routers and screens in their owning modules. Coordinate edits to shared schemas, route registration, navigation, migrations, and ingestion with Member 3. There is no ingestion call to make in this step. Validate fixtures locally and hand off a valid sample, its source-to-contract mapping, and any limitations.

The npm audit findings from baseline verification remain unresolved release blockers requiring review: critical `cross-spawn` and low `minimatch`.

## Synthetic JSON examples

The following object groups seven independent example payloads for readability and automated validation. The keys are fixture labels. Submit only the selected value to its validator. The first three use actual mode to illustrate ordinary analysis shapes, with fabricated subjects and results. The ransomware and restoration examples use simulation provenance.

```json
{
  "url_phishing": {
    "schema_version": "1.0",
    "result_id": "result-url-001",
    "idempotency_key": "url-run-001",
    "detector": {
      "name": "url_scanner",
      "version": "4.0",
      "run_id": "url-run-001"
    },
    "category": "phishing",
    "mode": "actual",
    "status": "completed",
    "observed_at": "2026-12-11T09:00:00Z",
    "analyzed_at": "2026-12-11T09:00:01Z",
    "subject": {
      "kind": "url",
      "reference_id": "synthetic-url-001"
    },
    "verdict": "suspicious",
    "detector_risk": {
      "score": 45,
      "severity": "medium",
      "policy_id": "cfa_severity_v1"
    },
    "indicators": [
      {
        "code": "HOST_LOOKALIKE",
        "source_layer": "url_rules",
        "explanation": "The synthetic hostname matched a lookalike rule.",
        "evidence_ids": [
          "artifact-001"
        ]
      }
    ],
    "evidence": [
      {
        "evidence_id": "artifact-001",
        "kind": "scan_artifact"
      }
    ]
  },
  "email_phishing": {
    "schema_version": "1.0",
    "result_id": "result-email-001",
    "idempotency_key": "email-run-001",
    "detector": {
      "name": "email_scanner",
      "version": "1.0",
      "run_id": "email-run-001"
    },
    "category": "email",
    "mode": "actual",
    "status": "completed",
    "observed_at": "2026-12-11T09:00:00Z",
    "analyzed_at": "2026-12-11T09:00:01Z",
    "subject": {
      "kind": "message",
      "reference_id": "synthetic-message-001"
    },
    "verdict": "suspicious",
    "detector_risk": {
      "score": 45,
      "severity": "medium",
      "policy_id": "cfa_severity_v1"
    },
    "indicators": [
      {
        "code": "SENDER_AUTH_MISMATCH",
        "source_layer": "header_analysis",
        "explanation": "The synthetic message failed a sender alignment check."
      }
    ],
    "evidence": [],
    "confidence": 0.82
  },
  "static_malware": {
    "schema_version": "1.0",
    "result_id": "result-malware-001",
    "idempotency_key": "malware-run-001",
    "detector": {
      "name": "malware_scanner",
      "version": "1.0",
      "run_id": "malware-run-001"
    },
    "category": "malware",
    "mode": "actual",
    "status": "completed",
    "observed_at": "2026-12-11T09:00:00Z",
    "analyzed_at": "2026-12-11T09:00:01Z",
    "subject": {
      "kind": "file",
      "reference_id": "synthetic-file-001"
    },
    "verdict": "benign",
    "detector_risk": {
      "score": 10,
      "severity": "low",
      "policy_id": "cfa_severity_v1"
    },
    "indicators": [],
    "evidence": [
      {
        "evidence_id": "synthetic-artifact-002",
        "kind": "scan_artifact",
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      }
    ]
  },
  "simulated_ransomware": {
    "schema_version": "1.0",
    "result_id": "result-ransomware-001",
    "idempotency_key": "ransomware-run-001",
    "detector": {
      "name": "ransomware_scanner",
      "version": "1.0",
      "run_id": "ransomware-run-001"
    },
    "category": "ransomware",
    "mode": "simulated",
    "status": "completed",
    "observed_at": "2026-12-11T09:00:00Z",
    "analyzed_at": "2026-12-11T09:00:01Z",
    "subject": {
      "kind": "behaviour_event",
      "reference_id": "synthetic-behaviour_event-001"
    },
    "verdict": "suspicious",
    "detector_risk": {
      "score": 45,
      "severity": "medium",
      "policy_id": "cfa_severity_v1"
    },
    "indicators": [
      {
        "code": "SYNTHETIC_BEHAVIOUR_ALERT",
        "source_layer": "fixture_replay",
        "explanation": "A harmless fixture emitted a behaviour alert."
      }
    ],
    "evidence": [],
    "simulation_id": "scenario-001"
  },
  "evidence_integrity": {
    "schema_version": "1.0",
    "verification_id": "evidence-check-001",
    "evidence": {
      "evidence_id": "vault-001",
      "kind": "vault_item",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    "checked_at": "2026-12-11T09:00:01Z",
    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "observed_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "status": "verified"
  },
  "backup_restoration": {
    "schema_version": "1.0",
    "mode": "simulated",
    "simulation_id": "scenario-001",
    "restoration_id": "restore-001",
    "backup_id": "backup-001",
    "restored_copy_id": "copy-001",
    "status": "completed",
    "verification": {
      "schema_version": "1.0",
      "verification_id": "restore-check-001",
      "backup_id": "backup-001",
      "phase": "restored_copy",
      "restored_copy_id": "copy-001",
      "checked_at": "2026-12-11T09:00:01Z",
      "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "observed_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "status": "verified"
    }
  },
  "partial_detection": {
    "schema_version": "1.0",
    "result_id": "result-partial-001",
    "idempotency_key": "partial-run-001",
    "detector": {
      "name": "email_scanner",
      "version": "1.0",
      "run_id": "partial-run-001"
    },
    "category": "email",
    "mode": "actual",
    "status": "partial",
    "observed_at": "2026-12-11T09:00:00Z",
    "analyzed_at": "2026-12-11T09:00:01Z",
    "subject": {
      "kind": "message",
      "reference_id": "synthetic-message-001"
    },
    "verdict": "inconclusive",
    "detector_risk": null,
    "indicators": [],
    "evidence": [],
    "limitations": [
      "HEADER_CHECK_UNAVAILABLE"
    ]
  }
}
```
