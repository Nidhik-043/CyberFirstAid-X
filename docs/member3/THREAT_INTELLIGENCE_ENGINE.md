# CyberFirstAid X - Unified Threat Intelligence Engine

## Objective

Provide a common internal intelligence service for URL phishing,
email phishing, static malware and ransomware behaviour findings.

## Architecture

Producer module
    -> Shared contract validation
    -> Trusted authorization boundary
    -> Unified intelligence service
    -> Central repository
    -> SQLite database

## Implemented modules

- backend/threat_intelligence.py
- backend/intelligence_adapter.py
- ai_module/tests/test_threat_intelligence.py

## Service interfaces

UnifiedThreatIntelligence provides:

- ingest: validate and persist one finding.
- ingest_batch: atomic ingestion of up to 100 findings.
- get_result: retrieve one finding within a provenance scope.
- search: filter and paginate stored findings.
- summarize: descriptive counts of stored intelligence.

Exact normalized retries return duplicate status.
Conflicting submissions are rejected.

Batch failures roll back the entire transaction.
Mixed provenance batches are rejected.

## Producer integration

All four detector categories use shared contract version 1.0.

Member 1 can submit normalized URL phishing, email phishing
and static malware findings.

Member 2 can submit normalized ransomware behaviour findings.

The legacy URL adapter preserves the existing classification
and detector-native score without storing the raw URL.

Producer IDs and timestamps must be stable across retries.

## Authorization and privacy

This is an internal service, not a public HTTP endpoint.

Trusted callers must supply an authorization callback covering
the complete operation and requested resource scope.

The callbacks do not replace authentication or RBAC.

Actual findings and each simulated scenario are queried separately.
No raw email bodies, executable files or credentials are required.

Opaque identifiers and evidence references are validated through
the existing shared contracts and repository.

Evidence references do not by themselves prove evidence integrity
or ownership.

## Risk and correlation boundaries

Detector-native scores and confidence remain distinct.

Unknown scores remain null. No platform score is fabricated.

Severity summaries describe producer-reported native severity.

Automatic incident correlation and platform risk assessment
will be implemented in subsequent development steps.

## Current limitations

Search and summary use repository-level scoped retrieval followed
by in-memory filtering. Database-level pagination is a future
scalability improvement.

New teammate detectors must be connected after their handoff.

Public ingestion and principal-based authorization are pending.

Existing phishing API response formats remain unchanged.

PostgreSQL runtime verification remains pending.

The existing critical cross-spawn and low minimatch dependency
audit findings remain unresolved release blockers.

## Testing

Run from the repository root:

python -B -m unittest ai_module.tests.test_threat_intelligence -v

Full regression suite:

python -B -m unittest discover -s ai_module/tests -t . -v

All new intelligence tests use disposable SQLite databases
and harmless synthetic fixtures.