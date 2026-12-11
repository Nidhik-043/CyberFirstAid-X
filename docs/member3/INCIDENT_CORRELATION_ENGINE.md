# CyberFirstAid X - Incident Correlation Engine

## Objective

Identify potentially related security findings and provide
explainable incident-level risk aggregation.

## Modules

- backend/correlation_policy.py
- backend/correlation_engine.py
- backend/correlation_service.py
- ai_module/tests/test_incident_correlation.py

## Supported categories

- URL phishing
- Email phishing
- Static malware
- Ransomware behaviour

## Correlation policy

Policy ID: cfa_incident_correlation_v1
Version: 1.0

New candidate relationships require a shared subject reference,
a supported subject fingerprint, or a shared evidence reference
within a one-hour observation window.

Opaque subject references are scoped to the producing detector.

A shared reference is a candidate signal, not proof of ownership,
evidence integrity or a confirmed causal relationship.

Time proximity alone is insufficient.

## Correlation decisions

- candidate: potential relationship requiring review.
- already_linked: existing common canonical incident ID.
- conflict: findings assigned to different incidents.
- unrelated: insufficient linkage or outside time window.
- excluded: incompatible provenance.
- duplicate: repeated detection result identifier.
- insufficient_information: failed detection.

## Incident risk aggregation

Only findings already assigned to the same canonical incident
and provenance scope can be aggregated.

The highest assessed platform finding score determines the
incident risk severity.

Duplicate result IDs do not inflate risk.

Unassessed findings remain visible and require review.

Scores are not added together or interpreted as probabilities.

## Database integration

IncidentCorrelationService provides:

- compare_results
- find_candidates
- incident_summary

All operations use authorized read transactions.

Actual findings and individual simulated scenarios are isolated.

The service does not modify existing incident assignments.

## Safety and authorization

No automatic destructive merges are performed.

Candidate relationships require authorized review before
persistent assignment to an incident.

Existing incident IDs and detection records remain unchanged.

No public HTTP endpoints are introduced.

Authentication and principal-based resource authorization
remain pending.

## Operational limits

The initial correlation window is 3600 seconds.

The internal service accepts at most 500 findings per scope
and returns at most 100 candidate relationships.

Larger scopes require database-level query improvements.

## Remaining work

- Persistent candidate review and approved incident assignment.
- Automatic incident creation for confirmed relationships.
- Incident status and lifecycle management.
- Timeline integration.
- Dashboard and Incident Management Centre.
- Verified cross-detector fingerprint interoperability.
- Historical risk assessment snapshots.
- Authentication and teammate module integration.
- PostgreSQL runtime verification.
- Resolution of outstanding npm security audit findings.

## Testing

All integration tests use disposable SQLite databases.

Run:

python -B -m unittest ai_module.tests.test_incident_correlation -v

Full regression:

python -B -m unittest discover -s ai_module/tests -t . -v