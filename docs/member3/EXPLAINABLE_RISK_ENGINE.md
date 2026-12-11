# CyberFirstAid X - Explainable Risk Assessment Engine

## Objective

Calculate transparent platform risk assessments from validated
phishing, email, malware and ransomware findings.

## Implemented modules

- backend/risk_policy.py
- backend/risk_engine.py
- backend/risk_service.py
- ai_module/tests/test_platform_risk.py

## Policy version

Policy ID: cfa_platform_risk_v1
Version: 1.0

The policy is a deterministic engineering heuristic.
It is not a statistically calibrated probability model.

## Verdict baseline

| Verdict | Baseline |
|---|---:|
| Benign | 10 |
| Suspicious | 50 |
| Malicious | 80 |
| Inconclusive | Unassessed |

## Risk calculation

When detector-native risk is available:

Platform score =
round(0.60 * verdict baseline)
+ round(0.40 * detector-native score)

Suspicious findings have a minimum score of 30.
Malicious findings have a minimum score of 60.

When detector-native risk is unavailable, the verdict baseline
is used provisionally and the limitation is disclosed.

Failed and inconclusive findings receive no numerical score.

## Severity thresholds

| Score | Severity |
|---|---|
| 0-29 | Low |
| 30-59 | Medium |
| 60-84 | High |
| 85-100 | Critical |
| Null | Unassessed |

## Explainability

Each assessment contains:

- Original detection result identifier.
- Threat category.
- Policy identifier and version.
- Platform score and severity.
- Detector-native score.
- Detector confidence.
- Individual score contributions.
- Review reasons.
- Detection limitations.
- Indicator codes.
- Evidence references.
- Recommended defensive actions.
- Actual or simulated provenance.

The sum of numerical risk contributions equals the final score.

Indicator codes and evidence references provide context.
They do not independently increase the score because their
meaning, reliability and independence require verification.

## Uncertainty and human review

Review is requested for:

- Failed or partial detection.
- Inconclusive verdict.
- Missing native score.
- Missing or low confidence.
- Conflicting verdict and detector-native risk.
- Detection limitations.
- Malicious or high-priority findings.
- Simulated findings.

Confidence is never treated as a probability of harm.

## Service integration

PlatformRiskService provides:

- assess_result
- list_assessments
- summarize

The service reads validated findings from the central database.

Assessments are calculated on demand using the versioned policy.
Existing detection records remain unchanged.

Summary counts distinguish unassessed findings from low risk.

Average and maximum scores are descriptive finding statistics,
not an overall incident risk calculation.

## Security

The service requires trusted authorization callbacks.
It does not expose new public HTTP endpoints.

Actual findings and simulated scenarios remain isolated.

Simulation recommendations must not initiate real-world actions.

No executable malware or ransomware is used.

## Remaining work

- Empirical validation and calibration of policy weights.
- Historical risk assessment snapshots and policy audit history.
- Incident-level correlation and aggregation.
- Incident timeline integration.
- Dashboard integration.
- Authentication and principal-based authorization.
- Teammate detector integration.
- Database-level pagination for large datasets.
- PostgreSQL runtime verification.

The critical cross-spawn and low minimatch dependency findings
remain unresolved release blockers.

## Testing

All new database integration tests use disposable SQLite databases.

Run the risk tests:

python -B -m unittest ai_module.tests.test_platform_risk -v

Run all backend regression tests:

python -B -m unittest discover -s ai_module/tests -t . -v