# Advanced Personalized Cyber Emergency Response

## Objective

Generate incident-specific defensive response plans using reviewed
threat findings, explainable platform risk and user-reported exposure.

## Architecture

Managed incident
-> Reviewed finding assignments
-> Unified threat intelligence records
-> Explainable platform risk
-> Exposure questionnaire
-> Rule-based response engine
-> Persistent response plan
-> Interactive response checklist
-> Incident timeline

## Preserved functionality

The original emergency assistant, eight incident categories,
42 assessment questions, contact service and recovery tracker
remain available.

The advanced response centre adds nine exposure questions.

## Threat coverage

- Phishing
- Email threats
- Malware
- Ransomware
- Other managed incidents

## Database migration

Migration V3 adds:

- advanced_response_plans
- advanced_response_tasks

The existing database tables and tracked database snapshot
are preserved.

## API operations

GET /api/platform/response/{incident_id}

POST /api/platform/response/{incident_id}/generate

PATCH /api/platform/response/{incident_id}/tasks/{task_id}

The canonical incident identifier is the integer id returned
by the Incident Management service.

## Frontend

/response-centre

Features:

- Actual and simulated scope selection
- Managed incident list
- Numeric incident selection
- Personalized exposure questionnaire
- Saved plan risk and finding references
- Immediate, high-priority and follow-up actions
- Persistent checklist completion
- Response progress
- Emergency contact endpoint integration
- Safety and uncertainty information
- Dashboard and incident management navigation

## Response behavior

Only reviewed findings assigned to the selected managed incident
are included in the response plan.

The platform risk engine provides the severity used by the
response rules.

Unchanged checklist tasks retain completion during regeneration.
Revised tasks require renewed completion.
Obsolete tasks are retained but excluded from active progress.

## Timeline

Response plan creation and action completion are recorded.
Identical completion retries do not duplicate events.

## Safety

Actual and simulated incidents are separately scoped.
Simulation recommendations carry explicit training warnings.
No commands are executed against affected devices.
No files are deleted.
No emergency calls or external reports are submitted automatically.
Risk severity is not a probability of compromise.
Checklist completion is self-reported.

## Testing

29 response engine and persistence tests.

5 additional reviewed-finding integration tests.

Complete existing backend regression.

Frontend lint and production build.

All new backend tests use disposable SQLite databases.

## Limitations and remaining integration

The advanced questionnaire complements the original 42-question
workflow rather than merging both questionnaires.

The advanced response checklist is stored separately from the
legacy recovery tracker. Step 11 will integrate these workflows.

Risk and finding references reflect the last generated plan.
Regeneration is required after additional findings are linked.

The incident selector uses the current API page of results.
Full frontend pagination remains pending.

Plan revisions and task reopening do not yet have dedicated
timeline event types.

The linked-finding tests use synthetic contract fixtures and
trusted test authorization callbacks, not authenticated users.

Local-only API access is not production authentication.

Production RBAC, legacy endpoint safeguards, teammate detector
integration, HTTP-level security testing and final browser
verification remain pending.