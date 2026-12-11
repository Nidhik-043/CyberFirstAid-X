# CyberFirstAid X Security Reports and Incident History

## Objective

Provide incident-specific consolidated reports using
existing managed incident, reviewed finding, platform risk,
evidence, emergency response, recovery and timeline records.

## Architecture

Managed Incident
-> Reviewed Threat Findings
-> Explainable Risk Assessment
-> Evidence References
-> Emergency Response
-> Recovery and Restoration Records
-> Chronological Timeline
-> Consolidated Report
-> PDF and JSON Export

## Frontend

/reports-centre

The original /report page remains unchanged.

Navigation is provided from the dashboard, incident
management and recovery centre.

## API

GET /api/platform/reports/history

GET /api/platform/reports/{incident_id}

GET /api/platform/reports/{incident_id}/download/pdf

GET /api/platform/reports/{incident_id}/download/json

The download formats share one validated reporting service.

All routes require the existing local development guard.

Responses are not intended for shared caching.

## History filters

- Actual or simulated mode
- Exact simulation ID
- Incident title, numeric ID or public reference
- Incident category
- Active or resolved status
- Computed risk severity
- Newest or oldest order
- Offset and limit pagination

Severity counts represent the complete filtered result set,
not only the current page.

## Report contents

- Incident metadata and generation timestamp
- Executive risk summary
- Reviewed findings
- Explainable risk factors
- Evidence references and recorded SHA-256 values
- Emergency response progress
- Existing recovery tracker progress
- Backup verification records
- Safe restoration records
- Chronological incident timeline
- Limitations and review requirements

## Risk calculation

The report uses the maximum assessed finding score.

No finding score is fabricated when information is
insufficient.

The score is not a probability.

## Export behaviour

JSON reports preserve the complete structured report.

PDF reports use ReportLab and contain readable investigation
sections, page numbers and simulation labels.

Exports are generated in memory without writing reports
to the server filesystem.

Each download regenerates the report from current records.
It is not an immutable copy of an earlier browser preview.

## Security and privacy

Actual and simulated records are separated.

Only reviewed findings associated with the selected
managed incident are included.

Raw evidence files, credentials and arbitrary filesystem
paths are not exported by this service.

Incident titles are included and may contain user-entered
sensitive information. Review reports before sharing.

Recorded hashes do not certify live file integrity.

Recovery and response completion remain self-reported.

No incident, evidence or recovery data is modified by
report generation.

## Database

Existing migrations V1, V2 and V3 are reused.

No new migration is required.

## Dependencies

Install requirements-reporting.txt alongside the existing
backend dependencies.

ReportLab is required for PDF export.

## Testing

Forty reporting tests cover scope isolation, filtering,
pagination, risk, evidence, response, timeline, restoration,
JSON serialization and PDF generation.

All database tests use disposable SQLite databases.

The complete backend regression and frontend build are
verified after implementation.

## Remaining limitations

History currently computes risk per matching incident
before pagination. Large production datasets require
query optimization or indexed risk summaries.

PDF generation is synchronous and should receive resource
limits before production deployment.

The PDF uses standard Helvetica fonts. Full multilingual
font coverage requires additional font configuration.

PDF signature tests verify generation, not visual layout.
Manual PDF opening and layout verification are required.

The reporting service reuses existing internal recovery
service helpers and may require adaptation if those
interfaces change.

Legacy incidents without managed incident metadata are
not automatically included.

Reports reflect current stored data, not archived
point-in-time versions.

Trusted producer integration, live evidence verification,
production authentication and resource ownership controls
remain pending.