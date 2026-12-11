# Member 2 - Ransomware Detection and Recovery

## Implemented Features

- Static suspicious file analysis
- SHA-256 fingerprint generation
- Explainable risk assessment
- Live sandbox activity monitoring
- Automatic sandbox creation
- One-click safe activity testing
- Synthetic ransomware simulation
- Backup creation and sample file restoration
- Integrity verification
- Evidence report generation
- Evidence Vault integration
- Ransomware recovery guidance
- Collapsible frontend sections

## Frontend

Route: /ransomware

Available tabs:
- File Analysis
- Live Protection
- Demo Lab

## Safety

- No actual malware execution.
- No automatic personal file modification.
- Live monitoring is restricted to the dedicated sandbox.
- Uploaded files are inspected without execution.
- Recovery uses harmless sample files.
- Risk scores are heuristic indicators, not confirmed malware verdicts.

## Integration

The ransomware API routers are registered in backend/main.py.

Install backend dependencies using backend/requirements.txt.

## Testing

Run:
python -m unittest discover -s tests/member2 -p "test_*.py" -v

Frontend validation:
npx.cmd tsc --noEmit

## Future Enhancements

- User-selected folder monitoring
- Interactive virtual ransomware demonstration
- Improved visual dashboard
- Additional live monitoring tests
