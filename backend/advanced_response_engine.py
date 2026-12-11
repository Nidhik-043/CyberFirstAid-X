from backend.advanced_response_contracts import ResponseAnswers
from backend.risk_engine import assess_platform_risk


POLICY_VERSION = "1.0"

QUESTIONS = {
    "clicked_link": "Did you click a suspicious link?",
    "credentials_entered": "Did you enter passwords or other credentials?",
    "attachment_opened": "Did you open a suspicious attachment?",
    "suspicious_activity": "Have you noticed unauthorized account or device activity?",
    "files_encrypted": "Are files unexpectedly encrypted or inaccessible?",
    "money_lost": "Has money been transferred without your authorization?",
    "device_isolated": "Has the affected device already been isolated?",
    "backup_available": "Is a known-good backup available?",
    "organization_device": "Does the affected device belong to an organization?",
}

PRIORITIES = {
    "immediate": 0,
    "high": 1,
    "follow_up": 2,
}

SEVERITIES = {
    "unassessed": -1,
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def build_response(category, findings, payload):
    answers = ResponseAnswers.model_validate(payload)
    tasks = {}

    assessments = [assess_platform_risk(item) for item in findings]

    severity = max(
        (item.severity for item in assessments),
        key=lambda value: SEVERITIES[value],
        default="unassessed",
    )

    categories = {category}

    for item in assessments:
        categories.add(item.category)

    def add(code, title, instructions, priority, reason):
        task = {
            "task_id": code,
            "title": title,
            "instructions": instructions,
            "priority": priority,
            "reason": reason,
        }

        if answers.mode == "simulated":
            task["instructions"] = (
                "SIMULATION ONLY: Discuss or demonstrate this action "
                "in an authorized training environment. Do not perform "
                "it against real accounts or devices. " + instructions
            )

        previous = tasks.get(code)

        if previous is None or PRIORITIES[priority] < PRIORITIES[previous["priority"]]:
            tasks[code] = task

    add(
        "preserve-evidence",
        "Preserve incident evidence",
        "Record relevant timestamps, screenshots and messages. "
        "Do not delete original evidence or upload sensitive information publicly.",
        "high",
        "Evidence supports investigation and reporting.",
    )

    add(
        "verify-incident",
        "Confirm the incident",
        "Review the available findings and verify suspicious activity "
        "with a trusted security professional when necessary.",
        "high",
        "Automated findings are not definitive proof of compromise.",
    )

    if severity in {"high", "critical"}:
        add(
            "urgent-review",
            "Request urgent security review",
            "Contact your authorized security team or a qualified incident "
            "response professional. Explain the observed findings and uncertainty.",
            "immediate",
            "Stored threat findings have elevated platform risk.",
        )

    if categories.intersection({"phishing", "email"}):
        add(
            "stop-interaction",
            "Stop interacting with suspicious content",
            "Do not reopen the link, attachment or message. Verify the "
            "sender through a separate trusted communication channel.",
            "immediate",
            "Phishing or email-related exposure is suspected.",
        )

        add(
            "report-message",
            "Report the suspicious message",
            "Use the email provider or organization security reporting "
            "mechanism. Preserve the original message where permitted.",
            "high",
            "Reporting supports investigation and prevents further exposure.",
        )

    if answers.clicked_link == "yes":
        add(
            "review-link-exposure",
            "Review link exposure",
            "Check whether information was submitted or files downloaded. "
            "Avoid revisiting the suspicious website.",
            "high",
            "The user reported opening a suspicious link.",
        )

    if answers.credentials_entered == "yes" or answers.suspicious_activity == "yes":
        add(
            "secure-account",
            "Secure potentially compromised accounts",
            "From a known-clean device, use the official service website "
            "to change affected passwords, revoke unfamiliar sessions and "
            "enable multifactor authentication.",
            "immediate",
            "Credential exposure or unauthorized activity was reported.",
        )

    if answers.credentials_entered == "unsure":
        add(
            "check-credential-exposure",
            "Check possible credential exposure",
            "Determine whether credentials were submitted. Review account "
            "security notifications using the official service.",
            "high",
            "Credential exposure is uncertain.",
        )

    endpoint_risk = (
        bool(categories.intersection({"malware", "ransomware"}))
        or answers.attachment_opened == "yes"
        or answers.files_encrypted == "yes"
    )

    if endpoint_risk:
        if answers.device_isolated != "yes":
            add(
                "isolate-device",
                "Safely contain the affected device",
                "If authorized and safe, disconnect the affected device "
                "from the network. For critical or managed systems, follow "
                "the organization's incident response procedure.",
                "immediate",
                "Possible endpoint compromise requires containment.",
            )
        else:
            add(
                "maintain-isolation",
                "Maintain device isolation",
                "Keep the affected device isolated until an authorized "
                "security professional confirms it is safe to reconnect.",
                "high",
                "The user reports that isolation is already complete.",
            )

        add(
            "endpoint-investigation",
            "Arrange a safe endpoint investigation",
            "Do not execute suspicious files. Use trusted security tools "
            "and authorized professional investigation procedures.",
            "high",
            "Malware or attachment-related exposure requires review.",
        )

    if "ransomware" in categories or answers.files_encrypted == "yes":
        add(
            "protect-backups",
            "Protect unaffected backups",
            "Prevent affected devices from accessing clean backups. "
            "Do not overwrite original backups or encrypted evidence.",
            "immediate",
            "Possible ransomware activity threatens recovery resources.",
        )

        add(
            "ransomware-review",
            "Arrange ransomware incident review",
            "Contact authorized incident response professionals. "
            "Avoid contacting attackers or making payment decisions alone.",
            "immediate",
            "Ransomware indicators or unexpected encryption were reported.",
        )

        if answers.backup_available == "yes":
            add(
                "verify-backup",
                "Verify backup integrity",
                "Validate a known-good backup in an isolated environment "
                "before attempting authorized restoration.",
                "high",
                "A backup is reported to be available.",
            )
        else:
            add(
                "locate-backup",
                "Identify available recovery sources",
                "Review authorized offline backups and recovery options "
                "with the responsible administrator.",
                "high",
                "Backup availability is missing or uncertain.",
            )

    if answers.money_lost == "yes":
        add(
            "financial-response",
            "Contact the bank immediately",
            "Use the bank's official fraud reporting channel. In India, "
            "financial cyber fraud can also be reported through helpline 1930.",
            "immediate",
            "Unauthorized financial loss was reported.",
        )

    if answers.organization_device == "yes":
        add(
            "notify-organization",
            "Notify the organization's security team",
            "Follow internal reporting and incident response procedures. "
            "Do not make unauthorized changes to managed systems.",
            "immediate",
            "The affected device belongs to an organization.",
        )

    add(
        "monitor-recovery",
        "Monitor recovery and account activity",
        "Review security alerts and account activity. Document further "
        "changes and seek professional assistance if suspicious activity continues.",
        "follow_up",
        "Continued monitoring helps identify recurring compromise.",
    )

    limitations = [
        "Recommendations are rule-based defensive guidance.",
        "Platform risk is not a probability of compromise.",
        "Completing a checklist item does not prove that recovery succeeded.",
        "No device commands or external reporting actions are executed.",
    ]

    if not findings:
        limitations.append(
            "No reviewed detection findings are linked to this incident."
        )

    if any(value == "unsure" for value in answers.model_dump().values()):
        limitations.append("Some exposure details remain uncertain.")

    if any(item.needs_review for item in assessments):
        limitations.append("One or more threat findings require review.")

    if answers.mode == "simulated":
        limitations.append("Training scenario only; no real-world response is implied.")

    return {
        "policy_version": POLICY_VERSION,
        "severity": severity,
        "finding_ids": sorted({item.result_id for item in assessments}),
        "limitations": limitations,
        "tasks": sorted(
            tasks.values(),
            key=lambda task: (PRIORITIES[task["priority"]], task["task_id"]),
        ),
    }