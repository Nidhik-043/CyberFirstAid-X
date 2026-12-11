"""Generate downloadable reports entirely in memory."""

import json
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    ParagraphStyle,
    getSampleStyleSheet,
)
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


def export_json(report):
    return json.dumps(
        report,
        ensure_ascii=False,
        indent=2,
        allow_nan=False,
    ).encode("utf-8")


def display(value):
    if value is None:
        return "Unavailable"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    return str(value)


def export_pdf(report):
    output = BytesIO()

    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=19 * mm,
        bottomMargin=19 * mm,
        title="CyberFirstAid X Incident Investigation Report",
        author="CyberFirstAid X",
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="CFA_Title",
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=27,
        textColor=colors.HexColor("#123047"),
        spaceAfter=14,
    ))

    styles.add(ParagraphStyle(
        name="CFA_Heading",
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#087F78"),
        spaceBefore=15,
        spaceAfter=8,
    ))

    styles.add(ParagraphStyle(
        name="CFA_Body",
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        spaceAfter=5,
        splitLongWords=True,
    ))

    styles.add(ParagraphStyle(
        name="CFA_Warning",
        parent=styles["CFA_Body"],
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#9A3412"),
        alignment=TA_CENTER,
        spaceAfter=12,
    ))

    story = []

    def paragraph(value, style="CFA_Body"):
        return Paragraph(
            escape(display(value)),
            styles[style],
        )

    def heading(value):
        story.append(paragraph(value, "CFA_Heading"))

    def body(value):
        story.append(paragraph(value))

    def fields(items):
        for label, value in items:
            story.append(Paragraph(
                "<b>" + escape(str(label)) + ":</b> "
                + escape(display(value)),
                styles["CFA_Body"],
            ))

    def records(items, keys):
        if not items:
            body("No associated records available.")
            return

        for item in items:
            fields([
                (label, item.get(key))
                for label, key in keys
            ])
            story.append(Spacer(1, 7))

    story.append(paragraph(
        "CYBERFIRSTAID X",
        "CFA_Title",
    ))

    story.append(paragraph(
        "Incident Investigation Report",
        "CFA_Heading",
    ))

    if report["mode"] == "simulated":
        story.append(paragraph(
            "SIMULATION ONLY - NOT A REAL-WORLD INCIDENT",
            "CFA_Warning",
        ))

    incident = report["incident"]
    risk = report["risk"]

    fields([
        ("Generated at UTC", report["generated_at"]),
        ("Incident ID", incident["id"]),
        ("Public reference", incident["public_id"]),
        ("Title", incident["title"]),
        ("Category", incident["category"]),
        ("Status", incident["status"]),
        ("Data mode", report["mode"]),
        ("Simulation ID", report["simulation_id"]),
        ("Created at", incident["created_at"]),
    ])

    heading("1. Executive Risk Summary")

    metrics = [
        [
            paragraph("Platform score"),
            paragraph("Severity"),
            paragraph("Reviewed findings"),
        ],
        [
            paragraph(risk["score"]),
            paragraph(risk["severity"].upper()),
            paragraph(risk["finding_count"]),
        ],
    ]

    table = Table(
        metrics,
        colWidths=[58 * mm, 58 * mm, 58 * mm],
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCEFEB")),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F1F5F9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))

    story.append(table)

    fields([
        ("Aggregation", risk["aggregation"]),
        ("Needs review", risk["needs_review"]),
    ])

    body("Risk scores are not attack probabilities.")

    heading("2. Reviewed Threat Findings")

    if not report["findings"]:
        body("No reviewed findings available.")

    for finding in report["findings"]:
        assessment = finding["platform_risk"]

        fields([
            ("Finding", finding["result_id"]),
            ("Category", finding["category"]),
            ("Detector", finding["detector"]),
            ("Detector version", finding["detector_version"]),
            ("Verdict", finding["verdict"]),
            ("Status", finding["status"]),
            ("Observed at", finding["observed_at"]),
            ("Platform score", assessment["score"]),
            ("Severity", assessment["severity"]),
        ])

        for factor in assessment["factors"]:
            body(
                "Risk factor: "
                + factor["code"]
                + " - "
                + factor["explanation"]
                + " (contribution: "
                + str(factor["contribution"])
                + ")"
            )

        for limitation in assessment["limitations"]:
            body("Limitation: " + str(limitation))

        story.append(Spacer(1, 8))

    heading("3. Evidence References")

    records(report["evidence"], [
        ("Evidence ID", "evidence_id"),
        ("Finding ID", "result_id"),
        ("Evidence type", "kind"),
        ("Recorded SHA-256", "sha256"),
        ("Integrity status", "integrity_status"),
        ("Live file verified", "file_content_verified"),
    ])

    heading("4. Emergency Response and Recovery")

    for label, key in (
        ("Advanced emergency response", "response"),
        ("Original recovery tracker", "legacy_recovery"),
    ):
        workflow = report[key]

        body(label)

        fields([
            ("Plan available", workflow["available"]),
            ("Total actions", workflow["progress"]["total"]),
            ("Completed actions", workflow["progress"]["completed"]),
            ("Completion percentage", workflow["progress"]["percentage"]),
        ])

        records(workflow["tasks"], [
            ("Action", "title"),
            ("Priority", "priority"),
            ("Completed", "completed"),
        ])

    heading("5. Backup Verification Records")

    records(report["backup_verifications"], [
        ("Verification ID", "verification_id"),
        ("Backup ID", "backup_id"),
        ("Status", "status"),
        ("Expected SHA-256", "expected_sha256"),
        ("Observed SHA-256", "observed_sha256"),
        ("Recorded hashes match", "hashes_match"),
        ("Checked at", "checked_at"),
    ])

    heading("6. Safe Restoration Records")

    records(report["restorations"], [
        ("Restoration ID", "restoration_id"),
        ("Backup ID", "backup_id"),
        ("Restored copy", "restored_copy_id"),
        ("Status", "status"),
        ("Verification link valid", "verification_link_valid"),
        ("Recorded hashes match", "recorded_hashes_match"),
    ])

    heading("7. Incident Timeline")

    records(report["timeline"], [
        ("Event", "code"),
        ("Time UTC", "occurred_at"),
        ("Finding", "detection_id"),
    ])

    heading("8. Limitations and Review Requirements")

    for limitation in report["limitations"]:
        body("- " + limitation)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#CBD5E1"))

        canvas.line(
            17 * mm,
            15 * mm,
            A4[0] - 17 * mm,
            15 * mm,
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#475569"))

        canvas.drawString(
            17 * mm,
            10 * mm,
            "CyberFirstAid X | " + report["mode"].upper(),
        )

        canvas.drawRightString(
            A4[0] - 17 * mm,
            10 * mm,
            "Page " + str(doc.page),
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer,
    )

    return output.getvalue()