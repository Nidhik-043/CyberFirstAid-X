"""Validated incident management requests."""

from typing import Literal

from pydantic import Field

from backend.contracts import (
    FindingProvenance,
    SafeId,
)


class IncidentCreate(FindingProvenance):
    category: Literal[
        "phishing",
        "email",
        "malware",
        "ransomware",
        "other",
    ]

    title: str = Field(min_length=3, max_length=160)


class IncidentScope(FindingProvenance):
    pass


class IncidentAssignment(FindingProvenance):
    result_id: SafeId
    review_reference: SafeId
    confirmed: Literal[True]


class IncidentStatusChange(FindingProvenance):
    action: Literal["resolve", "reopen"]