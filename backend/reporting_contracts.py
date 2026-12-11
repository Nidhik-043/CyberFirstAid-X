"""Validated incident reporting and history queries."""

from typing import Annotated, Literal

from pydantic import Field

from backend.contracts import FindingProvenance


class ReportScope(FindingProvenance):
    pass


class HistoryQuery(FindingProvenance):
    search: Annotated[str, Field(max_length=160)] = ""

    category: Literal[
        "phishing",
        "email",
        "malware",
        "ransomware",
        "other",
    ] | None = None

    status: Literal["active", "resolved"] | None = None

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical",
        "unassessed",
    ] | None = None

    offset: Annotated[int, Field(ge=0)] = 0
    limit: Annotated[int, Field(ge=1, le=100)] = 20

    sort: Literal["newest", "oldest"] = "newest"