from typing import Literal
from pydantic import Field
from backend.contracts import FindingProvenance


Answer = Literal["yes", "no", "unsure"]


class ResponseAnswers(FindingProvenance):
    clicked_link: Answer = "unsure"
    credentials_entered: Answer = "unsure"
    attachment_opened: Answer = "unsure"
    suspicious_activity: Answer = "unsure"
    files_encrypted: Answer = "unsure"
    money_lost: Answer = "unsure"
    device_isolated: Answer = "unsure"
    backup_available: Answer = "unsure"
    organization_device: Answer = "unsure"


class ResponseTaskUpdate(FindingProvenance):
    completed: bool = Field(strict=True)