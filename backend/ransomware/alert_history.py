from collections import deque
from datetime import datetime, timezone
from threading import Lock
from uuid import uuid4
from copy import deepcopy

from .live_detector import analyse_live_activity


class AlertHistory:

    def __init__(self):
        self.alerts = deque(maxlen=100)
        self.lock = Lock()
        self.last_signature = None

    def evaluate(self, events):

        with self.lock:
            result = analyse_live_activity(events)

            if not result["alert"]:
                self.last_signature = None
                return

            signature = (
                result["risk_score"],
                tuple(result["reasons"])
            )

            if signature == self.last_signature:
                return

            alert = {
                "alert_id": str(uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "risk_score": result["risk_score"],
                "risk_level": result["risk_level"],
                "reasons": result["reasons"],
                "scope": events[-1].get("scope", "sandbox"),
                "mode": "live"
            }

            self.alerts.append(alert)
            self.last_signature = signature

    def get_alerts(self):
        with self.lock:
            return deepcopy(list(self.alerts))

    def latest(self):
        with self.lock:
            return deepcopy(self.alerts[-1]) if self.alerts else None

    def reset(self):
        with self.lock:
            self.alerts.clear()
            self.last_signature = None


alert_history = AlertHistory()
