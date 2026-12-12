"""Safe synthetic endpoint activity simulator."""

from datetime import datetime, timezone, timedelta
from uuid import uuid4


def generate_activity(scenario="normal"):
    """Generate synthetic logs without modifying real files."""

    if scenario not in ("normal", "suspicious"):
        raise ValueError("Unsupported simulation scenario")

    simulation_id = str(uuid4())
    start = datetime.now(timezone.utc)

    if scenario == "normal":
        activities = [
            ("read", "report.txt"),
            ("modify", "notes.txt"),
            ("create", "summary.txt"),
        ]
    else:
        activities = [
            ("modify", "sample_01.txt"),
            ("rename", "sample_02.demo_locked"),
            ("modify", "sample_03.txt"),
            ("rename", "sample_04.demo_locked"),
            ("rename", "sample_05.demo_locked"),
        ]

    events = []

    for index, (operation, filename) in enumerate(activities):
        events.append({
            "event_id": str(uuid4()),
            "simulation_id": simulation_id,
            "timestamp": (
                start + timedelta(seconds=index)
            ).isoformat(),
            "operation": operation,
            "filename": filename,
            "source": "synthetic_simulator",
            "simulated": True,
        })

    return {
        "simulation_id": simulation_id,
        "scenario": scenario,
        "simulated": True,
        "event_count": len(events),
        "events": events,
    }
