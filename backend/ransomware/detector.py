"""Rule-based detection of synthetic ransomware-like activity."""

from datetime import datetime
from pathlib import PurePath


def maximum_in_window(events, operation, seconds=10):
    timestamps = sorted(
        datetime.fromisoformat(event["timestamp"])
        for event in events
        if event["operation"] == operation
    )

    maximum = 0
    left = 0

    for right, timestamp in enumerate(timestamps):
        while (timestamp - timestamps[left]).total_seconds() > seconds:
            left += 1

        maximum = max(maximum, right - left + 1)

    return maximum


def analyse_activity(simulation):
    """Analyse synthetic activity without accessing real files."""

    if simulation.get("simulated") is not True:
        raise ValueError("Only synthetic simulations are supported.")

    events = simulation.get("events", [])

    if any(event.get("simulated") is not True for event in events):
        raise ValueError("Non-simulated activity is not supported.")

    if any(
        event.get("simulation_id") != simulation["simulation_id"]
        for event in events
    ):
        raise ValueError("Simulation identifier mismatch.")

    event_ids = [event["event_id"] for event in events]

    if len(event_ids) != len(set(event_ids)):
        raise ValueError("Duplicate activity records.")

    modifications = maximum_in_window(events, "modify")
    renames = maximum_in_window(events, "rename")

    suspicious_extensions = sum(
        PurePath(event["filename"]).suffix.lower() == ".demo_locked"
        for event in events
    )

    indicators = []
    score = 0

    if modifications >= 2:
        score += 25
        indicators.append({
            "indicator": "Rapid file modifications",
            "count": modifications,
            "points": 25
        })

    if renames >= 3:
        score += 35
        indicators.append({
            "indicator": "Rapid file renaming",
            "count": renames,
            "points": 35
        })

    if suspicious_extensions >= 2:
        score += 40
        indicators.append({
            "indicator": "Suspicious simulated file extensions",
            "count": suspicious_extensions,
            "points": 40
        })

    if score >= 75:
        risk_level = "Critical"
    elif score >= 50:
        risk_level = "High"
    elif score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "simulation_id": simulation["simulation_id"],
        "category": "ransomware",
        "simulated": True,
        "event_count": len(events),
        "risk_score": score,
        "risk_level": risk_level,
        "alert": score >= 50,
        "indicators": indicators,
        "explanation": (
            "Synthetic ransomware-like behaviour detected."
            if score >= 50
            else "No high-risk synthetic behaviour detected."
        ),
        "limitations": (
            "Demonstration rules only. "
            "This result does not confirm a real ransomware infection."
        )
    }
