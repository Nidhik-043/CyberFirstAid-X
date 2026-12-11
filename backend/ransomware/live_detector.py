from datetime import datetime, timezone, timedelta


def analyse_live_activity(events):

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=10)

    recent = []
    seen = set()

    for event in events:

        if event.get("simulated") is not False:
            continue

        event_id = event.get("event_id")

        if not event_id or event_id in seen:
            continue

        try:
            timestamp = datetime.fromisoformat(
                event["timestamp"]
            )

            if timestamp.tzinfo is None:
                continue

        except (ValueError, KeyError, TypeError):
            continue

        if cutoff <= timestamp <= now:
            recent.append(event)
            seen.add(event_id)

    modified = {
        event["filename"].casefold()
        for event in recent
        if event["operation"] == "modified"
    }

    renamed = {
        event["filename"].casefold()
        for event in recent
        if event["operation"] == "moved"
    }

    suspicious = {
        event["destination"].casefold()
        for event in recent
        if event["operation"] == "moved"
        and event.get("destination", "").lower().endswith(
            ".demo_locked"
        )
    }

    score = 0
    reasons = []

    if len(modified) >= 5:
        score += 25
        reasons.append("Rapid modification of multiple files")

    if len(renamed) >= 3:
        score += 35
        reasons.append("Rapid renaming of multiple files")

    if len(suspicious) >= 2:
        score += 40
        reasons.append("Suspicious demo file extensions detected")

    if score >= 75:
        risk = "Critical"
    elif score >= 50:
        risk = "High"
    elif score >= 25:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "risk_score": score,
        "risk_level": risk,
        "alert": score >= 50,
        "reasons": reasons,
        "events_analysed": len(recent),
        "modified_files": len(modified),
        "renamed_files": len(renamed),
        "suspicious_files": len(suspicious),
        "monitoring_scope": events[-1].get("scope", "sandbox") if events else "none",
        "mode": "live"
    }
