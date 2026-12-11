"""Combine local URL intelligence and the production phishing engine."""

from ai_module.url_intelligence import analyze_url
from ai_module.production_detector import analyze_production_url


def analyze_unified_url(url):
    result = analyze_url(url)
    heuristic_score = result["risk_score"]

    result["enhanced_analysis"] = {
        "status": "unavailable",
        "heuristic_score": heuristic_score,
        "production_score": None,
        "policy": "maximum_available_score_v1",
    }

    try:
        production = analyze_production_url(url.strip())

        score = production.get("risk_score")

        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("Invalid production score")

    except Exception:
        result["limitations"].append(
            "Four-layer phishing analysis unavailable. "
            "Only structural URL analysis was completed."
        )
        return result

    combined_score = max(heuristic_score, score)

    result["risk_score"] = combined_score
    result["severity"] = (
        "high" if combined_score >= 70
        else "medium" if combined_score >= 30
        else "low"
    )

    result["enhanced_analysis"] = {
        "status": "completed",
        "heuristic_score": heuristic_score,
        "production_score": score,
        "policy": "maximum_available_score_v1",
        "classification": production.get("classification"),
        "rule_based_score": production.get("rule_based_score"),
        "threat_intelligence": production.get("threat_intelligence"),
        "machine_learning": production.get("machine_learning"),
        "domain_reputation": production.get("domain_reputation"),
        "decision_reasons": production.get("decision_reasons") or [],
        "recommendations": production.get("recommendations") or [],
    }

    result["limitations"] = [
        "Risk scores are heuristic, not validated probabilities.",
        "The higher available detector score is retained for cautious review.",
        "Website content is not inspected.",
        "Redirect destinations are not resolved.",
        "Local intelligence and model availability may vary.",
        "Low risk does not guarantee URL safety.",
    ]

    return result
