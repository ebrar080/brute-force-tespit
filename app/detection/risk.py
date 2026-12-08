"""Explainable alert triage scoring, distinct from classifier probability."""

RULE_BASE_SCORES = {
    "failed_then_success": 90,
    "failed_login_burst": 55,
    "failed_login_user_spray": 65,
    "failed_login_username_burst": 60,
    # Longer windows prioritize recall while avoiding critical severity.
    "failed_login_slow_15m": 50,
    "failed_login_slow_1h": 55,
    "failed_login_early_warning": 35,
    "failed_login_flood": 85,
    "known_bad_ip": 10,
    "ml_random_forest": 35,
}


def hybrid_risk_score(rule_key, event_count, distinct_usernames=1,
                      ml_class=None, ml_probability=None):
    """Return a 0-100 triage score; ML contributes only a bounded adjustment.

    A model probability is never used as the risk score. Rule evidence supplies
    the baseline; class/probability can move a rule-backed score by at most 12.
    """
    score = RULE_BASE_SCORES.get(rule_key, 40)
    score += min(15, max(0, int(event_count) - 10))
    score += min(10, max(0, int(distinct_usernames) - 1) * 2)
    if ml_probability is not None:
        confidence = min(1.0, max(0.0, float(ml_probability)))
        strength = max(0.0, (confidence - 0.5) * 24)
        if ml_class == "brute_force":
            score += min(12, round(strength))
        elif ml_class == "normal":
            score -= min(12, round(strength))
    return max(0, min(100, round(score)))


def severity_for_score(score):
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"
