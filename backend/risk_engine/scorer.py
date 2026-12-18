def calculate_risk(qr_data: dict, domain_data: dict) -> dict:
    score = 0.0
    reasons = []

    if qr_data.get("destination_drift_flag"):
        score += 35
        reasons.append("Destination changed from registered baseline (+35)")

    hops = qr_data.get("hop_count", 0)
    if hops >= 3:
        score += 15
        reasons.append(f"Multiple redirect hops detected: {hops} (+15)")

    if domain_data.get("homograph_suspect"):
        score += 25
        reasons.append("Homograph / Punycode lookalike suspected (+25)")

    ml_prob = float(domain_data.get("domain_risk_prob", 0.0))
    ml_points = round(ml_prob * 25, 2)
    if ml_points > 0:
        score += ml_points
        reasons.append(f"AI domain risk score (+{ml_points})")

    score = min(100.0, round(score, 2))

    if score >= 70:
        level = "High"
    elif score >= 35:
        level = "Medium"
    else:
        level = "Low"

    return {
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
    }