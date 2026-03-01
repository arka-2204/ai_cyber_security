import math
import re


def estimate_entropy(password):
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"\d", password):
        charset += 10
    if re.search(r"[^A-Za-z0-9]", password):
        charset += 33

    if charset == 0:
        return 0

    return round(len(password) * math.log2(charset), 2)


def risk_score(password):
    entropy = estimate_entropy(password)
    score = 100

    if len(password) < 8:
        score -= 30
    if len(password) < 12:
        score -= 15
    if not re.search(r"[A-Z]", password):
        score -= 10
    if not re.search(r"\d", password):
        score -= 10
    if not re.search(r"[^A-Za-z0-9]", password):
        score -= 10

    score = max(0, min(100, score))

    if score >= 80:
        level = "Low Risk"
    elif score >= 50:
        level = "Medium Risk"
    else:
        level = "High Risk"

    return {
        "length": len(password),
        "entropy_bits": entropy,
        "risk_score": score,
        "risk_level": level,
    }
