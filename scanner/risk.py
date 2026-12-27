SEVERITY = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def priority(f, exposed):
    level = SEVERITY.get(f["severity"], 0)
    if f["known_exploited"] or (f["epss"] >= 0.5 and level >= 3) or (exposed and level == 4):
        return "P1"
    if level == 4 or f["epss"] >= 0.1 or (exposed and level == 3):
        return "P2"
    return "P3"


def rank(findings, exposed=False):
    ranked = [{**f, "priority": priority(f, exposed)} for f in findings]
    return sorted(ranked, key=lambda f: (
        f["priority"], not f["known_exploited"], not f["fixed_in"], -f["epss"], -SEVERITY.get(f["severity"], 0)))
