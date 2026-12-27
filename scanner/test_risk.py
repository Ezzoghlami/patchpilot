from risk import priority, rank


def finding(severity="Low", epss=0.0, exploited=False, fixed=True):
    return {"severity": severity, "epss": epss, "known_exploited": exploited,
            "fixed_in": ["1.1"] if fixed else []}


def test_exploited_beats_critical():
    result = rank([finding("Critical"), finding("Low", exploited=True)])
    assert result[0]["known_exploited"]


def test_exposure_raises_priority():
    assert priority(finding("Critical"), exposed=False) == "P2"
    assert priority(finding("Critical"), exposed=True) == "P1"


def test_fixable_comes_first():
    result = rank([finding("High", fixed=False), finding("High")])
    assert result[0]["fixed_in"]


def test_exploited_first_within_p1():
    result = rank([finding("High", epss=0.99), finding("High", epss=0.6, exploited=True)])
    assert result[0]["known_exploited"]
