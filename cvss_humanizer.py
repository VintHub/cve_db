"""Turn CVSS 2.0 / 3.0 / 3.1 / 4.0 vector strings into plain English."""

from __future__ import annotations

_FAMILY = {"2.0": "v2", "3.0": "v3", "3.1": "v3", "4.0": "v4"}

ATTACK_VECTOR = {
    "v2": {
        "N": "over the network",
        "A": "from the same local or otherwise restricted network",
        "L": "only through local or physical access to the system",
    },
    "v3": {
        "N": "over the network",
        "A": "from the same local or otherwise restricted network",
        "L": "only through local access to the system",
        "P": "only through physical access to the system",
    },
}
ATTACK_VECTOR["v4"] = ATTACK_VECTOR["v3"]

COMPLEXITY = {
    "v2": {
        "L": "no special conditions",
        "M": "somewhat specialized conditions, such as a non-default configuration of the system",
        "H": "specialized conditions, such as a rare configuration of the system or several unusual actions by the victim",
    },
    "v3": {
        "L": "no special conditions",
        "H": "specialized conditions beyond their control",
    },
    "v4": {
        "L": "no special conditions", 
        "H": "a way to evade or circumvent security-enhancing techniques protecting the system",
    },
}

ATTACK_REQUIREMENTS = {
    "P": "specialized conditions beyond their control",
}

PRIVILEGES = {
    "N": "No login is",
    "L": "An account with basic capabilities is",
    "H": "An administrator account is",
}

AUTHENTICATION_V2 = {
    "N": "No login is",
    "S": "An account is",
    "M": "Multiple accounts are",
}

USER_INTERACTION = {
    "v3": {
        "N": "no user action",
        "R": "a user to take an action",
    },
    "v4": {
        "N": "no user action",
        "P": "a user to perform a limited routine action",
        "A": "a user to take an active non-routine step",
    },
}

EXPLOIT_MATURITY = {
    "v2": {
        "U": "no exploit code is available",
        "POC": "proof of concept exploit code exists",
        "F": "functional exploit code is available and working in most situations",
        "H": "exploit code is widely available and easy to use",
    },
    "v3": {
        "U": "no exploit code is available",
        "P": "proof of concept exploit code exists",
        "F": "functional exploit code is available and working in most situations",
        "H": "exploit code is widely available and easy to use",
    },
    "v4": {
        "U": "no exploit code is available",
        "P": "proof of concept exploit code exists",
        "A": "real-world attacks have been reported or exploit code is widely available and easy to use",
    },
}

IMPACT_V2 = {
    "C": {
        "C": "major disclosure of confidential data",
        "P": "partial disclosure of confidential data",
    },
    "I": {
        "C": "major tampering with data",
        "P": "partial tampering with data",
    },
    "A": {
        "C": "major availability disruption",
        "P": "reduced performance or occasional interruptions",
    },
}

IMPACT_V3 = {
    "C": {
        "H": "major disclosure of confidential data",
        "L": "some disclosure of confidential data",
    },
    "I": {
        "H": "major tampering with data",
        "L": "partial tampering with data",
    },
    "A": {
        "H": "major availability disruption",
        "L": "reduced performance or occasional interruptions",
    },
}

IMPACT_V3_NAMES = {"C": "confidentiality", "I": "integrity", "A": "availability"}

IMPACT_V4_PHRASES = {
    "C": {
        "H": "major disclosure of confidential data",
        "L": "some disclosure of confidential data",
    },
    "I": {
        "H": "major tampering with data",
        "L": "some tampering with data",
    },
    "A": {
        "H": "major availability disruption",
        "L": "reduced performance or occasional interruptions",
    },
}

V4_SAFETY = {"S": "a risk of physical injury to people"}


def _join(items: list[str], conj: str = "and") -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} {conj} {items[1]}"
    return f"{', '.join(items[:-1])}, {conj} {items[-1]}"


def _detect_version(prefix: str | None, metrics: dict[str, str]) -> str:
    if prefix in _FAMILY:
        return prefix
    if "Au" in metrics:
        return "2.0"
    if any(k in metrics for k in ("AT", "VC", "VI", "VA", "SC", "SI", "SA")):
        return "4.0"
    if any(k in metrics for k in ("PR", "UI", "S")):
        return "3.1"
    if any(metrics.get(k) in ("P", "C") for k in ("C", "I", "A")):
        return "2.0"
    return "3.1"


def _clean_punctuation(s: str) -> str:
    while "  " in s:
        s = s.replace("  ", " ")
    s = s.replace(" .", ".").replace(" ,", ",")
    return s.strip()


def humanize_cvss(vector_string: str) -> dict[str, str]:
    text = vector_string.strip().strip("()").strip()

    metrics: dict[str, str] = {}
    for part in text.split("/"):
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        key, val = key.strip(), val.strip()
        if key and val and val != "X":
            metrics[key] = val

    prefix = metrics.pop("CVSS", None)
    if not metrics:
        raise ValueError(f"No CVSS metrics found in {vector_string!r}")

    version = _detect_version(prefix, metrics)
    family = _FAMILY[version]

    def code_for(key: str, table: dict, extra: dict | None = None) -> str | None:
        valid = set(table) | {"N"}
        if family != "v2":
            mod = metrics.get("M" + key)
            if mod in valid | set(extra or ()):
                return mod
        val = metrics.get(key)
        return val if val in valid else None

    def pick(key: str, table: dict, extra: dict | None = None) -> str | None:
        code = code_for(key, table, extra)
        return {**table, **(extra or {})}.get(code) if code else None

    not_needed: list[str] = []
    needed: list[str] = []

    def add(item: str | None) -> None:
        if item:
            (not_needed if item.startswith("no ") else needed).append(item)

    av = pick("AV", ATTACK_VECTOR[family])

    ac = pick("AC", COMPLEXITY[family])
    at_code = code_for("AT", ATTACK_REQUIREMENTS) if family == "v4" else None
    if not (ac and ac.startswith("no ") and at_code == "P"):
        add(ac)
    if at_code == "P":
        add(ATTACK_REQUIREMENTS["P"])

    if family == "v2":
        pr_phrase = pick("Au", AUTHENTICATION_V2)
    else:
        pr_phrase = pick("PR", PRIVILEGES)
        add(pick("UI", USER_INTERACTION[family]))

    def is_complex(item: str) -> bool:
        # An internal "or" (e.g. "evade or circumvent") is a plain verb pair and
        # does not make an item ambiguous inside a list, so it is not checked.
        return "," in item or " and " in item

    simple = [i for i in needed if not is_complex(i)]
    complex_ = [i for i in needed if is_complex(i)]
    if simple:
        lead, extra = simple, complex_
    else:
        lead, extra = complex_[:1], complex_[1:]

    # The long v4 "evade or circumvent ..." phrase goes last, so that a following
    # "and" cannot be misread as part of "protecting the system and ...".
    lead.sort(key=lambda i: i == COMPLEXITY["v4"]["H"])

    sentence = "An attacker can exploit this vulnerability"
    if av:
        sentence += f" {av}"
    if not_needed:
        sentence += f", with {_join(not_needed)}"
    if lead:
        sentence += (", but needing " if not_needed else ", needing ") + _join(lead)
    exploitability = sentence + "."

    if pr_phrase:
        exploitability += f" {pr_phrase} required to carry out the attack."

    for n, item in enumerate(extra):
        exploitability += (" A malicious actor also needs " if n == 0 else " A malicious actor also needs ") + item + "."

    maturity = EXPLOIT_MATURITY[family].get(metrics.get("E", ""))
    #if maturity:
    #    exploitability += f" Currently, {maturity}."

    if family == "v4":
        vuln_items: list[str] = []
        sub_items: list[str] = []
        none_dims: set[str] = set()
        safety = False

        for code, dim in (("VC", "C"), ("VI", "I"), ("VA", "A")):
            c = code_for(code, IMPACT_V4_PHRASES[dim])
            if c == "N":
                none_dims.add(dim)
            elif c:
                vuln_items.append(IMPACT_V4_PHRASES[dim][c])

        for code, dim in (("SC", "C"), ("SI", "I"), ("SA", "A")):
            safety_table = V4_SAFETY if dim in ("I", "A") else None
            c = code_for(code, IMPACT_V4_PHRASES[dim], safety_table)
            if c == "N":
                none_dims.add(dim)
            elif c == "S":
                safety = True
            elif c:
                sub_items.append(IMPACT_V4_PHRASES[dim][c])

        parts: list[str] = []
        if vuln_items:
            parts.append(f"lead to {_join(vuln_items)} on the vulnerable system")
        if sub_items:
            parts.append(f"lead to {_join(sub_items)} on other systems beyond the vulnerable one")
        if safety:
            parts.append(f"pose {V4_SAFETY['S']}")

        if parts:
            impact = " ".join(
                ("Successful exploitation can " if n == 0 else "It can also ") + p + "."
                for n, p in enumerate(parts)
            )
        elif none_dims:
            names = [IMPACT_V3_NAMES[d] for d in ("C", "I", "A") if d in none_dims]
            impact = f"Successful exploitation has no direct impact on {_join(names, 'or')}."
        else:
            impact = "The impact is unknown."
    else:
        table = IMPACT_V2 if family == "v2" else IMPACT_V3
        items, none_names = [], []
        for code in ("C", "I", "A"):
            c = code_for(code, table[code])
            if c == "N":
                none_names.append(IMPACT_V3_NAMES[code])
            elif c:
                items.append(table[code][c])

        if items:
            impact = f"Successful exploitation can lead to {_join(items)}"
            if none_names:
                impact += f", with no effect on {_join(none_names, 'or')}"
            impact += "."
            scope = metrics.get("MS") if metrics.get("MS") in ("U", "C") else metrics.get("S")
            if family == "v3" and scope == "C":
                impact += " Impact can also spread to other systems beyond the vulnerable one."
        elif none_names:
            impact = f"Successful exploitation has no direct impact on {_join(none_names, 'or')}."
        else:
            impact = "The impact is unknown."

    return {
        "exploitability": _clean_punctuation(exploitability),
        "impact": _clean_punctuation(impact),
    }


if __name__ == "__main__":
    samples = [
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N/E:H",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N/E:A",
        "AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "(AV:N/AC:M/Au:S/C:C/I:N/A:N/E:POC)",
    ]
    for vec in samples:
        out = humanize_cvss(vec)
        print("Vector:", vec)
        print("Exploitability:", out["exploitability"])
        print("Impact:", out["impact"])
        print()
