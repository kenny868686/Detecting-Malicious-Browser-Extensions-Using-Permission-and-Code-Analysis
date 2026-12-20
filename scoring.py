"""Versioned, evidence-linked review points. No thresholds or automated verdicts."""

from dataclasses import dataclass

VERSION = "R3.1"


@dataclass(frozen=True)
class Rule:
    family: str
    points: int
    optional: int | None
    reason: str
    limitation: str


RULES = {
    "M01": Rule("scope", 2, 1, "Broad host access spans unrelated sites.",
                "Site-wide tools can need this scope. Check actual grants."),
    "M02": Rule("cookies", 2, 1, "The cookies API can expose session data.",
                "Access still depends on matching host permissions."),
    "M03": Rule("history", 2, 1, "Browsing history can reveal private activity.",
                "A history manager may need this for its stated purpose."),
    "P01": Rule("cookies", 3, 1, "Cookie access is paired with broad host coverage.",
                "The combination does not show that cookies were read."),
    "P02": Rule("scripting", 3, 1, "Scripting can modify pages across many hosts.",
                "A theme or accessibility tool may legitimately modify pages."),
    "P03": Rule("scope", 2, None, "Content script patterns cover many sites.",
                "Exclusions and browser settings may narrow the actual scope."),
    "J01": Rule("encoding", 1, None, "A decoder receives a long encoded literal.",
                "This may be an ordinary embedded asset. No content was decoded."),
    "J02": Rule("transfer", 4, None, "A page value appears in a call with an absolute web URL.",
                "Syntax alone cannot prove execution, destination ownership or lack of consent."),
}
MAX_POINTS = sum(max(r.points for r in RULES.values() if r.family == family)
                 for family in {r.family for r in RULES.values()})


def matches(report):
    for item in report["manifest"]["findings"]:
        value = item["value"]
        rule = {"cookies": "M02", "history": "M03"}.get(value)
        if not rule:
            if value != "<all_urls>" and "://" not in value:
                raise ValueError("Unmapped manifest finding")
            rule = "M01"
        yield rule, item["access"], [(item["field"], value)]
    for item in report["permissions"]:
        if item["rule"] == "P03":
            yield "P03", "declared", [(item["field"], v) for v in item["values"]]
        else:
            yield item["rule"], item["access"], [(x["field"], x["value"])
                                                 for x in item["evidence"]]


def assess(report):
    # One source can support several warnings. Give it a single reference.
    sources = {}
    hits = {}

    def add(rule, access, key, source):
        if rule not in RULES:
            raise ValueError(f"Unmapped rule {rule}")
        if key not in sources:
            sources[key] = {"id": f"E{len(sources) + 1:03d}", **source}
        hit = hits.setdefault(rule, {"access": access, "refs": {}})
        if access == "requested":
            hit["access"] = access
        hit["refs"][sources[key]["id"]] = None

    for rule, access, fields in matches(report):
        for field, value in fields:
            add(rule, access, ("manifest", field, value),
                {"file": "manifest.json", "field": field, "value": value})

    for script in sorted(report["scripts"], key=lambda row: row["file"]):
        if script["status"] != "parsed":
            continue
        for item in script["findings"]:
            location = {k: item[k] for k in ("line", "byte_column", "start_byte",
                                              "end_byte", "excerpt")}
            key = ("script", script["file"], item["start_byte"], item["end_byte"])
            add(item["rule"], "observed", key, {"file": script["file"], **location})

    warnings = []
    winners = {}
    for code in sorted(hits):
        rule = RULES[code]
        hit = hits[code]
        points = rule.optional if hit["access"] == "optional" else rule.points
        if points is None:
            raise ValueError(f"Unexpected optional access for {code}")
        warning = {"rule": code, "family": rule.family, "access": hit["access"],
                   "reason": rule.reason, "limitation": rule.limitation,
                   "evidence": list(hit["refs"]), "weight": points, "points": points}
        warnings.append(warning)
        # Sorted IDs break equal-weight ties consistently across runs.
        if rule.family not in winners or points > winners[rule.family]["weight"]:
            winners[rule.family] = warning
    for warning in warnings:
        winner = winners[warning["family"]]
        if warning is not winner:
            warning["points"] = 0
            warning["covered_by"] = winner["rule"]

    subtotal = sum(row["points"] for row in warnings)
    complete = report["status"] == "parsed"
    return {
        "ruleset": VERSION, "maximum": MAX_POINTS, "subtotal": subtotal,
        "total": subtotal if complete else None,
        "guidance": ("Manual review required. Compare the evidence with the extension's purpose. "
                     "Broad access alone does not establish malicious behaviour. "
                     "Zero points cannot establish safety."),
        "warnings": warnings, "evidence": list(sources.values()),
    }
