"""Text and JSON rendering for unitvet."""

from __future__ import annotations

import json
from typing import Dict, List, Sequence

from .checks import (
    HARDENING_WEIGHTS,
    SEVERITY_TAG,
    Finding,
    count_by_severity,
    grade,
    score,
)
from .unit import Unit


def render_text(
    findings: Sequence[Finding],
    unit: Unit,
    total: int,
    credits: Dict[str, int],
) -> str:
    lines: List[str] = []
    lines.append(f"unit: {unit.path}")
    lines.append(f"hardening score: {total}/100 (grade {grade(total)})")

    weak = [
        (key, credits[key], weight)
        for key, weight in HARDENING_WEIGHTS
        if credits[key] < 100
    ]
    if weak:
        lines.append("")
        lines.append("missing or partial hardening:")
        for key, credit, weight in weak:
            state = "unset" if credit == 0 else "partial"
            lines.append(f"  {key:<26} {state:<8} weight {weight}")

    if findings:
        lines.append("")
        lines.append("findings:")
        for finding in findings:
            tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
            key = f"  {finding.key}" if finding.key else ""
            lines.append(f"  {tag:<4} {finding.check}{key}")
            lines.append(f"       {finding.message}")
    else:
        lines.append("")
        lines.append("findings: none")

    counts = count_by_severity(findings)
    lines.append("")
    lines.append(
        f"summary: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low, score {total}/100"
    )
    return "\n".join(lines)


def render_json(
    findings: Sequence[Finding],
    unit: Unit,
    total: int,
    credits: Dict[str, int],
) -> str:
    counts = count_by_severity(findings)
    payload = {
        "unit": unit.path,
        "score": total,
        "grade": grade(total),
        "summary": counts,
        "hardening": {key: credits[key] for key, _weight in HARDENING_WEIGHTS},
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)
