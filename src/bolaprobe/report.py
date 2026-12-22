"""Terminal and HTML output. Everything that comes from the API is treated as hostile."""

import json
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from jinja2 import Environment, PackageLoader
from markupsafe import Markup, escape

from bolaprobe import __version__
from bolaprobe.scanner import Finding, PlannedTest
from bolaprobe.verdict import Verdict

MAX_BODY = 600
COLUMNS = {"GET": "read", "PUT": "replace", "PATCH": "change", "DELETE": "delete"}
ANSWERS = {
    Verdict.VULNERABLE: "yes",
    Verdict.OK: "no",
    Verdict.REVIEW: "maybe",
    Verdict.INCONCLUSIVE: "unknown",
    Verdict.SKIPPED: "not tested",
}
COLORS = {
    Verdict.VULNERABLE: "31;1",
    Verdict.REVIEW: "33",
    Verdict.INCONCLUSIVE: "33",
    Verdict.OK: "32",
    Verdict.SKIPPED: "90",
}


def printable(text: str) -> str:
    """Remove control characters, which could rewrite what the terminal shows."""
    return "".join(character for character in text if character.isprintable())


def table(rows: Sequence[Sequence[str]]) -> list[str]:
    rows = [[printable(cell) for cell in row] for row in rows]
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    return [
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]


def summary(findings: Sequence[Finding]) -> list[tuple[Verdict, int]]:
    counts = Counter(finding.verdict for finding in findings)
    return [(verdict, counts[verdict]) for verdict in Verdict if counts[verdict]]


def render_text(findings: Sequence[Finding], leftovers: Sequence[str], color: bool) -> str:
    lines = table([(f.method, f.path, f.action, f.verdict, f.severity or "") for f in findings])
    if color:
        lines = [
            f"\x1b[{COLORS[f.verdict]}m{f.verdict}\x1b[0m".join(line.rsplit(f.verdict, 1))
            for line, f in zip(lines, findings, strict=True)
        ]
    lines += ["", ", ".join(f"{count} {verdict}" for verdict, count in summary(findings))]
    unclear = [f for f in findings if f.verdict not in (Verdict.VULNERABLE, Verdict.OK)]
    if unclear:
        lines += ["", "Not confirmed either way:"]
        lines += [printable(f"  {f.method} {f.path}: {f.reason}") for f in unclear]
    if leftovers:
        lines += ["", "Test data that could not be deleted:"]
        lines += [printable(f"  {item}") for item in leftovers]
    return "\n".join(lines)


def render_plan(tests: Sequence[PlannedTest]) -> str:
    """Describe the requests of each test without sending any."""
    lines = []
    for test in tests:
        method, path = test.operation.method, test.operation.path
        lines.append(f"{method} {path}")
        if test.skip_reason:
            lines.append(f"  skipped: {test.skip_reason}")
        elif test.resource.existing:
            existing = test.resource.existing
            lines.append(f"  A reads object {existing.id}, then B tries to read it")
        elif method == "GET":
            lines.append(f"  A creates an object with POST {test.resource.create.path}")
            lines.append("  A reads it, then B tries to read it")
        else:
            lines.append(f"  A creates two objects with POST {test.resource.create.path}")
            lines.append(f"  A sends {method} to the first one, to check that it works")
            lines.append(f"  B sends {method} to the second one, then A reads it again")
    lines += ["", "B also creates or reads one object of its own per resource, as a control."]
    lines += ["Objects created by the scan are deleted at the end."]
    return "\n".join(printable(line) for line in lines)


def redact(text: str, secrets: Sequence[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, "[REDACTED]")
    return text


def excerpt(text: str, evidence: Any) -> Markup:
    """Escape a response and highlight the evidence, keeping it in view if the text is long."""
    needle = "" if evidence is None else str(evidence)
    if needle not in text:
        needle = json.dumps(needle)[1:-1]  # As written in JSON that escapes accents
    position = text.find(needle) if needle else -1
    start = max(0, position - MAX_BODY // 2) if position + len(needle) > MAX_BODY else 0
    end = start + MAX_BODY
    shown = text[start:end]
    if position >= 0:
        shown = Markup("<mark>{}</mark>").format(needle).join(map(escape, shown.split(needle)))
    return Markup("{}{}{}").format("... " if start else "", shown, " ..." if text[end:] else "")


def access_table(findings: Sequence[Finding]) -> list[dict[str, Any]]:
    """One row per resource, one column per operation: what could B do with A's data?"""
    rows: dict[str, dict[str, Any]] = {}
    for number, finding in enumerate(findings, 1):
        if finding.resource and finding.method in COLUMNS:
            row = rows.setdefault(
                finding.path, {"name": finding.resource.name, "path": finding.path, "cells": {}}
            )
            public = finding.verdict is Verdict.OK and finding.resource.public
            row["cells"][finding.method] = {
                "number": number,
                "answer": "public" if public else ANSWERS[finding.verdict],
                "verdict": finding.verdict,
            }
    return list(rows.values())


def render_html(
    findings: Sequence[Finding], leftovers: Sequence[str], target: str, secrets: Sequence[str]
) -> str:
    def view(number: int, finding: Finding) -> dict[str, Any]:
        steps = []
        for step in finding.steps:
            headers = [
                f"{name}: {value}"
                for name, value in step.headers
                if finding.evidence is not None and str(finding.evidence) in value
            ]
            text = redact("\n".join([*headers, step.body]), secrets)
            steps.append(
                {
                    "actor": step.actor,
                    "request": redact(f"{step.method} {step.path}", secrets),
                    "sent": excerpt(redact(step.sent, secrets), finding.evidence),
                    "status": step.status or "no answer",
                    "received": excerpt(text, finding.evidence),
                    "phase": step.phase,
                }
            )
        return {"number": number, "finding": finding, "steps": steps}

    views = [view(number, finding) for number, finding in enumerate(findings, 1)]
    tested = [f for f in findings if f.verdict is not Verdict.SKIPPED]
    environment = Environment(
        loader=PackageLoader("bolaprobe"), autoescape=True, trim_blocks=True, lstrip_blocks=True
    )
    return environment.get_template("report.html.j2").render(
        columns=COLUMNS,
        table=access_table(findings),
        vulnerable=[v for v in views if v["finding"].verdict is Verdict.VULNERABLE],
        unclear=[
            v for v in views if v["finding"].verdict in (Verdict.REVIEW, Verdict.INCONCLUSIVE)
        ],
        passed=[v for v in views if v["finding"].verdict is Verdict.OK],
        skipped=[f for f in findings if f.verdict is Verdict.SKIPPED],
        tested=len(tested),
        leftovers=leftovers,
        target=target,
        date=datetime.now(UTC).strftime("%d %B %Y, %H:%M UTC"),
        version=__version__,
    )


def render_json(findings: Sequence[Finding], leftovers: Sequence[str], target: str) -> str:
    """Results for other programs. Response bodies are left out because they can be private."""
    document = {
        "bolaprobe": __version__,
        "target": target,
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "findings": [
            {
                "method": f.method,
                "path": f.path,
                "action": f.action,
                "verdict": f.verdict,
                "severity": f.severity,
                "reason": f.reason,
                "requests": [
                    {"user": s.actor, "method": s.method, "path": s.path, "status": s.status}
                    for s in f.steps
                ],
            }
            for f in findings
        ],
        "leftovers": list(leftovers),
    }
    return json.dumps(document, indent=2)
