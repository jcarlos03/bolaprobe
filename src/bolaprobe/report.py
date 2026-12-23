"""Terminal and HTML output. Everything that comes from the API is treated as hostile."""

import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from jinja2 import Environment, PackageLoader
from markupsafe import Markup, escape

from bolaprobe import __version__
from bolaprobe.client import Step
from bolaprobe.scanner import Finding, PlannedTest
from bolaprobe.verdict import Effect, Verdict

MAX_BODY = 600
COLUMNS = {"GET": "read", "PUT": "replace", "PATCH": "change", "DELETE": "delete"}
ANSWERS = {
    Verdict.VULNERABLE: "yes",
    Verdict.OK: "no",
    Verdict.REVIEW: "maybe",
    Verdict.INCONCLUSIVE: "unknown",
    Verdict.SKIPPED: "not tested",
}
EFFECT_ANSWERS = {Effect.PUBLIC: "public", Effect.LEAKED: "leaks data"}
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
    if leaks := [f for f in findings if f.effect is Effect.LEAKED]:
        lines += ["", "Private data in the answer to a write:"]
        lines += [printable(f"  {f.method} {f.path}: {f.reason}") for f in leaks]
    unclear = [f for f in findings if f.verdict not in (Verdict.VULNERABLE, Verdict.OK)]
    if unclear:
        lines += ["", "Not confirmed either way:"]
        lines += [printable(f"  {f.method} {f.path}: {f.reason}") for f in unclear]
    if leftovers:
        lines += ["", "Test data that may be left:"]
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
    lines += ["At the end, the scan deletes the objects that it can confirm as its own."]
    created = {t.operation.path for t in tests if not t.skip_reason and t.resource.create}
    deletable = {t.operation.path for t in tests if t.operation.method == "DELETE"}
    if stuck := sorted(created - deletable):
        lines += [
            f"Except these, which will stay because the API has no DELETE: {', '.join(stuck)}"
        ]
    return "\n".join(printable(line) for line in lines)


def redact(text: str, secrets: Sequence[str]) -> str:
    """Remove the tokens, also as they are written inside a URL or a JSON text."""
    forms = set()
    for secret in secrets:
        if not secret:
            continue
        in_json = json.dumps(secret)[1:-1]
        forms |= {secret, in_json, in_json.replace("/", "\\/"), quote(secret), quote(secret, "")}
    for form in sorted(forms, key=len, reverse=True):  # One token may contain the other.
        if "%" in form:
            # Only the two hex digits in each escape are case insensitive.
            pattern = re.sub(r"%[0-9A-Fa-f]{2}", r"(?i:\g<0>)", re.escape(form))
            text = re.sub(pattern, "[REDACTED]", text)
        else:
            text = text.replace(form, "[REDACTED]")
    return text


def redact_all(
    findings: Sequence[Finding], leftovers: Sequence[str], secrets: Sequence[str]
) -> tuple[list[Finding], list[str]]:
    """Copy the results without tokens. Every output is made from this copy."""

    def clean(text: str) -> str:
        return redact(text, secrets)

    def clean_body(text: str) -> str:
        # Normalize individual JSON strings, including keys, before masking. This also
        # works for deeply nested bodies without recursively parsing the entire document.
        def mask(match: re.Match[str]) -> str:
            raw = match.group()
            try:
                value = json.loads(raw)
            except ValueError:
                return raw
            masked = clean(value)
            return json.dumps(masked) if masked != value else raw

        if "\\u" in text or "\\/" in text:
            text = re.sub(r'"(?:[^"\\]|\\.)*+"', mask, text)
        return clean(text)

    def clean_step(step: Step) -> Step:
        headers = tuple((clean(name), clean(value)) for name, value in step.headers)
        return replace(
            step,
            path=clean(step.path),
            body=clean_body(step.body),
            sent=clean_body(step.sent),
            headers=headers,
        )

    def clean_finding(finding: Finding) -> Finding:
        evidence = finding.evidence
        resource = finding.resource
        if resource:
            resource = replace(resource, name=clean(resource.name), path=clean(resource.path))
        return replace(
            finding,
            path=clean(finding.path),
            resource=resource,
            action=clean(finding.action),
            reason=clean(finding.reason),
            steps=[clean_step(step) for step in finding.steps],
            evidence=clean(evidence) if isinstance(evidence, str) else evidence,
        )

    return [clean_finding(finding) for finding in findings], [clean(item) for item in leftovers]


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
            answer = EFFECT_ANSWERS.get(finding.effect, ANSWERS[finding.verdict])
            if finding.effect is Effect.DELETED and finding.method != "DELETE":
                answer = "deleted"
            row["cells"][finding.method] = {
                "number": number,
                "answer": answer,
                "verdict": finding.verdict,
            }
    return list(rows.values())


def render_html(findings: Sequence[Finding], leftovers: Sequence[str], target: str) -> str:
    def view(number: int, finding: Finding) -> dict[str, Any]:
        steps = []
        for step in finding.steps:
            headers = [
                f"{name}: {value}"
                for name, value in step.headers
                if finding.evidence is not None and str(finding.evidence) in value
            ]
            text = "\n".join([*headers, step.body])
            steps.append(
                {
                    "actor": step.actor,
                    "request": f"{step.method} {step.path}",
                    "sent": excerpt(step.sent, finding.evidence),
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
                "effect": f.effect,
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
