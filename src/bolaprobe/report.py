"""Terminal and HTML output. Everything that comes from the API is treated as hostile."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime

from jinja2 import Environment, PackageLoader

from bolaprobe import __version__
from bolaprobe.scanner import Finding, PlannedTest
from bolaprobe.verdict import Verdict

MAX_BODY = 600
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


def render_html(
    findings: Sequence[Finding], leftovers: Sequence[str], target: str, secrets: Sequence[str]
) -> str:
    def clean(text: str) -> str:
        for secret in secrets:
            text = text.replace(secret, "[REDACTED]")
        return text if len(text) <= MAX_BODY else f"{text[:MAX_BODY]}... (truncated)"

    findings = [
        replace(f, steps=[replace(s, path=clean(s.path), body=clean(s.body)) for s in f.steps])
        for f in findings
    ]
    environment = Environment(
        loader=PackageLoader("bolaprobe"), autoescape=True, trim_blocks=True, lstrip_blocks=True
    )
    return environment.get_template("report.html.j2").render(
        findings=findings,
        leftovers=leftovers,
        summary=summary(findings),
        target=target,
        date=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        version=__version__,
    )
