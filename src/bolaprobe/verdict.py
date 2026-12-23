"""Turn evidence into verdicts. Nothing here sends requests."""

from enum import StrEnum
from typing import Any

from bolaprobe.client import Reply
from bolaprobe.evidence import changed, contains_value, shared_fields

DENIED = {403, 404, 410}


class Verdict(StrEnum):
    VULNERABLE = "VULNERABLE"
    REVIEW = "REVIEW"
    INCONCLUSIVE = "INCONCLUSIVE"
    OK = "OK"
    SKIPPED = "SKIPPED"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SENSITIVITY = {"low": -1, "normal": 0, "high": 1}


def severity_for(method: str, sensitivity: str) -> Severity:
    """Triage order: deleting is worse than reading or modifying. This is not CVSS."""
    levels = list(Severity)
    base = Severity.CRITICAL if method == "DELETE" else Severity.HIGH
    index = levels.index(base) + SENSITIVITY[sensitivity]
    return levels[min(index, len(levels) - 1)]


def judge_read(
    private_value: Any,
    object_id: Any,
    owner: Reply,
    attacker: Reply,
    owner_after: Reply,
    anonymous: Reply | None = None,
    public: bool = False,
) -> tuple[Verdict, str]:
    """Judge B's read of A's object. ``private_value`` is only known to A."""
    if contains_value(attacker, private_value):
        if public:
            return Verdict.OK, "Readable by other users, as declared in the configuration."
        if anonymous and contains_value(anonymous, private_value):
            return (
                Verdict.REVIEW,
                "Also readable without logging in: public by design, or missing authentication.",
            )
        return Verdict.VULNERABLE, "B received private data that belongs to A."

    if attacker.status in DENIED:
        if contains_value(owner_after, private_value):
            return Verdict.OK, f"B got {attacker.status} while A can still read the object."
        return Verdict.INCONCLUSIVE, "A could no longer read the object, so the denial is no proof."

    if attacker.ok:
        fields = shared_fields(owner, attacker, object_id)
        if fields:
            return Verdict.REVIEW, f"B received fields that match A's object: {', '.join(fields)}."
        if attacker.text and not attacker.is_json:
            return Verdict.REVIEW, "B got a successful response that could not be read as JSON."
        return Verdict.OK, f"B got {attacker.status}, but the response has none of A's data."

    return Verdict.INCONCLUSIVE, f"B got {attacker.status}, which does not show an access check."


def judge_write(
    owner_marker: str,
    attacker_marker: str | None,
    before: Reply,
    before_again: Reply,
    attacker: Reply | None,
    after: Reply,
) -> tuple[Verdict, str]:
    """Judge B's PUT, PATCH or DELETE by what A sees afterwards.

    B's status code only matters when the object did not change. ``attacker`` is None when
    the connection was lost: the API may still have carried out the request.
    """
    if after.status in DENIED:
        return Verdict.VULNERABLE, f"After B's request, A gets {after.status} for the object."
    if not after.ok:
        return Verdict.INCONCLUSIVE, f"A got {after.status} when checking the object again."
    if attacker_marker and contains_value(after, attacker_marker):
        return Verdict.VULNERABLE, "A now sees the value that B wrote."
    if attacker and contains_value(attacker, owner_marker):
        return Verdict.VULNERABLE, "The write response gave B private data that belongs to A."
    if changed(before, before_again, after):
        return Verdict.REVIEW, "The object changed, but not in the way B requested."
    if attacker is None:
        return Verdict.INCONCLUSIVE, "B's request got no answer, and A's object did not change."
    if attacker.ok or attacker.status in DENIED:
        return Verdict.OK, f"B got {attacker.status} and A's object did not change."
    return Verdict.INCONCLUSIVE, f"B got {attacker.status}, which does not show an access check."
