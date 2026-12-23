"""Turn evidence into verdicts. Nothing here sends requests."""

from enum import StrEnum
from typing import Any

from bolaprobe.client import Reply
from bolaprobe.evidence import changed, contains_value, shared_fields

GONE = {404, 410}
DENIED = {403, *GONE}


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


class Effect(StrEnum):
    """What the evidence shows that B achieved, which may not be what B asked for."""

    READ = "read"
    PUBLIC = "public"
    CHANGED = "changed"
    DELETED = "deleted"
    LEAKED = "leaked"  # A write did not work, but its answer had private data.


Judgement = tuple[Verdict, str, Effect | None]
SENSITIVITY = {"low": -1, "normal": 0, "high": 1}


def severity_for(effect: Effect, sensitivity: str) -> Severity:
    """Triage order: deleting is worse than reading or modifying. This is not CVSS."""
    levels = list(Severity)
    base = Severity.CRITICAL if effect is Effect.DELETED else Severity.HIGH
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
) -> Judgement:
    """Judge B's read of A's object. ``private_value`` is only known to A."""
    if contains_value(attacker, private_value):
        if public:
            reason = "Readable by other users, as declared in the configuration."
            return Verdict.OK, reason, Effect.PUBLIC
        if anonymous and contains_value(anonymous, private_value):
            reason = (
                "Also readable without logging in: public by design, or missing authentication."
            )
            return Verdict.REVIEW, reason, None
        return Verdict.VULNERABLE, "B received private data that belongs to A.", Effect.READ

    # Before looking at the status: a rejection can also say too much.
    if fields := shared_fields(owner, attacker, object_id):
        return Verdict.REVIEW, _shared(attacker, fields), None

    if attacker.status in DENIED:
        if contains_value(owner_after, private_value):
            return Verdict.OK, f"B got {attacker.status} while A can still read the object.", None
        reason = "A could no longer read the object, so the denial is no proof."
        return Verdict.INCONCLUSIVE, reason, None

    if attacker.ok:
        if attacker.text and not attacker.is_json:
            reason = "B got a successful response that could not be read as JSON."
            return Verdict.REVIEW, reason, None
        reason = f"B got {attacker.status}, but the response has none of A's data."
        return Verdict.OK, reason, None

    return Verdict.INCONCLUSIVE, _unrelated(attacker), None


def judge_write(
    owner_marker: str,
    attacker_marker: str | None,
    object_id: Any,
    before: Reply,
    before_again: Reply,
    attacker: Reply | None,
    after: Reply,
    sent: Any = None,
) -> Judgement:
    """Judge B's PUT, PATCH or DELETE by what A sees afterwards.

    B's status code only matters when the object did not change. ``attacker`` is None when
    the connection was lost: the API may still have carried out the request.
    """
    if after.status in GONE:
        reason = f"After B's request, A gets {after.status} for the object."
        return Verdict.VULNERABLE, reason, Effect.DELETED
    if attacker_marker and contains_value(after, attacker_marker):
        return Verdict.VULNERABLE, "A now sees the value that B wrote.", Effect.CHANGED

    if not after.ok:
        state = f"A got {after.status} when checking the object again, so its state is unknown."
    elif changed(before, before_again, after):
        state = "A's object changed, but not in the way B requested."
    else:
        state = "A's object did not change."

    if attacker and contains_value(attacker, owner_marker):
        reason = f"The answer gave B private data that belongs to A. {state}"
        return Verdict.VULNERABLE, reason, Effect.LEAKED
    if after.status == 403:
        reason = "After B's request, A gets 403 for the object. That does not show who caused it."
        return Verdict.REVIEW, reason, None
    if not after.ok:
        return Verdict.INCONCLUSIVE, state, None
    if changed(before, before_again, after):
        return Verdict.REVIEW, state, None
    if attacker is None:
        return Verdict.INCONCLUSIVE, f"B's request got no answer. {state}", None
    if fields := shared_fields(before, attacker, object_id, sent):
        return Verdict.REVIEW, _shared(attacker, fields), None
    if attacker.ok or attacker.status in DENIED:
        return Verdict.OK, f"B got {attacker.status} and A's object did not change.", None
    return Verdict.INCONCLUSIVE, _unrelated(attacker), None


def _shared(attacker: Reply, fields: list[str]) -> str:
    return f"B got {attacker.status} with fields that match A's object: {', '.join(fields)}."


def _unrelated(attacker: Reply) -> str:
    return f"B got {attacker.status}, which does not show an access check."
