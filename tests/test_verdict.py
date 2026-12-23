import json

import pytest

from bolaprobe.client import Reply
from bolaprobe.evidence import changed, contains_value, shared_fields
from bolaprobe.verdict import Effect, Severity, Verdict, judge_read, judge_write, severity_for

MARKER = "bp-0123456789abcdef"
ATTACK = "bp-fedcba9876543210"
ORDER = {"id": 7, "item": "Laptop", "note": MARKER, "status": "pending"}


def reply(status, body=None):
    return Reply(status, body if isinstance(body, str) else json.dumps(body))


OWNER = reply(200, ORDER)
ANONYMOUS_DENIED = Reply(401, "")


def read(attacker, after=OWNER, anonymous=ANONYMOUS_DENIED, public=False):
    return judge_read(MARKER, 7, OWNER, attacker, after, anonymous, public)[0]


@pytest.mark.parametrize("status", [200, 206, 403, 500])
def test_marker_is_a_leak_whatever_the_status(status):
    assert read(reply(status, ORDER)) is Verdict.VULNERABLE


@pytest.mark.parametrize("status", [403, 404, 410])
def test_denial_is_ok_while_owner_still_sees_the_object(status):
    assert read(reply(status, {"detail": "no"})) is Verdict.OK


def test_404_proves_nothing_if_the_owner_lost_the_object_too():
    assert read(reply(404, {}), after=reply(404, {})) is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("body", [{"error": "forbidden"}, {"error": "no access", "id": 7}, {}, ""])
def test_200_without_owner_data_is_ok(body):
    assert read(reply(200, body)) is Verdict.OK


@pytest.mark.parametrize(
    "body",
    [{"id": 7, "item": "Laptop"}, {"data": {"item": "Laptop"}}, "<html>welcome</html>"],
)
def test_200_that_might_be_a_partial_leak_needs_review(body):
    assert read(reply(200, body)) is Verdict.REVIEW


@pytest.mark.parametrize("status", [301, 400, 401, 405, 422, 429, 500, 503])
def test_other_statuses_are_inconclusive(status):
    assert read(reply(status, {"detail": "x"})) is Verdict.INCONCLUSIVE


def test_anonymous_access_needs_review_unless_declared_public():
    assert read(OWNER, anonymous=OWNER) is Verdict.REVIEW
    assert read(OWNER, anonymous=reply(401, {})) is Verdict.VULNERABLE
    assert read(OWNER, public=True) is Verdict.OK


def judged(attacker, after, marker=ATTACK, sent=None, **options):
    if marker and sent is None:
        sent = {"note": marker}
    return judge_write(MARKER, marker, 7, OWNER, OWNER, attacker, after, sent, **options)


def write(*args, **kwargs):
    return judged(*args, **kwargs)[0]


@pytest.mark.parametrize("status", [200, 204, 403, 500])
def test_write_that_landed_is_vulnerable_even_if_the_api_said_no(status):
    assert write(reply(status, {}), reply(200, ORDER | {"note": ATTACK})) is Verdict.VULNERABLE


@pytest.mark.parametrize("status", [404, 410])
def test_an_object_that_is_gone_is_vulnerable(status):
    verdict, _, effect = judged(reply(204, ""), reply(status, {}), marker=None, others_found=True)
    assert (verdict, effect) == (Verdict.VULNERABLE, Effect.DELETED)


def test_one_missing_read_does_not_confirm_deletion():
    verdict, _, effect = judged(reply(204, ""), reply(404, {}), marker=None)
    assert (verdict, effect) == (Verdict.REVIEW, None)


def test_unavailable_anonymous_check_preserves_read_evidence():
    assert read(OWNER, anonymous=None) == Verdict.REVIEW
    assert read(OWNER, anonymous=reply(503, {})) == Verdict.REVIEW
    assert read(OWNER, anonymous=reply(429, {})) == Verdict.REVIEW


@pytest.mark.parametrize("status", [302, 400, 401, 403, 404, 422])
def test_any_anonymous_rejection_shows_that_the_data_is_not_public(status):
    assert read(OWNER, anonymous=reply(status, {"detail": "login"})) is Verdict.VULNERABLE


def test_public_data_does_not_make_writes_public_or_hide_errors():
    assert (
        judged(OWNER, reply(200, ORDER | {"note": ATTACK}), public_view=OWNER)[2] == Effect.CHANGED
    )
    assert judged(reply(503, ORDER), OWNER, public_view=OWNER)[0] == Verdict.INCONCLUSIVE


@pytest.mark.parametrize("status", [401, 403])
def test_the_owner_losing_access_does_not_say_why(status):
    verdict, _, effect = judged(reply(204, ""), reply(status, {}), marker=None)
    assert verdict in (Verdict.REVIEW, Verdict.INCONCLUSIVE)
    assert effect is None


@pytest.mark.parametrize("after", [OWNER, reply(403, {}), reply(503, "")])
def test_a_leak_in_the_answer_is_reported_whatever_happens_next(after):
    verdict, reason, effect = judged(reply(403, ORDER), after, marker=None)
    assert (verdict, effect) == (Verdict.VULNERABLE, Effect.LEAKED)
    assert ("did not change" in reason) is (after is OWNER)


@pytest.mark.parametrize("status", [200, 403, 500])
def test_a_rejection_with_some_of_the_owners_fields_needs_review(status):
    partial = reply(status, {"error": "forbidden", "item": "Laptop"})
    assert read(partial) is Verdict.REVIEW
    assert write(partial, OWNER) is Verdict.REVIEW


def test_values_that_b_sent_are_not_a_leak():
    echo = reply(403, {"error": "forbidden", "item": "Laptop"})
    assert write(echo, OWNER, sent={"item": "Laptop", "note": ATTACK}) is Verdict.OK


@pytest.mark.parametrize("status", [200, 204, 403, 404])
def test_unchanged_object_is_ok(status):
    assert write(reply(status, {"error": "forbidden"}), OWNER) is Verdict.OK


@pytest.mark.parametrize("status", [400, 401, 422, 429, 500])
def test_unchanged_object_after_an_unrelated_error_is_inconclusive(status):
    assert write(reply(status, {}), OWNER) is Verdict.INCONCLUSIVE


def test_unexpected_change_needs_review():
    after = reply(200, ORDER | {"status": "cancelled"})
    assert write(reply(200, {}), after) is Verdict.REVIEW


def test_owner_reread_failure_is_inconclusive():
    assert write(reply(200, {}), reply(503, "")) is Verdict.INCONCLUSIVE


def test_rejected_write_that_returns_owner_data_is_a_leak():
    assert write(reply(200, ORDER), OWNER) is Verdict.VULNERABLE


def test_fields_that_change_on_every_read_are_ignored():
    first, second, after = ({"id": 1, "views": n} for n in (1, 2, 3))
    assert not changed(reply(200, first), reply(200, second), reply(200, after))
    assert changed(reply(200, first), reply(200, second), reply(200, {"id": 2, "views": 3}))


def test_values_are_found_nested_and_non_ascii():
    assert contains_value(Reply(200, json.dumps({"a": [{"b": "x José@é.es y"}]})), "José@é.es")
    assert not contains_value(reply(200, {"count": 123}), 12)
    assert not contains_value(reply(200, {"flag": True}), 1)


def test_shared_fields_ignore_the_id_and_uninformative_values():
    owner = reply(200, {"id": 7, "active": True, "x": None, "city": "Madrid"})
    assert shared_fields(owner, reply(200, {"id": 7, "active": True, "x": None}), 7) == []
    assert shared_fields(owner, owner, 7) == ["city"]


@pytest.mark.parametrize(
    ("effect", "sensitivity", "expected"),
    [
        (Effect.READ, "normal", Severity.HIGH),
        (Effect.LEAKED, "normal", Severity.HIGH),
        (Effect.CHANGED, "low", Severity.MEDIUM),
        (Effect.READ, "high", Severity.CRITICAL),
        (Effect.DELETED, "normal", Severity.CRITICAL),
        (Effect.DELETED, "high", Severity.CRITICAL),
        (Effect.DELETED, "low", Severity.HIGH),
    ],
)
def test_severity(effect, sensitivity, expected):
    assert severity_for(effect, sensitivity) is expected
