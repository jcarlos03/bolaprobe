import json
import re
from dataclasses import replace

import httpx
import pytest
from conftest import DEMO, TOKENS

from bolaprobe.client import ScopedClient, User
from bolaprobe.config import Config, ConfigError, Create, Existing, Resource, load_config
from bolaprobe.openapi import Operation, parse_operations
from bolaprobe.report import access_table, render_html, render_json, render_text
from bolaprobe.scanner import Scanner
from bolaprobe.verdict import Effect, Severity, Verdict
from demo.api import create_app

ORDER = "/orders/{order_id}"
NOTE = "/notes/{note_id}"
SAFE_IN_BOTH_MODES = {
    ("GET", NOTE): Verdict.OK,
    ("PUT", NOTE): Verdict.OK,
    ("DELETE", NOTE): Verdict.OK,
    ("GET", "/profile/{user_id}"): Verdict.OK,
    ("GET", "/products/{product_id}"): Verdict.OK,
    ("POST", "/notes/{note_id}/archive"): Verdict.SKIPPED,
}


def scan_demo(file):
    config = load_config(file, TOKENS)
    operations = parse_operations((DEMO / "openapi.json").read_text(encoding="utf-8"))
    with ScopedClient(config.target, config.authorized_hosts) as client:
        scanner = Scanner(client, config, operations)
        return scanner.run(), scanner


@pytest.mark.parametrize("mode", ["vulnerable", "fixed"])
def test_demo(mode, serve, demo_config):
    findings, scanner = scan_demo(demo_config(serve(mode)))
    expected = Verdict.VULNERABLE if mode == "vulnerable" else Verdict.OK
    orders = {(method, ORDER): expected for method in ("GET", "PUT", "PATCH", "DELETE")}
    assert {(f.method, f.path): f.verdict for f in findings} == orders | SAFE_IN_BOTH_MODES
    severities = {f.method: f.severity for f in findings if f.verdict is Verdict.VULNERABLE}
    if mode == "vulnerable":
        assert severities == {
            "GET": Severity.HIGH,
            "PUT": Severity.HIGH,
            "PATCH": Severity.HIGH,
            "DELETE": Severity.CRITICAL,
        }
    assert scanner.leftovers == []


def test_shipped_openapi_file_matches_the_demo():
    shipped = json.loads((DEMO / "openapi.json").read_text(encoding="utf-8"))
    assert shipped == create_app(vulnerable=True).openapi()


# A tiny in-memory API whose behaviour each test can break in one specific way.

A, B = User("A", "ta"), User("B", "tb")
ITEM = "/items/{id}"
CREATED = Resource(
    ITEM, "item", create=Create("/items", {"v": "{{marker}}"}), update={"PUT": {"v": "{{marker}}"}}
)
ALL = [Operation(method, ITEM) for method in ("GET", "PUT", "DELETE")]


class FakeApi:
    def __init__(self, override=None):
        self.items, self.next_id, self.override, self.requests = {}, 1, override, []

    def __call__(self, request):
        self.requests.append((request.method, request.url.path))
        user = {"Bearer ta": "A", "Bearer tb": "B"}.get(request.headers.get("authorization"))
        if self.override and (response := self.override(self, request, user)):
            return response
        if user is None:
            return httpx.Response(401, json={})
        if request.method == "POST":
            item = {"id": self.next_id, "owner": user, **json.loads(request.content)}
            self.items[str(self.next_id)] = item
            self.next_id += 1
            return httpx.Response(201, json=item)
        key = re.fullmatch(r"/items/([^/]+)", request.url.path)[1]
        if self.items.get(key, {}).get("owner") != user:
            return httpx.Response(403, json={})
        if request.method == "PUT":
            self.items[key].update(json.loads(request.content))
        if request.method == "DELETE":
            del self.items[key]
            return httpx.Response(204)
        return httpx.Response(200, json=self.items[key])

    def scan(self, resource=CREATED, operations=ALL):
        host = "127.0.0.1:1"
        config = Config(f"http://{host}", "", [host], A, B, [resource])
        client = ScopedClient(config.target, [host], transport=httpx.MockTransport(self))
        self.scanner = Scanner(client, config, operations)
        findings = self.scanner.run()
        return {f.method: f.verdict for f in findings}, findings


def missing_is_404(api, request, user):
    """Needed for DELETE: the owner must be able to see that the object is gone."""
    key = request.url.path.rsplit("/", 1)[-1]
    if user and request.method == "GET" and key not in api.items:
        return httpx.Response(404, json={})
    return None


def test_safe_fake_api_is_ok_and_left_clean():
    api = FakeApi(missing_is_404)
    verdicts, _ = api.scan()
    assert set(verdicts.values()) == {Verdict.OK}
    assert api.items == {}
    assert api.scanner.leftovers == []


@pytest.mark.parametrize("status", [401, 403])
def test_a_bad_token_for_b_is_not_reported_as_secure(status):
    api = FakeApi(lambda api, request, user: httpx.Response(status) if user == "B" else None)
    verdicts, findings = api.scan()
    assert set(verdicts.values()) == {Verdict.INCONCLUSIVE}
    assert "user B" in findings[0].reason


def test_write_control_failure_is_inconclusive():
    api = FakeApi(
        lambda api, request, user: httpx.Response(422) if request.method == "PUT" else None
    )
    assert api.scan()[0]["PUT"] is Verdict.INCONCLUSIVE


def test_connection_lost_mid_scan_is_inconclusive_and_reported():
    def die(api, request, user):
        if len(api.requests) > 6:
            raise httpx.ConnectError("gone")

    api = FakeApi(die)
    verdicts, _ = api.scan()
    assert verdicts["DELETE"] is Verdict.INCONCLUSIVE
    assert api.scanner.leftovers


def test_create_that_returns_an_existing_object_is_not_used():
    def same(api, request, user):
        if request.method == "POST":
            api.items["1"] = {"id": 1, "owner": user, **json.loads(request.content)}
            return httpx.Response(200, json=api.items["1"])

    verdicts, findings = FakeApi(same).scan()
    assert set(verdicts.values()) == {Verdict.INCONCLUSIVE}
    assert "already" in findings[0].reason


def test_apis_that_reuse_the_id_of_a_deleted_object_are_supported():
    def reuse(api, request, user):
        if request.method == "POST":
            api.next_id = max(map(int, api.items), default=0) + 1
        return missing_is_404(api, request, user)

    verdicts, _ = FakeApi(reuse).scan()
    assert set(verdicts.values()) == {Verdict.OK}


@pytest.mark.parametrize("bad_id", ["..", ".", "", None, True, {"a": 1}])
def test_unusable_ids_are_never_sent(bad_id):
    api = FakeApi(
        lambda api, request, user: (
            httpx.Response(201, json={"id": bad_id}) if request.method == "POST" else None
        )
    )
    verdicts, _ = api.scan()
    assert set(verdicts.values()) == {Verdict.INCONCLUSIVE}
    assert {method for method, _ in api.requests} == {"POST"}
    assert api.scanner.leftovers


def test_ids_are_escaped_in_the_url():
    seen = []

    def odd_id(api, request, user):
        if request.method == "POST":
            return httpx.Response(201, json={"id": f"../admin?x={len(api.requests)}"})
        seen.append(request.url.raw_path)
        return httpx.Response(500)

    FakeApi(odd_id).scan()
    assert seen
    assert all(raw.startswith(b"/items/..%2Fadmin%3Fx%3D") for raw in seen)


def test_objects_without_a_delete_operation_are_listed_as_leftovers():
    api = FakeApi(missing_is_404)
    api.scan(operations=ALL[:1])
    assert len(api.scanner.leftovers) == 2


def test_only_created_objects_are_written_to():
    existing = Resource(ITEM, "item", existing=Existing(1, "v", attacker_id=2))
    api = FakeApi()
    api.items = {
        "1": {"id": 1, "owner": "A", "v": "secret-a"},
        "2": {"id": 2, "owner": "B", "v": "secret-b"},
    }
    verdicts, _ = api.scan(existing)
    assert verdicts == {"GET": Verdict.OK, "PUT": Verdict.SKIPPED, "DELETE": Verdict.SKIPPED}
    assert {method for method, _ in api.requests} == {"GET"}


def test_private_field_must_distinguish_a_from_b():
    existing = Resource(ITEM, "item", existing=Existing(1, "v", attacker_id=2))
    api = FakeApi()
    api.items = {str(n): {"id": n, "owner": o, "v": "same"} for n, o in ((1, "A"), (2, "B"))}
    assert api.scan(existing)[0]["GET"] is Verdict.INCONCLUSIVE


def test_undeclared_public_data_needs_review():
    def open_reads(api, request, user):
        key = request.url.path.rsplit("/", 1)[-1]
        if request.method == "GET" and key in api.items:
            return httpx.Response(200, json=api.items[key])

    assert FakeApi(open_reads).scan()[0]["GET"] is Verdict.REVIEW


def test_unsupported_operations_are_skipped_with_a_reason():
    operations = [
        *ALL,
        Operation("PATCH", ITEM),
        Operation("GET", "/a/{x}/b/{y}"),
        Operation("GET", "/other/{id}"),
    ]
    _, findings = FakeApi(missing_is_404).scan(operations=operations)
    skipped = [f for f in findings if f.verdict is Verdict.SKIPPED]
    assert len(skipped) == 3
    assert all(f.reason for f in skipped)


def test_configured_path_must_exist_in_the_openapi_file():
    with pytest.raises(ConfigError, match="/items"):
        FakeApi().scan(operations=[Operation("GET", "/typo/{id}")])


def test_a_leak_in_a_response_header_is_found():
    def header(api, request, user):
        item = api.items.get(request.url.path.rsplit("/", 1)[-1])
        if user == "B" and request.method == "GET" and item and item["owner"] == "A":
            return httpx.Response(200, json={}, headers={"x-note": item["v"]})

    assert FakeApi(header).scan()[0]["GET"] is Verdict.VULNERABLE


@pytest.mark.parametrize(
    ("carried_out", "expected"), [(True, Verdict.VULNERABLE), (False, Verdict.INCONCLUSIVE)]
)
def test_a_write_whose_answer_is_lost_is_still_checked(carried_out, expected):
    def lost(api, request, user):
        key = request.url.path.rsplit("/", 1)[-1]
        if user == "B" and request.method in ("PUT", "DELETE") and api.items[key]["owner"] == "A":
            if carried_out and request.method == "DELETE":
                del api.items[key]
            elif carried_out:
                api.items[key].update(json.loads(request.content))
            raise httpx.ReadTimeout("lost")
        return missing_is_404(api, request, user)

    verdicts, _ = FakeApi(lost).scan()
    assert verdicts == {"GET": Verdict.OK, "PUT": expected, "DELETE": expected}


# Python parses 500 levels on every platform, but whether it parses 100,000 depends on the stack.
@pytest.mark.parametrize("depth", [500, 100_000])
@pytest.mark.parametrize("leaks", [True, False])
def test_deeply_nested_responses_get_the_same_verdict_everywhere(depth, leaks):
    def nested(api, request, user):
        item = api.items.get(request.url.path.rsplit("/", 1)[-1])
        if user == "B" and item and item["owner"] == "A":
            core = json.dumps(item) if leaks else ""
            return httpx.Response(200, text="[" * depth + core + "]" * depth)

    expected = Verdict.VULNERABLE if leaks else Verdict.REVIEW
    assert FakeApi(nested).scan(operations=ALL[:1])[0]["GET"] is expected


@pytest.mark.parametrize("checks_owner", [True, False])
def test_the_client_can_choose_the_id(checks_owner):
    books = {}

    def library(api, request, user):
        if user is None:
            return httpx.Response(401, json={})
        if request.method == "POST":
            book = json.loads(request.content)
            books[book["title"]] = (user, book)
            return httpx.Response(200, json={"status": "success"})
        title = request.url.path.rsplit("/", 1)[-1]
        owner, book = books[title]
        if checks_owner and owner != user:
            # Repeating the ID is not a leak: B already sent it in the URL.
            return httpx.Response(404, json={"message": f"{title} not found"})
        return httpx.Response(200, json=book)

    recipe = Create("/items", {"title": "{{id}}", "secret": "{{marker}}"}, id_field=None)
    resource = Resource(ITEM, "book", create=recipe)
    verdicts, _ = FakeApi(library).scan(resource, ALL[:1])
    assert verdicts["GET"] is (Verdict.OK if checks_owner else Verdict.VULNERABLE)


@pytest.mark.parametrize("who", ["A", "B"])
def test_an_object_that_already_existed_is_never_touched(who):
    """The API answers a create request with the ID of an older object."""
    old = {"id": 88, "owner": who, "v": "written long before the scan"}

    def reuse(api, request, user):
        if request.method == "POST" and user == who:
            return httpx.Response(200, json={"id": 88})
        return missing_is_404(api, request, user)

    api = FakeApi(reuse)
    api.items["88"] = dict(old)
    verdicts, _ = api.scan()
    assert set(verdicts.values()) == {Verdict.INCONCLUSIVE}
    assert api.items["88"] == old
    assert {method for method, path in api.requests if path == "/items/88"} == {"GET"}
    assert any("/items/88" in item for item in api.scanner.leftovers)


def test_cleanup_leaves_an_object_that_is_no_longer_ours():
    """After the test, the ID belongs to something that this scan did not write."""

    def replaced(api, request, user):
        item = api.items.get(request.url.path.rsplit("/", 1)[-1])
        if user == "B" and request.method == "GET" and item and item["owner"] == "A":
            item["v"] = "somebody else's text"
        return missing_is_404(api, request, user)

    api = FakeApi(replaced)
    api.scan(operations=[ALL[0], ALL[2]])
    assert [item["v"] for item in api.items.values()] == ["somebody else's text"]
    assert len(api.scanner.leftovers) == 1


@pytest.mark.parametrize("answer", [httpx.Response(200, json={"error": "denied"}), None])
def test_cleanup_does_not_trust_the_answer(answer):
    """Only what the owner reads afterwards proves that the object is gone."""

    def pretend(api, request, user):
        if request.method == "DELETE":
            if answer is None:
                raise httpx.ReadTimeout("lost")
            return answer

    api = FakeApi(pretend)
    api.scan()
    assert api.items
    assert len(api.scanner.leftovers) == len(api.items)


def test_a_leak_in_the_answer_to_a_delete_is_not_called_a_deletion():
    def leak(api, request, user):
        item = api.items.get(request.url.path.rsplit("/", 1)[-1])
        if request.method == "DELETE" and user == "B" and item and item["owner"] == "A":
            return httpx.Response(403, json=item)
        return missing_is_404(api, request, user)

    _, findings = FakeApi(leak).scan()
    finding = findings[-1]
    assert (finding.verdict, finding.effect) == (Verdict.VULNERABLE, Effect.LEAKED)
    assert finding.severity is Severity.HIGH
    assert "deletes" not in finding.action
    assert "did not change" in finding.reason


def test_the_owner_losing_access_is_not_called_a_deletion():
    blocked = set()

    def lock(api, request, user):
        key = request.url.path.rsplit("/", 1)[-1]
        if request.method == "DELETE" and user == "B" and api.items[key]["owner"] == "A":
            blocked.add(key)
        if request.method == "GET" and key in blocked:
            return httpx.Response(403, json={})
        return missing_is_404(api, request, user)

    _, findings = FakeApi(lock).scan()
    assert findings[-1].verdict is Verdict.REVIEW
    assert findings[-1].severity is None
    assert "tries to delete" in findings[-1].action


def test_a_session_that_expires_during_the_scan_is_not_reported_as_secure():
    expired = set()

    def expire(api, request, user):
        item = api.items.get(request.url.path.rsplit("/", 1)[-1])
        if user == "B" and item and item["owner"] == "A":
            expired.add(user)
        if user in expired:
            return httpx.Response(403, json={"detail": "session expired"})
        return missing_is_404(api, request, user)

    verdicts, findings = FakeApi(expire).scan()
    assert set(verdicts.values()) == {Verdict.INCONCLUSIVE}
    assert "no longer" in findings[0].reason


def test_blocking_b_proves_nothing_without_an_object_of_their_own():
    resource = Resource(ITEM, "item", existing=Existing(1, "v"), public=True)
    api = FakeApi()
    api.items = {"1": {"id": 1, "owner": "A", "v": "text"}}
    assert api.scan(resource, ALL[:1])[0]["GET"] is Verdict.INCONCLUSIVE


def test_a_private_field_that_b_already_knows_is_refused():
    resource = Resource(ITEM, "item", existing=Existing("ana", "name", attacker_id="bob"))

    def names(api, request, user):
        name = request.url.path.rsplit("/", 1)[-1]
        if (user, name) in (("A", "ana"), ("B", "bob")):
            return httpx.Response(200, json={"name": name})
        return httpx.Response(404, json={"detail": f"{name} not found"})

    verdicts, findings = FakeApi(names).scan(resource, ALL[:1])
    assert verdicts["GET"] is Verdict.INCONCLUSIVE
    assert "already knows" in findings[0].reason


def test_an_id_made_from_the_marker_is_refused():
    def slug(api, request, user):
        if request.method == "POST":
            text = json.loads(request.content)["v"]
            api.items[text] = {"id": text, "owner": user, "v": text}
            return httpx.Response(201, json=api.items[text])
        if user == "B" and api.items.get(request.url.path.rsplit("/", 1)[-1], {})["owner"] == "A":
            return httpx.Response(404, json={"detail": f"{request.url.path} not found"})

    verdicts, findings = FakeApi(slug).scan(operations=ALL[:1])
    assert verdicts["GET"] is Verdict.INCONCLUSIVE
    assert "marker" in findings[0].reason


@pytest.mark.parametrize(
    "source", ["header", "unrelated", "error", "meta", "ambiguous", "list", "wrong_id"]
)
def test_reflected_marker_does_not_authorize_cleanup(source):
    old = {"owner": "B", "id": 88, "v": "preexisting"}

    def reflect(api, request, user):
        if request.method == "POST":
            api.marker = json.loads(request.content)["v"]
            return httpx.Response(200, json={"id": 88})
        if request.method == "GET":
            if source == "error":
                return httpx.Response(503, json={"v": api.marker})
            echo = {"v": api.marker}
            if source == "meta":
                return httpx.Response(200, json={"data": old, "meta": {"last_request": echo}})
            if source == "ambiguous":
                return httpx.Response(200, json={"data": old, "item": echo})
            if source == "list":
                return httpx.Response(200, json=[old, echo])
            if source == "wrong_id":
                return httpx.Response(200, json={"data": {"id": 99, **echo}})
            data = old | ({"debug": api.marker} if source == "unrelated" else {})
            return httpx.Response(200, json=data, headers={"x-last-note": api.marker})

    api = FakeApi(reflect)
    api.items["88"] = old.copy()
    verdicts, _ = api.scan()
    assert set(verdicts.values()) == {Verdict.INCONCLUSIVE}
    assert api.items == {"88": old}
    assert api.requests == [("POST", "/items"), ("GET", "/items/88")]
    assert api.scanner.leftovers


def test_error_with_marker_cannot_validate_a_session():
    def expire(api, request, user):
        if user == "B" and request.url.path == "/items/2":
            api.expired = True
        elif user == "B" and getattr(api, "expired", False):
            return httpx.Response(503, headers={"x-last": api.items["1"]["v"]})

    verdicts, _ = FakeApi(expire).scan(operations=ALL[:1])
    assert verdicts["GET"] == Verdict.INCONCLUSIVE


def test_changed_object_with_old_marker_in_header_is_left_alone():
    def replace_before_cleanup(api, request, user):
        if request.url.path == "/items/2" and user == "B" and request.method == "GET":
            api.old = api.items["2"]["v"]
            api.items["2"]["v"] = "replacement"
        if (
            request.url.path == "/items/2"
            and user == "A"
            and request.method == "GET"
            and hasattr(api, "old")
        ):
            return httpx.Response(200, json=api.items["2"], headers={"x-old": api.old})
        return missing_is_404(api, request, user)

    api = FakeApi(replace_before_cleanup)
    verdicts, _ = api.scan(operations=[ALL[0], ALL[2]])
    assert verdicts["GET"] == Verdict.INCONCLUSIVE
    assert ("DELETE", "/items/2") not in api.requests
    assert api.items["2"]["v"] == "replacement"
    assert len(api.scanner.leftovers) == 1


@pytest.mark.parametrize("misses", [1, 2])
def test_temporary_absence_after_a_rejection_is_not_a_deletion(misses):
    """Recheck the original object after the independent control."""

    def hide(api, request, user):
        key = request.url.path.split("/")[-1]
        if request.method == "DELETE" and user == "B" and api.items[key]["owner"] == "A":
            api.hidden = key
            api.remaining = misses
            return httpx.Response(403)
        if request.method == "GET" and key == getattr(api, "hidden", None):
            if api.remaining:
                api.remaining -= 1
                return httpx.Response(404)
        return missing_is_404(api, request, user)

    api = FakeApi(hide)
    _, findings = api.scan()
    last = findings[-1]
    assert last.effect is None
    assert last.verdict is Verdict.OK
    assert [s.status for s in last.steps if s.phase == "check"] == [404] * misses + [200]
    assert not api.items and not api.scanner.leftovers


@pytest.mark.parametrize("status", [204, 403])
def test_a_deletion_is_found_even_if_the_next_object_gets_the_same_id(status):
    """SQLite gives a new row the ID of the last one deleted, unless told otherwise."""

    def reuse(api, request, user):
        key = request.url.path.split("/")[-1]
        if request.method == "POST":
            api.next_id = max(map(int, api.items), default=0) + 1
            api.reused = str(api.next_id) == getattr(api, "deleted", None)
        if request.method == "DELETE" and user == "B" and api.items[key]["owner"] == "A":
            del api.items[key]
            api.deleted = key
            return httpx.Response(status)
        return missing_is_404(api, request, user)

    api = FakeApi(reuse)
    _, findings = api.scan()
    assert api.reused
    assert (findings[-1].verdict, findings[-1].effect) == (Verdict.VULNERABLE, Effect.DELETED)
    assert api.items == {}
    assert api.scanner.leftovers == []


def test_replacement_after_two_misses_is_left_untouched():
    def swap(api, request, user):
        key = request.url.path.split("/")[-1]
        if request.method == "DELETE" and user == "B" and api.items[key]["owner"] == "A":
            api.hidden, api.remaining = key, 2
            api.items[key]["v"] = "replacement"
            return httpx.Response(403)
        if request.method == "GET" and key == getattr(api, "hidden", None) and api.remaining:
            api.remaining -= 1
            return httpx.Response(404)
        return missing_is_404(api, request, user)

    api = FakeApi(swap)
    _, findings = api.scan()
    assert findings[-1].verdict == Verdict.REVIEW
    assert api.items[api.hidden]["v"] == "replacement"
    assert len(api.scanner.leftovers) == 1
    assert api.requests.count(("DELETE", f"/items/{api.hidden}")) == 1


def test_timeout_on_final_read_keeps_original_for_cleanup():
    def interrupt(api, request, user):
        key = request.url.path.split("/")[-1]
        if request.method == "DELETE" and user == "B" and api.items[key]["owner"] == "A":
            api.hidden, api.reads = key, 0
            return httpx.Response(403)
        if request.method == "GET" and key == getattr(api, "hidden", None):
            api.reads += 1
            if api.reads <= 2:
                return httpx.Response(404)
            if api.reads == 3:
                raise httpx.ReadTimeout("lost")
        return missing_is_404(api, request, user)

    api = FakeApi(interrupt)
    _, findings = api.scan()
    assert findings[-1].verdict == Verdict.INCONCLUSIVE
    assert not api.items and not api.scanner.leftovers


def test_cleanup_rechecks_temporary_absence_after_delete():
    def reject(api, request, user):
        if request.method == "DELETE" and request.url.path == "/items/1":
            api.hidden = True
            return httpx.Response(200, json={"error": "denied"})
        if getattr(api, "hidden", False):
            api.hidden = False
            return httpx.Response(404)
        return missing_is_404(api, request, user)

    api = FakeApi(reject)
    api.scan()
    assert list(api.items) == ["1"]
    assert len(api.scanner.leftovers) == 1


@pytest.mark.parametrize("status", [200, 503])
def test_echo_in_diagnostics_cannot_prove_a_write(status):
    def echo(api, request, user):
        if user == "B" and request.method == "PUT":
            api.echo = json.loads(request.content)["v"]
            return httpx.Response(403)
        if getattr(api, "echo", None):
            marker, api.echo = api.echo, None
            return httpx.Response(status, json={"debug": marker}, headers={"x-last": marker})
        return missing_is_404(api, request, user)

    _, findings = FakeApi(echo).scan()
    assert findings[1].verdict in (Verdict.REVIEW, Verdict.INCONCLUSIVE)
    assert findings[1].effect is None


def test_timeout_after_private_response_keeps_evidence():
    def disclose(api, request, user):
        key = request.url.path.split("/")[-1]
        if user == "B" and request.method == "DELETE" and api.items[key]["owner"] == "A":
            api.lost = True
            return httpx.Response(403, json=api.items[key])
        if getattr(api, "lost", False):
            api.lost = False
            raise httpx.ReadTimeout("lost")
        return missing_is_404(api, request, user)

    _, findings = FakeApi(disclose).scan()
    last = findings[-1]
    assert (last.verdict, last.effect) == (Verdict.VULNERABLE, Effect.LEAKED)
    assert "unknown" in last.reason
    assert last.evidence and last.evidence in last.steps[-2].body


@pytest.mark.parametrize("lost", ["anonymous", "owner"])
def test_read_evidence_survives_a_failed_control(lost):
    def interrupt(api, request, user):
        if user == "B" and request.url.path == "/items/2":
            api.disclosed = True
            return httpx.Response(200, json=api.items["2"])
        if getattr(api, "disclosed", False) and user == (None if lost == "anonymous" else "A"):
            raise httpx.ReadTimeout("lost")

    _, findings = FakeApi(interrupt).scan(operations=ALL[:1])
    result = findings[0]
    assert result.verdict == (Verdict.REVIEW if lost == "anonymous" else Verdict.VULNERABLE)
    assert result.evidence and "B received" in result.reason
    if lost == "anonymous":
        assert "without logging in" in result.reason


def test_public_copy_in_a_denial_does_not_imply_a_leak():
    def public(api, request, user):
        item = api.items.get(request.url.path.split("/")[-1])
        if item and request.method == "GET":
            return httpx.Response(200, json=item)
        if item and item["owner"] == "A" and user == "B" and request.method == "DELETE":
            return httpx.Response(403, json=item)
        return missing_is_404(api, request, user)

    _, findings = FakeApi(public).scan(resource=replace(CREATED, public=True))
    assert findings[0].effect == Effect.PUBLIC
    assert findings[-1].verdict == Verdict.OK
    assert findings[-1].effect is None
    assert access_table(findings)[0]["cells"]["DELETE"]["answer"] == "no"


def test_unexpected_deletion_is_consistent_across_outputs():
    def remove(api, request, user):
        if request.method == "PUT" and user == "B":
            del api.items[request.url.path.split("/")[-1]]
            return httpx.Response(204)
        return missing_is_404(api, request, user)

    _, findings = FakeApi(remove).scan()
    assert "deletes" in render_text(findings, [], False)
    assert json.loads(render_json(findings, [], "demo"))["findings"][1]["effect"] == "deleted"
    assert access_table(findings)[0]["cells"]["PUT"]["answer"] == "deleted"
    assert ">deleted</a>" in render_html(findings, [], "demo")


@pytest.mark.parametrize("vulnerable", [True, False])
@pytest.mark.parametrize(
    "wrap",
    [
        lambda item: {"data": item},
        lambda item: {"item": item, "meta": {"version": 1}},
        lambda item: [item],
        lambda item: item | {"v": f"<p>{item['v']}</p>"},
    ],
    ids=["data", "named", "list", "decorated"],
)
def test_objects_can_come_wrapped(wrap, vulnerable):
    def wrapped(api, request, user):
        key = request.url.path.rsplit("/", 1)[-1]
        item = api.items.get(key)
        if not user or not item:
            return missing_is_404(api, request, user)
        if item["owner"] != user and not vulnerable:
            return httpx.Response(403, json={"error": "forbidden"})
        if request.method == "DELETE":
            del api.items[key]
            return httpx.Response(204)
        if request.method == "PUT":
            item.update(json.loads(request.content))
        return httpx.Response(200, json=wrap(item))

    api = FakeApi(wrapped)
    verdicts, _ = api.scan()
    assert set(verdicts.values()) == {Verdict.VULNERABLE if vulnerable else Verdict.OK}
    assert api.items == {}
    assert api.scanner.leftovers == []


@pytest.mark.parametrize("status", [204, 303, 403, 404, 500])
@pytest.mark.parametrize("everyone", [True, False])
def test_a_deletion_counts_whatever_the_api_answers(status, everyone):
    def delete(api, request, user):
        key = request.url.path.rsplit("/", 1)[-1]
        if request.method == "DELETE" and user and (everyone or api.items[key]["owner"] != user):
            del api.items[key]
            return httpx.Response(status)
        return missing_is_404(api, request, user)

    api = FakeApi(delete)
    _, findings = api.scan()
    assert (findings[-1].verdict, findings[-1].effect) == (Verdict.VULNERABLE, Effect.DELETED)
    assert api.items == {}
    assert api.scanner.leftovers == []


def test_an_api_that_stops_finding_anything_is_not_a_deletion():
    def outage(api, request, user):
        key = request.url.path.rsplit("/", 1)[-1]
        if request.method == "DELETE" and user == "B" and api.items[key]["owner"] == "A":
            api.down = True
            return httpx.Response(403, json={})
        if request.method == "GET" and getattr(api, "down", False):
            return httpx.Response(404, json={})
        return missing_is_404(api, request, user)

    api = FakeApi(outage)
    _, findings = api.scan()
    assert (findings[-1].verdict, findings[-1].effect) == (Verdict.REVIEW, None)
    assert len(api.scanner.leftovers) == len(api.items)


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
def test_a_rejection_that_says_more_than_the_public_page_needs_review(method):
    """Anyone can read the item, but only its owner sees the phone."""

    def public(api, request, user):
        item = api.items.get(request.url.path.rsplit("/", 1)[-1])
        if not item or not user:
            return missing_is_404(api, request, user)
        full = item | {"phone": "600000001"}
        if request.method == "GET":
            return httpx.Response(200, json=full if item["owner"] == user else item)
        if request.method == method and item["owner"] != user:
            return httpx.Response(403, json=full)

    _, findings = FakeApi(public).scan(resource=replace(CREATED, public=True))
    finding = next(f for f in findings if f.method == method)
    assert finding.verdict is Verdict.REVIEW
    assert "phone" in finding.reason


def test_an_object_whose_id_is_the_marker_is_still_cleaned_up():
    def slug(api, request, user):
        if request.method == "POST":
            text = json.loads(request.content)["v"]
            api.items[text] = {"id": text, "owner": user, "v": text}
            return httpx.Response(201, json=api.items[text])
        return missing_is_404(api, request, user)

    api = FakeApi(slug)
    api.scan()
    assert api.items == {}
    assert api.scanner.leftovers == []
