import json
import sys
from urllib.parse import quote

import pytest
import yaml
from conftest import DEMO, TOKENS

from bolaprobe import cli
from bolaprobe.client import Step
from bolaprobe.config import Create, Resource
from bolaprobe.openapi import Operation
from bolaprobe.report import (
    access_table,
    excerpt,
    redact,
    redact_all,
    render_html,
    render_json,
    render_plan,
    render_text,
)
from bolaprobe.scanner import Finding, PlannedTest
from bolaprobe.verdict import Effect, Severity, Verdict


@pytest.fixture(autouse=True)
def tokens(monkeypatch):
    for name, value in TOKENS.items():
        monkeypatch.setenv(name, value)


def test_vulnerable_api_exits_1_and_writes_the_report(serve, demo_config, tmp_path, capsys):
    html = tmp_path / "report.html"
    assert cli.main([str(demo_config(serve("vulnerable"))), "--html", str(html)]) == 1
    output = capsys.readouterr().out
    assert "user B deletes user A's order" in output
    assert "4 VULNERABLE" in output
    text = html.read_text(encoding="utf-8")
    assert "VULNERABLE" in text
    for token in TOKENS.values():
        assert token not in output + text


def test_fixed_api_exits_0(serve, demo_config, capsys):
    assert cli.main([str(demo_config(serve("fixed")))]) == 0
    assert "VULNERABLE" not in capsys.readouterr().out


@pytest.mark.parametrize(("mode", "expected"), [("fixed", 0), ("vulnerable", 1)])
def test_distinct_reports_match_the_demo(mode, expected, serve, demo_config, tmp_path, capsys):
    cfg = demo_config(serve(mode))
    html, results = tmp_path / "report.html", tmp_path / "results.json"
    assert cli.main([str(cfg), "--html", str(html), "--json", str(results)]) == expected
    page = html.read_text(encoding="utf-8")
    data = json.loads(results.read_text(encoding="utf-8"))
    terminal = capsys.readouterr().out
    assert not data["leftovers"]
    assert len(data["findings"]) == 10
    assert all(token not in terminal + page + str(data) for token in TOKENS.values())
    deletion = next(
        f for f in data["findings"] if f["method"] == "DELETE" and f["path"].startswith("/orders/")
    )
    if expected:
        assert deletion["effect"] == "deleted"
        requests = deletion["requests"]
        attempt = next(
            i
            for i, step in enumerate(requests)
            if step["user"] == "B" and step["method"] == "DELETE"
        )
        original = requests[attempt]["path"]
        checks = requests[attempt + 1 :]
        assert [step["status"] for step in checks if step["path"] == original] == [404, 404, 404]
        assert checks[-1]["path"] == original
        assert checks[-2]["path"] != original and checks[-2]["status"] == 200
        assert "no longer find" in page
        assert "4 VULNERABLE, 5 OK, 1 SKIPPED" in terminal
    else:
        assert deletion["effect"] is None
        assert "9 OK, 1 SKIPPED" in terminal
        assert "Not in the 9 operations tested" in page


def test_dry_run_sends_nothing(demo_config, capsys, monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("a request was sent")

    monkeypatch.setattr("httpx.Client.request", fail)
    assert cli.main([str(demo_config("127.0.0.1:9")), "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "DELETE" in output
    assert "/orders/{order_id}" in output


def test_unreachable_api_is_an_error_and_not_a_clean_result(demo_config, capsys):
    assert cli.main([str(demo_config("127.0.0.1:9"))]) == 2
    assert "Could not reach" in capsys.readouterr().err


def test_unauthorized_host_is_an_error(demo_config, capsys):
    file = demo_config("127.0.0.1:9")
    text = file.read_text(encoding="utf-8")
    file.write_text(text.replace("target: http://127.0.0.1:9", "target: http://127.0.0.1:10"))
    assert cli.main([str(file)]) == 2
    assert "authorized_hosts" in capsys.readouterr().err


def test_missing_config_and_spec_are_explained(demo_config, tmp_path, capsys):
    assert cli.main([str(tmp_path / "nope.yml")]) == 2
    file = demo_config("127.0.0.1:9")
    (tmp_path / "openapi.json").unlink()
    assert cli.main([str(file)]) == 2
    assert "openapi.json" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("verdicts", "code"),
    [
        ([Verdict.OK, Verdict.SKIPPED], 0),
        ([Verdict.INCONCLUSIVE, Verdict.VULNERABLE], 1),
        ([Verdict.OK, Verdict.REVIEW], 3),
        ([Verdict.OK, Verdict.INCONCLUSIVE], 3),
        ([Verdict.SKIPPED], 3),
    ],
)
def test_exit_code(verdicts, code):
    assert cli.exit_code([Finding("GET", "/x/{id}", "-", v, "") for v in verdicts]) == code


HOSTILE = '<script>alert(1)</script>"\x1b[31m'


def hostile_finding(evidence=HOSTILE):
    body = f"{HOSTILE} secret-token {'x' * 5000}"
    steps = [
        Step("B", "GET", "/x/1", 200, body, "attack", HOSTILE, (("x-note", HOSTILE),)),
        Step("A", "GET", "/x/1", 200, body, "check"),
    ]
    path = "/x/{id}" + HOSTILE
    resource = Resource(path, HOSTILE)
    return Finding(
        "GET", path, "-", Verdict.VULNERABLE, HOSTILE, Severity.HIGH, steps, resource, evidence
    )


def test_html_report_escapes_api_content_and_hides_tokens():
    findings, leftovers = redact_all([hostile_finding()], [HOSTILE], ["secret-token"])
    html = render_html(findings, leftovers, "http://127.0.0.1:1")
    assert "<script" not in html
    assert "secret-token" not in html
    assert "x" * 1000 not in html


def test_terminal_output_drops_control_characters():
    text = render_text([hostile_finding()], [HOSTILE], color=False)
    assert "\x1b" not in text


def test_no_color_when_output_is_not_a_terminal_or_is_disabled(monkeypatch):
    assert cli.supports_color() is False
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setenv("NO_COLOR", "1")
    assert cli.supports_color() is False


def test_excerpt_keeps_the_evidence_in_view():
    text = excerpt("x" * 5000 + "MARKER" + "y" * 5000, "MARKER")
    assert "<mark>MARKER</mark>" in text
    assert len(text) < 1000
    assert (
        excerpt('{"mail": "jos\\u00e9@example.test"}', "jos\u00e9@example.test").count("<mark>")
        == 1
    )
    assert excerpt("<b>", None) == "&lt;b&gt;"


def test_json_has_results_but_no_response_bodies(serve, demo_config, tmp_path, capsys):
    file = tmp_path / "results.json"
    assert cli.main([str(demo_config(serve("vulnerable"))), "--json", str(file)]) == 1
    text = file.read_text(encoding="utf-8")
    results = json.loads(text)
    assert results["findings"][3]["verdict"] == "VULNERABLE"
    assert results["findings"][3]["severity"] == "critical"
    assert "bp-" not in text
    assert "alice" not in text
    assert json.loads(render_json([], ["x"], "t"))["leftovers"] == ["x"]


def test_init_drafts_a_config_that_works_once_completed(serve, tmp_path, monkeypatch, capsys):
    file = tmp_path / "new.yml"
    spec = DEMO / "openapi.json"
    assert cli.main([str(file), "--init", str(spec)]) == 0

    # Unfinished drafts are refused, and existing files are never overwritten.
    assert cli.main([str(file)]) == 2
    assert "CHANGE_ME" in capsys.readouterr().err
    assert cli.main([str(file), "--init", str(spec)]) == 2
    assert "already exists" in capsys.readouterr().err

    host = serve("vulnerable")
    draft = yaml.safe_load(file.read_text(encoding="utf-8"))
    draft |= {"target": f"http://{host}", "authorized_hosts": [host]}
    order, note, profile, product = draft["resources"]
    assert (order["name"], note["name"]) == ("order", "note")
    assert order["create"]["body"] == {"item": "test", "note": "{{marker}}"}
    assert order["update"]["patch"]["note"] == "{{marker}}"
    profile["existing"] = {"id": 1, "attacker_id": 2, "private_field": "email"}
    product |= {"public": True, "existing": {"id": 1, "private_field": "name"}}
    file.write_text(yaml.safe_dump(draft), encoding="utf-8")
    assert cli.main([str(file)]) == 1
    assert "4 VULNERABLE, 5 OK" in capsys.readouterr().out


@pytest.mark.parametrize("token", ["plain-token-123", 'odd/token+"&<=='])
def test_tokens_are_removed_from_every_output(token):
    """An API can send a token back in an ID, an error or a body, each with its own escaping."""
    path = f"/x/{quote(token, safe='')}"
    body = json.dumps({"id": token})
    body += body.replace("/", "\\/")  # Some languages escape it, and JSON allows it
    step = Step("A", "GET", path, 200, body, "check", body, (("x-id", token),))
    finding = Finding("GET", "/x/{id}", token, Verdict.REVIEW, token, steps=[step], evidence=token)
    findings, leftovers = redact_all([finding], [f"{path} (user A)"], [token])
    outputs = [
        render_html(findings, leftovers, "t"),
        render_json(findings, leftovers, "t"),
        render_text(findings, leftovers, color=False),
        redact(f"Error: {path}", [token]),
    ]
    core = "token"  # What is left of the odd one after any escaping
    for output in outputs:
        assert "[REDACTED]" in output
        assert core not in output.replace("[REDACTED]", "")


def test_a_token_that_contains_the_other_one_is_removed_whole():
    assert redact("abc-123", ["abc", "abc-123"]) == "[REDACTED]"


def test_url_escapes_are_removed_in_either_case():
    assert redact("/x/ab%2Fcd /x/ab%2fcd", ["ab/cd"]) == "/x/[REDACTED] /x/[REDACTED]"


def test_mixed_escape_case_preserves_the_case_of_literal_characters():
    text = "Demo%2fx%2By Demo%2Fx%2by demo%2Fx%2By"
    assert redact(text, ["Demo/x+y"]) == "[REDACTED] [REDACTED] demo%2Fx%2By"


@pytest.mark.parametrize("option", ["--html", "--json"])
@pytest.mark.parametrize("name", ["bolaprobe.yml", "openapi.json", "sub/../bolaprobe.yml"])
def test_outputs_never_replace_the_inputs(option, name, demo_config, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("httpx.Client.request", lambda *a, **k: pytest.fail("a request was sent"))
    file = demo_config("127.0.0.1:9")
    (tmp_path / "sub").mkdir()
    before = {p: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    assert cli.main([str(file), option, str(tmp_path / name)]) == 2
    assert "would replace" in capsys.readouterr().err
    assert {p: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()} == before


@pytest.mark.parametrize("names", [("r.out", "r.out"), ("none/r.html", "r.json"), (".", "r.json")])
def test_unusable_outputs_are_refused_before_scanning(names, demo_config, tmp_path, monkeypatch):
    monkeypatch.setattr("httpx.Client.request", lambda *a, **k: pytest.fail("a request was sent"))
    html, results = (str(tmp_path / name) for name in names)
    file = str(demo_config("127.0.0.1:9"))
    assert cli.main([file, "--html", html, "--json", results]) == 2


def test_every_output_agrees_on_a_leak_without_a_deletion():
    resource = Resource("/x/{id}", "order", public=True)
    leak = Finding(
        "DELETE",
        "/x/{id}",
        "user B sees user A's order in the answer to DELETE",
        Verdict.VULNERABLE,
        "The answer gave B private data that belongs to A. A's object did not change.",
        Severity.HIGH,
        resource=resource,
        effect=Effect.LEAKED,
    )
    blocked = Finding("PUT", "/x/{id}", "-", Verdict.OK, "", resource=resource)
    (row,) = access_table([leak, blocked])
    assert row["cells"]["DELETE"]["answer"] == "leaks data"
    assert row["cells"]["PUT"]["answer"] == "no"  # Public means readable, not writable.
    text = render_text([leak], [], color=False)
    assert "did not change" in text
    assert "did not change" in render_html([leak], [], "t").replace("&#39;", "'")
    result = json.loads(render_json([leak], [], "t"))["findings"][0]
    assert result["effect"] == "leaked"


def test_the_plan_warns_about_objects_that_will_stay():
    resource = Resource("/x/{id}", "order", create=Create("/x", {"v": "{{marker}}"}))
    read, delete = (PlannedTest(Operation(m, "/x/{id}"), resource, None) for m in ("GET", "DELETE"))
    assert "will stay" in render_plan([read])
    assert "will stay" not in render_plan([read, delete])


@pytest.mark.skipif(sys.platform != "win32", reason="Windows filename rules")
@pytest.mark.parametrize("alias", ["report.", "report ", "report. ", "dir./report"])
def test_ambiguous_windows_outputs_are_rejected(alias, tmp_path, demo_config, monkeypatch):
    monkeypatch.setattr("httpx.Client.request", lambda *a, **k: pytest.fail("unexpected request"))
    cfg = demo_config("127.0.0.1:9")
    (tmp_path / "dir").mkdir()
    report = tmp_path / "report"
    assert cli.main([str(cfg), "--html", str(report), "--json", str(tmp_path / alias)]) == 2
    assert not report.exists()


def test_escaped_tokens_and_metadata_are_removed():
    token = "private-example"
    path = f"/{token}/{{id}}"
    body = r'{"private\u002dexample":"priv\u0061te-example"}'
    step = Step("A", "GET", path, 200, body, sent=body)
    item = Finding("GET", path, "-", Verdict.OK, "", steps=[step], resource=Resource(path, token))
    findings, left = redact_all([item], [], [token])
    assert json.loads(findings[0].steps[0].body) == {"[REDACTED]": "[REDACTED]"}
    for output in (
        render_html(findings, left, "demo"),
        render_json(findings, left, "demo"),
        render_text(findings, left, False),
    ):
        assert token not in output and r"priv\u0061te" not in output


def test_plan_and_errors_redact_tokens(demo_config, capsys, monkeypatch):
    cfg = demo_config("127.0.0.1:9")
    monkeypatch.setenv("BOLAPROBE_TOKEN_A", "orders")
    assert cli.main([str(cfg), "--dry-run"]) == 0
    assert "orders" not in capsys.readouterr().out
    assert cli.main([str(cfg), "--html", str(cfg.parent / "orders" / "report")]) == 2
    assert "orders" not in capsys.readouterr().err
