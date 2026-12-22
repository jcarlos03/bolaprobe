import json

import pytest
import yaml
from conftest import DEMO, TOKENS

from bolaprobe import cli
from bolaprobe.client import Step
from bolaprobe.config import Resource
from bolaprobe.report import excerpt, render_html, render_json, render_text
from bolaprobe.scanner import Finding
from bolaprobe.verdict import Severity, Verdict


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
    html = render_html([hostile_finding()], [HOSTILE], "http://127.0.0.1:1", ["secret-token"])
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
