import pytest
from conftest import TOKENS

from bolaprobe import cli
from bolaprobe.client import Step
from bolaprobe.report import render_html, render_text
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


def hostile_finding():
    steps = [Step("B", "GET", "/x/1", 200, f"{HOSTILE} secret-token {'x' * 5000}")]
    path = "/x/{id}" + HOSTILE
    return Finding("GET", path, "-", Verdict.VULNERABLE, HOSTILE, Severity.HIGH, steps)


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
