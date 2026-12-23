"""Command line entry point."""

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from bolaprobe import __version__
from bolaprobe.client import ProbeError, ScopedClient, ScopeError
from bolaprobe.config import Config, ConfigError, load_config
from bolaprobe.openapi import SpecError, parse_operations
from bolaprobe.report import (
    redact,
    redact_all,
    render_html,
    render_json,
    render_plan,
    render_text,
)
from bolaprobe.scanner import Finding, Scanner
from bolaprobe.starter import starter_config
from bolaprobe.verdict import Verdict

EXIT_CODES = """exit codes:
  0  every test that ran was OK
  1  at least one VULNERABLE result
  2  configuration or connection error
  3  nothing vulnerable, but some results need a person to look at them
"""


def exit_code(findings: Sequence[Finding]) -> int:
    verdicts = {finding.verdict for finding in findings}
    if Verdict.VULNERABLE in verdicts:
        return 1
    if Verdict.OK in verdicts and verdicts <= {Verdict.OK, Verdict.SKIPPED}:
        return 0
    return 3


def supports_color() -> bool:
    """Whether to use colors. Older Windows consoles print the codes unless asked not to."""
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return False
    if sys.platform != "win32":
        return True
    import ctypes
    import msvcrt
    from ctypes import wintypes

    enable_virtual_terminal = 0x0004
    kernel32 = ctypes.windll.kernel32
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(sys.stdout.fileno()))
    mode = wintypes.DWORD()
    if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    return bool(kernel32.SetConsoleMode(handle, mode.value | enable_virtual_terminal))


def read_spec(client: ScopedClient, location: str) -> str:
    if location.startswith(("http://", "https://")):
        return client.fetch(location)
    return read_spec_file(location)


def read_spec_file(location: str | Path) -> str:
    try:
        return Path(location).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"Cannot read the OpenAPI file {location}") from error


def write_starter(config: Path, spec: Path) -> int:
    text = read_spec_file(spec)
    try:
        location = os.path.relpath(spec, config.parent).replace(os.sep, "/")
    except ValueError:  # Another drive on Windows
        location = str(spec.resolve())
    draft = starter_config(text, location)
    try:
        with config.open("x", encoding="utf-8", newline="\n") as file:
            file.write(draft)
    except FileExistsError as error:
        raise ConfigError(f"{config} already exists and was not changed") from error
    print(f"Wrote {config}. Replace every CHANGE_ME and check the rest before scanning.")
    return 0


def same_file(one: Path, other: Path) -> bool:
    try:
        return one.samefile(other)
    except OSError:  # At least one does not exist yet.
        return os.path.normcase(one.resolve()) == os.path.normcase(other.resolve())


def check_outputs(args: argparse.Namespace, spec: str) -> None:
    """Refuse bad output files now, and not after a scan whose results would be lost."""
    outputs = [file for file in (args.html, args.json) if file]
    inputs = (
        [args.config] if spec.startswith(("http://", "https://")) else [args.config, Path(spec)]
    )
    for output in outputs:
        if sys.platform == "win32" and any(
            part != ".." and part.endswith((" ", ".")) for part in output.parts
        ):
            raise ConfigError(f"Ambiguous Windows output path: {output}")
        if any(same_file(output, file) for file in inputs):
            raise ConfigError(f"{output} would replace a file that the scan reads")
        if output.is_dir() or not output.resolve().parent.is_dir():
            raise ConfigError(f"Cannot write to {output}")
    if len(outputs) == 2 and same_file(*outputs):
        raise ConfigError("--html and --json need two different files")


def scan(config: Config, args: argparse.Namespace) -> int:
    secrets = [config.owner.token, config.attacker.token]
    check_outputs(args, config.openapi)
    with ScopedClient(config.target, config.authorized_hosts, args.confirm_host) as client:
        operations = parse_operations(read_spec(client, config.openapi))
        scanner = Scanner(client, config, operations)
        if args.dry_run:
            print(redact(render_plan(scanner.tests), secrets))
            return 0
        try:
            findings = scanner.run()
        except (KeyboardInterrupt, ProbeError) as error:
            print(redact(f"Error: {error or 'interrupted'}", secrets), file=sys.stderr)
            for item in scanner.leftovers:
                print(f"Test data that may be left: {redact(item, secrets)}", file=sys.stderr)
            return 2

    findings, leftovers = redact_all(findings, scanner.leftovers, secrets)
    target = redact(config.target, secrets)
    print(render_text(findings, leftovers, supports_color()))
    if args.html:
        args.html.write_text(render_html(findings, leftovers, target), encoding="utf-8")
        print(f"\nReport: {redact(str(args.html), secrets)} (review responses before sharing)")
    if args.json:
        text = render_json(findings, leftovers, target)
        args.json.write_text(text, encoding="utf-8")
        print(f"Results: {redact(str(args.json), secrets)}")
    return exit_code(findings)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bolaprobe",
        description="Check whether one API user can read, change or delete another user's data.",
        epilog=EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("config", type=Path, help="YAML configuration file")
    parser.add_argument("--html", type=Path, metavar="FILE", help="also write an HTML report")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also write the results as JSON")
    parser.add_argument(
        "--init", type=Path, metavar="OPENAPI", help="draft CONFIG from a local OpenAPI file"
    )
    parser.add_argument("--dry-run", action="store_true", help="show the plan and test nothing")
    parser.add_argument(
        "--confirm-host",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="confirm that you are authorized to test a host that is not this computer",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    secrets = []
    try:
        if args.init:
            return write_starter(args.config, args.init)
        config = load_config(args.config, os.environ)
        secrets = [config.owner.token, config.attacker.token]
        return scan(config, args)
    except (ConfigError, SpecError, ScopeError, ProbeError, OSError) as error:
        print(redact(f"Error: {error}", secrets), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
