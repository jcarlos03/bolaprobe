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
from bolaprobe.report import render_html, render_plan, render_text
from bolaprobe.scanner import Finding, Scanner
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


def read_spec(client: ScopedClient, location: str) -> str:
    if location.startswith(("http://", "https://")):
        return client.fetch(location)
    try:
        return Path(location).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"Cannot read the OpenAPI file {location}") from error


def scan(config: Config, args: argparse.Namespace) -> int:
    with ScopedClient(config.target, config.authorized_hosts, args.confirm_host) as client:
        operations = parse_operations(read_spec(client, config.openapi))
        scanner = Scanner(client, config, operations)
        if args.dry_run:
            print(render_plan(scanner.tests))
            return 0
        try:
            findings = scanner.run()
        except (KeyboardInterrupt, ProbeError) as error:
            print(f"Error: {error or 'interrupted'}", file=sys.stderr)
            for item in scanner.leftovers:
                print(f"Test data that may be left: {item}", file=sys.stderr)
            return 2

    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print(render_text(findings, scanner.leftovers, color))
    if args.html:
        secrets = [config.owner.token, config.attacker.token]
        html = render_html(findings, scanner.leftovers, config.target, secrets)
        args.html.write_text(html, encoding="utf-8")
        print(f"\nReport: {args.html}")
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
    try:
        return scan(load_config(args.config, os.environ), args)
    except (ConfigError, SpecError, ScopeError, ProbeError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
