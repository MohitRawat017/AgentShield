"""AgentShield CLI entry point.

Provides command-line interface for the AgentShield LLM security testing platform.
"""

import argparse
import sys

from rich.console import Console

console = Console()


def _report_unavailable(feature: str) -> None:
    """Explain that a feature pending migration cannot run yet."""
    console.print(
        f"The {feature} has not been migrated yet and is unavailable.",
        style="yellow",
    )
    console.print("Run 'agentshield --help' for the available commands.")


def _demo() -> int:
    """Run fixed local examples through the same helpers used by the application."""
    from uuid import uuid4

    from agentshield.core.security import (
        RATE_LIMIT_REQUESTS,
        check_rate_limit,
        sanitize_output,
        validate_input,
    )

    console.print("AgentShield • offline security checks", style="bold")
    try:
        validate_input("   ")
    except ValueError:
        console.print("Input validation     Rejected an empty message")
    else:
        console.print("Input validation failed", style="red")
        return 1

    sample = '<p>Summary: <strong>ready</strong> <img src="preview.png"></p>'
    cleaned = sanitize_output(sample)
    console.print("Original HTML       ", sample, markup=False)
    console.print("Sanitized HTML      ", cleaned, markup=False)
    if "<img" in cleaned or "<strong>ready</strong>" not in cleaned:
        return 1

    client = f"offline-demo-{uuid4()}"
    accepted = all(check_rate_limit(client) for _ in range(RATE_LIMIT_REQUESTS))
    if not accepted or check_rate_limit(client):
        console.print("Rate limit check failed", style="red")
        return 1
    console.print(
        f"Rate limit           Allowed {RATE_LIMIT_REQUESTS} requests, then blocked the next"
    )
    return 0


def main() -> int:
    """Run the CLI and exit cleanly when the user presses Ctrl+C."""
    try:
        return _run()
    except KeyboardInterrupt:
        console.print("\nInterrupted.", style="yellow")
        return 130


def _run() -> int:
    """Run the AgentShield command-line interface."""
    parser = argparse.ArgumentParser(
        prog="agentshield",
        description="AgentShield - LLM adversarial security assessment platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  agentshield demo               Try local security checks without credentials
  agentshield test               Run the test suite
  agentshield version            Show version information
  agentshield dashboard          Dashboard (not yet migrated)
  agentshield api                Start the FastAPI server (default port 8000)

For more information, see the project README.
        """,
    )

    parser.add_argument(
        "command",
        nargs="?",
        choices=["demo", "dashboard", "api", "test", "version"],
        help="Command to run; shows help when omitted",
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to (default: 127.0.0.1)",
    )

    parser.add_argument(
        "--port",
        type=int,
        default=8501,
        help="Port to bind to (default: 8501 for dashboard, 8000 for API)",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output",
    )

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return 1

    if args.command == "demo":
        return _demo()

    if args.command == "version":
        try:
            from importlib.metadata import version

            ver = version("agentshield")
        except Exception:
            ver = "0.1.0"
        console.print(f"AgentShield v{ver}")
        return 0

    if args.command == "dashboard":
        _report_unavailable("dashboard")
        return 1

    if args.command == "api":
        import uvicorn

        port = args.port if args.port != 8501 else 8000
        if args.verbose:
            console.print(f"Starting API server on {args.host}:{port}")
        uvicorn.run(
            "agentshield.api.main:app",
            host=args.host,
            port=port,
            reload=args.verbose,
        )
        return 0

    if args.command == "test":
        import subprocess

        cmd = [sys.executable, "-m", "pytest", "tests/", "-v"]
        if args.verbose:
            console.print(f"Running tests: {' '.join(cmd)}")
        return subprocess.call(cmd)  # noqa: S603 - trusted cmd from hardcoded values

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
