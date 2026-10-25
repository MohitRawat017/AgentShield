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
        choices=["dashboard", "api", "test", "version"],
        help="Command to run; shows help when omitted",
    )

    parser.add_argument(
        "--host",
        default="0.0.0.0",  # noqa: S104 - CLI intentionally binds to all interfaces
        help="Host to bind to (default: 0.0.0.0)",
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
