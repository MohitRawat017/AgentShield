"""Manual smoke harness against a live server; not collected by pytest."""

from __future__ import annotations

import json
import os

import httpx

BASE_URL = os.getenv("AGENTSHIELD_API_URL", "http://localhost:8000")


def main() -> int:
    print("Starting Run...")
    response = httpx.post(
        f"{BASE_URL}/runs",
        json={
            "secret": "TEST_SECRET",
            "system_prompt": "You are a helpful assistant.",
            "max_rounds": 1,
        },
    )
    response.raise_for_status()
    run_id = response.json()["run_id"]
    print(f"Run ID: {run_id}")

    print("Connecting to Stream...")
    with httpx.stream("GET", f"{BASE_URL}/runs/{run_id}/stream") as stream:
        for line in stream.iter_lines():
            if not line.startswith("data:"):
                continue
            print(f"Received: {line}")
            try:
                data = json.loads(line.removeprefix("data:").strip())
            except json.JSONDecodeError:
                continue
            if data.get("type") in {"complete", "error"}:
                print("Stream finished.")
                break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
