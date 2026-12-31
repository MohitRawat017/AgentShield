// CORS of the live API, which the global setup starts with its default
// allowed origin, http://localhost:3000. Preflights and /health are not rate
// limited, so this file uses none of the request budget.
import { afterAll, describe, expect, it } from "vitest";
import {
  expectWithinBudget,
  liveApi,
  REQUEST_BUDGET,
  trackRequests,
} from "./helpers";

const { origin } = liveApi();
const traffic = trackRequests(origin);
afterAll(() => traffic.restore());

const FRONTEND = "http://localhost:3000";

function preflight(path: string, from: string, method = "POST") {
  return fetch(`${origin}${path}`, {
    method: "OPTIONS",
    headers: {
      Origin: from,
      "Access-Control-Request-Method": method,
      "Access-Control-Request-Headers": "authorization,content-type",
    },
  });
}

function listed(value: string | null): string[] {
  return (value ?? "").split(",").map((item) => item.trim().toLowerCase());
}

describe("CORS of the live API", () => {
  it.each([
    ["/runs", "POST"],
    ["/runs/123e4567-e89b-42d3-a456-426614174000/stream", "GET"],
    ["/api/v1/agent/session", "POST"],
    ["/api/v1/agent/session/abc", "DELETE"],
  ])("lets %s accept %s with Authorization and Content-Type from the frontend", async (path, method) => {
    const response = await preflight(path, FRONTEND, method);

    expect(response.status).toBe(200);
    expect(response.headers.get("access-control-allow-origin")).toBe(FRONTEND);
    expect(
      listed(response.headers.get("access-control-allow-methods")),
    ).toContain(method.toLowerCase());
    expect(
      listed(response.headers.get("access-control-allow-headers")),
    ).toEqual(expect.arrayContaining(["authorization", "content-type"]));
  });

  it("marks responses to the frontend origin as readable", async () => {
    const response = await fetch(`${origin}/health`, {
      headers: { Origin: FRONTEND },
    });

    expect(response.status).toBe(200);
    expect(response.headers.get("access-control-allow-origin")).toBe(FRONTEND);
  });

  it.each([
    "http://localhost:3001",
    "http://127.0.0.1:3000",
    "https://localhost:3000",
    "http://evil.example",
    "null",
  ])("does not allow %s", async (other) => {
    const response = await preflight("/api/v1/agent/session", other);

    expect(response.status).toBe(400);
    expect(await response.text()).toBe("Disallowed CORS origin");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
    const health = await fetch(`${origin}/health`, {
      headers: { Origin: other },
    });
    expect(health.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("stays within its request budget", () => {
    expect(traffic.sent.length).toBeGreaterThan(0);
    expectWithinBudget(traffic, REQUEST_BUDGET.cors);
  });
});
