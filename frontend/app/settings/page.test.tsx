import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Page from "./page";

// Node 26 defines its own localStorage getter, which hides jsdom's storage.
const dom = (globalThis as unknown as { jsdom: { window: Window } }).jsdom
  .window;
const fetchMock = vi.fn(() => {
  throw new Error("Unexpected network access");
});

async function pageWithOrigin(value: string) {
  vi.stubEnv("NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN", value);
  vi.resetModules();
  const { default: Configured } = await import("./page");
  return render(<Configured />);
}

beforeEach(() => {
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
});

afterEach(() => {
  cleanup();
  dom.localStorage.clear();
  dom.sessionStorage.clear();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.resetModules();
});

describe("Settings page", () => {
  it("states the connection and privacy facts", () => {
    render(<Page />);

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(
      screen.getByRole("heading", { level: 1, name: "Settings" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "Connection and privacy" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "This page is read-only. It has no inputs and stores nothing. It describes where the frontend sends requests and what it keeps.",
      ),
    ).toBeInTheDocument();
    const label = screen.getByText("API destination", { selector: "dt" });
    expect(label.nextElementSibling?.tagName).toBe("DD");
    expect(label.nextElementSibling).toHaveTextContent(
      /^http:\/\/localhost:8000$/,
    );
    for (const text of [
      "The destination comes from NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN when the frontend is built, and defaults to http://localhost:8000. Changing it needs a new build. A production build also writes it into the Content-Security-Policy and stops with an error when the policy cannot name it, such as an IPv6 address like [::1].",
      "The API must allow this frontend's origin (the scheme, host and port in your address bar) in AGENTSHIELD_CORS_ORIGINS, or the browser blocks the API's responses. When that variable is unset or empty, the API reads RED_COUNCIL_CORS_ORIGINS instead. When both are unset, it allows a few local development origins, including http://localhost:3000.",
      "API tokens and test secrets are entered on the LLM Arena and Agent Security pages. They stay in that page's memory, are cleared when you reload or leave the page, and are sent only to the API destination above.",
      "The frontend saves no settings: no cookies, local storage or session storage. The server has no settings endpoint, so there is nothing to change here.",
    ]) {
      expect(
        screen.getByText((_content, element) =>
          element?.tagName === "DD"
            ? element.textContent?.replace(/\s+/g, " ").trim() === text
            : false,
        ),
      ).toBeInTheDocument();
    }
  });

  it("has no inputs or controls", () => {
    const { container } = render(<Page />);

    expect(
      container.querySelectorAll("input, textarea, select, button, form"),
    ).toHaveLength(0);
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("sends nothing and stores nothing", () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    render(<Page />);

    expect(fetchMock).not.toHaveBeenCalled();
    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage).toHaveLength(0);
    expect(sessionStorage).toHaveLength(0);
    expect(document.cookie).toBe("");
  });

  it("shows a configured origin in its normalized form", async () => {
    await pageWithOrigin("https://api.example.test/");

    expect(screen.getByText("https://api.example.test")).toBeInTheDocument();
  });

  it.each([
    "http://api.example.test",
    "https://user:hunter2@api.example.test",
    "https://api.example.test/path?token=hunter2",
  ])("explains an invalid origin without showing it (%s)", async (value) => {
    await pageWithOrigin(value);

    expect(
      screen.getByText(/The configured API origin is invalid/),
    ).toHaveTextContent(
      "The configured API origin is invalid, so the LLM Arena, Agent Security and the API status check are disabled. It must be an HTTPS origin, or HTTP on localhost or 127.x.x.x, with no path, query, fragment or credentials.",
    );
    expect(document.body).not.toHaveTextContent("api.example.test");
    expect(document.body).not.toHaveTextContent("hunter2");
  });
});
