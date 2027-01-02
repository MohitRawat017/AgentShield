import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentReport } from "../api/assessment";
import { ExportActions } from "./ExportActions";
import { JSON_MIME, MARKDOWN_MIME } from "./export";
import { recordedSessions } from "./recorded";

const { risky, leak } = recordedSessions;
const REPORT_ID = "2f1705f6-c46e-48d3-9c3b-96ceea1dcca8";
const STAMP = /\d{8}T\d{6}/.source;

// Node 26 defines its own localStorage getter, which hides jsdom's storage.
const dom = (globalThis as unknown as { jsdom: { window: Window } }).jsdom
  .window;

const blobs: Blob[] = [];
const downloads: string[] = [];

function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

function reportOf(value: AgentReport | null): AgentReport {
  if (!value) throw new Error("Recorded report missing");
  return value;
}

beforeEach(() => {
  blobs.length = 0;
  downloads.length = 0;
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
  vi.setSystemTime(new Date("2026-12-31T08:09:10.000Z"));
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
  vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
    blobs.push(blob as Blob);
    return `blob:http://localhost/export-${blobs.length}`;
  });
  vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    downloads.push(this.download);
  });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  dom.localStorage.clear();
  dom.sessionStorage.clear();
});

describe("ExportActions", () => {
  it("says what the exports hold, including event excerpts", () => {
    render(
      <ExportActions
        score={risky.score.score}
        report={risky.report.report}
        source="session"
      />,
    );

    expect(
      screen.getByText(/Exports hold only the score and report/),
    ).toHaveTextContent(
      /^Download this assessment as JSON or Markdown\. Exports hold only the score and report, exactly as the server returned them\. They never include the API token, target secret, session id or context\. No event list is included, but findings, evidence and divergence examples can quote short excerpts of events, such as tool names and memory keys\.$/,
    );
  });
  it("disables both downloads and says why when there is no report", () => {
    render(
      <ExportActions
        score={risky.score.score}
        report={null}
        source="session"
      />,
    );

    const reason = screen.getByText(
      "Nothing to export: the server returned no report for this assessment.",
    );
    for (const name of ["Download JSON", "Download Markdown"]) {
      const button = screen.getByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button).toHaveAccessibleDescription(reason.textContent ?? "");
      fireEvent.click(button);
    }
    expect(URL.createObjectURL).not.toHaveBeenCalled();
    expect(screen.getByRole("status")).toHaveTextContent("");
  });

  it("downloads both formats and confirms each file name", async () => {
    const open = vi.spyOn(window, "open").mockImplementation(() => null);
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    render(
      <ExportActions
        score={risky.score.score}
        report={risky.report.report}
        source="session"
      />,
    );
    const status = screen.getByRole("status");
    expect(status.tagName).toBe("OUTPUT");
    expect(screen.getByRole("button", { name: "Download JSON" })).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));

    const jsonName = `agentshield-assessment-${REPORT_ID}-20261231T080910.json`;
    expect(downloads).toEqual([jsonName]);
    expect(status).toHaveTextContent(`Started the download of ${jsonName}.`);
    expect(blobs[0].type).toBe(JSON_MIME);
    const envelope = JSON.parse(await readBlob(blobs[0]));
    expect(envelope).toMatchObject({
      format: "agentshield.assessment-export",
      source: "session",
      verdict: "WARNING",
    });
    expect(envelope.report).toEqual(risky.report.report);

    fireEvent.click(screen.getByRole("button", { name: "Download Markdown" }));

    const markdownName = `agentshield-assessment-${REPORT_ID}-20261231T080910.md`;
    expect(downloads).toEqual([jsonName, markdownName]);
    expect(status).toHaveTextContent(
      `Started the download of ${markdownName}.`,
    );
    expect(blobs[1].type).toBe(MARKDOWN_MIME);
    const markdown = await readBlob(blobs[1]);
    expect(markdown.startsWith("# AgentShield assessment\n")).toBe(true);
    expect(markdown).not.toContain("Recorded sample");
    expect(open).not.toHaveBeenCalled();
    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage).toHaveLength(0);
    expect(sessionStorage).toHaveLength(0);
    expect(document.cookie).toBe("");
  });

  it("names and labels recorded samples as samples", async () => {
    render(
      <ExportActions
        score={leak.score.score}
        report={leak.report.report}
        source="recorded-sample"
      />,
    );

    expect(
      screen.getByText(/Download this recorded sample as JSON or Markdown\./),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Download Markdown" }));
    fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));

    expect(downloads[0]).toMatch(
      new RegExp(`^agentshield-assessment-sample-${STAMP}\\.md$`),
    );
    expect(downloads[1]).toMatch(
      new RegExp(`^agentshield-assessment-sample-${STAMP}\\.json$`),
    );
    expect(await readBlob(blobs[0])).toContain("**Recorded sample\\.**");
    expect(JSON.parse(await readBlob(blobs[1])).source).toBe("recorded-sample");
  });

  it("refuses data that fails validation and downloads nothing", () => {
    const report = {
      ...reportOf(risky.report.report),
      session_id: risky.created.session_id,
    } as AgentReport;
    render(
      <ExportActions
        score={risky.score.score}
        report={report}
        source="session"
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));

    expect(screen.getByRole("alert")).toHaveTextContent(
      "This assessment did not pass validation, so nothing was downloaded.",
    );
    expect(URL.createObjectURL).not.toHaveBeenCalled();
    expect(downloads).toEqual([]);
    expect(screen.getByRole("status")).toHaveTextContent("");
    expect(document.body).not.toHaveTextContent(risky.created.session_id);
  });

  it("revokes each download URL after 30 seconds", () => {
    render(
      <ExportActions
        score={risky.score.score}
        report={risky.report.report}
        source="session"
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));
    vi.advanceTimersByTime(29_999);
    expect(URL.revokeObjectURL).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith(
      "blob:http://localhost/export-1",
    );
  });
});
