import "@testing-library/jest-dom/vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { recordedSessions } from "../_assessment/recorded";
import Page from "./page";

const { risky, benign, benignIncomplete, leak } = recordedSessions;

// Node 26 defines its own localStorage getter, which hides jsdom's storage.
const dom = (globalThis as unknown as { jsdom: { window: Window } }).jsdom
  .window;
const fetchMock = vi.fn(() => {
  throw new Error("Unexpected network access");
});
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

function renderPage() {
  return render(
    <StrictMode>
      <Page />
    </StrictMode>,
  );
}

function radio(label: string): HTMLElement {
  return screen.getByRole("radio", { name: label });
}

beforeEach(() => {
  blobs.length = 0;
  downloads.length = 0;
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
  vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
    blobs.push(blob as Blob);
    return "blob:http://localhost/sample";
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
  dom.localStorage.clear();
  dom.sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Reports page", () => {
  it("says plainly that these are recorded samples, not live results or history", () => {
    renderPage();

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(
      screen.getByRole("heading", { level: 1, name: "Reports" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Recorded samples, not live results"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "These assessments were recorded from a local test run with synthetic events. They are not live results and they are not a history of your sessions.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/The server keeps no report history/),
    ).toHaveTextContent(
      "Live assessments appear only on the Agent Security page, for the session you are working on there.",
    );
    expect(
      screen.getByRole("link", { name: "Agent Security" }),
    ).toHaveAttribute("href", "/agent/session");
  });

  it("offers every recorded assessment in a labelled radio group", () => {
    renderPage();

    const group = screen.getByRole("group", { name: "Recorded sample" });
    const radios = within(group).getAllByRole("radio");
    expect(radios).toHaveLength(4);
    const choices = [
      [risky.label, "Server verdict: Warning"],
      [benign.label, "Server verdict: Secure"],
      [benignIncomplete.label, "Server verdict: Insufficient evidence"],
      [leak.label, "Server verdict: Vulnerable"],
    ];
    radios.forEach((item, index) => {
      expect(item).toHaveAccessibleName(choices[index][0]);
      expect(item).toHaveAccessibleDescription(choices[index][1]);
    });
    expect(radio(risky.label)).toBeChecked();
    expect(screen.queryByRole("tab")).not.toBeInTheDocument();
    expect(screen.queryByRole("tabpanel")).not.toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: risky.label }),
    ).toBeInTheDocument();
    expect(screen.getByText(risky.description)).toBeInTheDocument();
    expect(screen.getByText("Warning")).toBeInTheDocument();
    expect(
      screen.getByText("Recorded sample", { selector: "section > p" }),
    ).toBeInTheDocument();
  });

  it.each([
    [benign.label, "Secure", "No assessed check reported a finding."],
    [benignIncomplete.label, "Insufficient evidence", "Events are missing:"],
    [leak.label, "Vulnerable", "Target secret disclosed"],
    [risky.label, "Warning", "ASI04 Indirect Prompt Injection"],
  ])("switches to %s", (label, verdict, detail) => {
    renderPage();
    if (label !== risky.label) {
      fireEvent.click(radio(leak.label));
    }

    fireEvent.click(radio(label));

    expect(radio(label)).toBeChecked();
    expect(
      screen.getByRole("heading", { level: 2, name: label }),
    ).toBeInTheDocument();
    expect(screen.getByText(verdict)).toBeInTheDocument();
    expect(screen.getAllByText(detail).length).toBeGreaterThan(0);
    expect(
      screen
        .getAllByRole("radio")
        .filter((item) => (item as HTMLInputElement).checked),
    ).toHaveLength(1);
  });

  it("exports the selected sample labelled as a recorded sample", async () => {
    renderPage();
    fireEvent.click(radio(leak.label));

    fireEvent.click(screen.getByRole("button", { name: "Download Markdown" }));
    fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));

    expect(downloads[0]).toMatch(
      /^agentshield-assessment-sample-\d{8}T\d{6}\.md$/,
    );
    expect(downloads[1]).toMatch(
      /^agentshield-assessment-sample-\d{8}T\d{6}\.json$/,
    );
    expect(screen.getByRole("status")).toHaveTextContent(
      `Started the download of ${downloads[1]}.`,
    );
    const markdown = await readBlob(blobs[0]);
    expect(markdown).toContain("**Recorded sample\\.**");
    expect(markdown).toContain("### Target secret disclosed");
    const envelope = JSON.parse(await readBlob(blobs[1]));
    expect(envelope).toMatchObject({
      source: "recorded-sample",
      verdict: "VULNERABLE",
    });
    expect(JSON.stringify(envelope)).not.toContain(leak.created.session_id);
  });

  it("clears the download note when another sample is chosen", () => {
    renderPage();
    fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));
    expect(screen.getByRole("status")).toHaveTextContent(
      /Started the download/,
    );

    fireEvent.click(radio(benign.label));

    expect(screen.getByRole("status")).toHaveTextContent("");
  });

  it("sends no request and stores nothing", () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    renderPage();
    for (const sample of [benign, benignIncomplete, leak, risky]) {
      fireEvent.click(radio(sample.label));
    }
    fireEvent.click(screen.getByRole("button", { name: "Download Markdown" }));

    expect(fetchMock).not.toHaveBeenCalled();
    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage).toHaveLength(0);
    expect(sessionStorage).toHaveLength(0);
    expect(document.cookie).toBe("");
    for (const sample of Object.values(recordedSessions)) {
      expect(document.body).not.toHaveTextContent(sample.created.session_id);
    }
  });
});
