import "@testing-library/jest-dom/vitest";
import {
  cleanup,
  createEvent,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import NotFound from "../not-found";
import { SkipLink } from "./SkipLink";

let start = "";

// jsdom follows a link in a timer, so give it time to navigate before
// checking that nothing happened.
function settle(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 10));
}

function skipLink(): HTMLElement {
  return screen.getByRole("link", { name: "Skip to main content" });
}

function Page() {
  return (
    <>
      <SkipLink />
      <nav aria-label="Primary">
        <a href="/reports">Reports</a>
      </nav>
      <main id="main" tabIndex={-1}>
        <button type="button">First control in main</button>
      </main>
    </>
  );
}

beforeEach(() => {
  start = window.location.href;
});

afterEach(async () => {
  cleanup();
  await settle();
  // Undo the control test's fragment without a queued traversal.
  window.history.replaceState(null, "", start);
});

describe("SkipLink", () => {
  it("is a plain link to #main without JavaScript", () => {
    expect(renderToStaticMarkup(<SkipLink />)).toBe(
      '<a href="#main" class="skip-link">Skip to main content</a>',
    );
  });

  it("control: a plain #main link adds a history entry here", async () => {
    render(<a href="#main">Plain</a>);
    const before = window.history.length;

    fireEvent.click(screen.getByRole("link", { name: "Plain" }));
    await settle();

    expect(window.history.length).toBe(before + 1);
    expect(window.location.hash).toBe("#main");
  });

  it("moves focus to main on click without adding a history entry", async () => {
    render(<Page />);
    const before = window.history.length;
    const link = skipLink();
    const click = createEvent.click(link);

    fireEvent(link, click);
    await settle();

    expect(click.defaultPrevented).toBe(true);
    expect(screen.getByRole("main")).toHaveFocus();
    expect(window.history.length).toBe(before);
    expect(window.location.href).toBe(start);
    expect(window.location.hash).toBe("");
  });

  it("moves focus to main from the keyboard without adding a history entry", async () => {
    const user = userEvent.setup();
    render(<Page />);
    const before = window.history.length;

    await user.tab();
    expect(skipLink()).toHaveFocus();
    await user.keyboard("{Enter}");
    await settle();

    expect(screen.getByRole("main")).toHaveFocus();
    expect(window.history.length).toBe(before);
    expect(window.location.href).toBe(start);
    // The next Tab goes into main, past the navigation.
    await user.tab();
    expect(
      screen.getByRole("button", { name: "First control in main" }),
    ).toHaveFocus();
  });

  it("does not navigate when the page has no main", async () => {
    render(<SkipLink />);
    const before = window.history.length;
    const link = skipLink();
    const click = createEvent.click(link);

    fireEvent(link, click);
    await settle();

    expect(click.defaultPrevented).toBe(true);
    expect(window.history.length).toBe(before);
    expect(window.location.href).toBe(start);
  });
});

describe("Not-found page", () => {
  it("gives the skip link a target, a heading and a link home", async () => {
    render(
      <>
        <SkipLink />
        <NotFound />
      </>,
    );

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(
      screen.getByRole("heading", { level: 1, name: "Page not found" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Go to the home page" }),
    ).toHaveAttribute("href", "/");

    fireEvent.click(skipLink());
    await settle();

    expect(main).toHaveFocus();
    expect(window.location.href).toBe(start);
  });
});
