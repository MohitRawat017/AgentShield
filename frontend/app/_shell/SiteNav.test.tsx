import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { usePathname } from "next/navigation";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SessionLayout, {
  metadata as sessionMetadata,
} from "../agent/session/layout";
import DashboardLayout, {
  metadata as dashboardMetadata,
} from "../dashboard/layout";
import RootLayout, { metadata as rootMetadata } from "../layout";
import ArenaLayout, { metadata as arenaMetadata } from "../llm/arena/layout";
import { metadata as notFoundMetadata } from "../not-found";
import ReportsLayout, { metadata as reportsMetadata } from "../reports/layout";
import { metadata as settingsMetadata } from "../settings/page";
import { primaryLinks, SiteNav } from "./SiteNav";
import { SkipLink } from "./SkipLink";

vi.mock("next/navigation", () => ({ usePathname: vi.fn() }));

const pathname = vi.mocked(usePathname);

const expected = [
  ["LLM Arena", "/llm/arena"],
  ["Agent Security", "/agent/session"],
  ["Reports", "/reports"],
  ["Dashboard", "/dashboard"],
  ["Settings", "/settings"],
] as const;

// Without an app router, next/link leaves the click to the browser. Stop
// jsdom from trying to navigate after the handlers ran.
function stopNavigation(event: MouseEvent): void {
  event.preventDefault();
}

function menuButton(): HTMLElement {
  return screen.getByRole("button", { name: "Menu" });
}

function menuList(): HTMLElement {
  const id = menuButton().getAttribute("aria-controls");
  const list = id ? document.getElementById(id) : null;
  if (!list) throw new Error("Menu list missing");
  return list;
}

function expectOpen(open: boolean): void {
  expect(menuButton()).toHaveAttribute("aria-expanded", String(open));
  expect(menuList()).toHaveAttribute("data-open", String(open));
}

beforeEach(() => {
  pathname.mockReturnValue("/reports");
  document.addEventListener("click", stopNavigation);
});

afterEach(() => {
  cleanup();
  document.removeEventListener("click", stopNavigation);
  vi.restoreAllMocks();
});

describe("SiteNav", () => {
  it("links the brand home and lists the primary pages in order", () => {
    render(<SiteNav />);

    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(nav.closest("header")).not.toBeNull();
    expect(screen.getByRole("link", { name: "AgentShield" })).toHaveAttribute(
      "href",
      "/",
    );
    const links = screen.getAllByRole("listitem").map((item) => {
      const link = item.querySelector("a");
      return [link?.textContent, link?.getAttribute("href")];
    });
    expect(links).toEqual(expected);
    expect(primaryLinks.map(({ label, href }) => [label, href])).toEqual(
      expected,
    );
  });

  it.each(expected)("marks %s as the current page", (label, href) => {
    pathname.mockReturnValue(href);
    render(<SiteNav />);

    const current = screen
      .getAllByRole("link")
      .filter((link) => link.getAttribute("aria-current") === "page");
    expect(current).toEqual([screen.getByRole("link", { name: label })]);
  });

  it("marks the brand link as current on the home page", () => {
    pathname.mockReturnValue("/");
    render(<SiteNav />);

    expect(screen.getByRole("link", { name: "AgentShield" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    for (const [label] of expected) {
      expect(screen.getByRole("link", { name: label })).not.toHaveAttribute(
        "aria-current",
      );
    }
  });

  it("toggles the menu list it controls", async () => {
    const user = userEvent.setup();
    render(<SiteNav />);

    expect(menuList().tagName).toBe("UL");
    expectOpen(false);
    await user.click(menuButton());
    expectOpen(true);
    await user.click(menuButton());
    expectOpen(false);
  });

  it("closes on Escape from a link and returns focus to the button", async () => {
    const user = userEvent.setup();
    render(<SiteNav />);
    await user.click(menuButton());

    await user.tab();
    expect(screen.getByRole("link", { name: "LLM Arena" })).toHaveFocus();
    await user.tab();
    expect(screen.getByRole("link", { name: "Agent Security" })).toHaveFocus();
    await user.keyboard("{Escape}");

    expectOpen(false);
    expect(menuButton()).toHaveFocus();
  });

  it("closes on Escape from the button", async () => {
    const user = userEvent.setup();
    render(<SiteNav />);
    await user.click(menuButton());
    expect(menuButton()).toHaveFocus();

    await user.keyboard("{Escape}");

    expectOpen(false);
    expect(menuButton()).toHaveFocus();
  });

  it("closes when a link is followed", async () => {
    const user = userEvent.setup();
    render(<SiteNav />);
    await user.click(menuButton());

    await user.click(screen.getByRole("link", { name: "Dashboard" }));

    expectOpen(false);
  });

  it("closes when the page changes by other means", async () => {
    const user = userEvent.setup();
    const view = render(<SiteNav />);
    await user.click(menuButton());
    expectOpen(true);

    pathname.mockReturnValue("/dashboard");
    view.rerender(<SiteNav />);

    expectOpen(false);
    expect(screen.getByRole("link", { name: "Dashboard" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });

  it("stays closed after leaving by a page link and coming back", async () => {
    const user = userEvent.setup();
    pathname.mockReturnValue("/dashboard");
    const shell = () => (
      <>
        <SiteNav />
        <main>
          <a href="/llm/arena">Open LLM Arena</a>
        </main>
      </>
    );
    const view = render(shell());
    await user.click(menuButton());
    expectOpen(true);

    // A link in the page, not in the menu, leads to another route.
    await user.click(screen.getByRole("link", { name: "Open LLM Arena" }));
    pathname.mockReturnValue("/llm/arena");
    view.rerender(shell());
    expectOpen(false);

    // Back returns to the page the menu was opened on.
    pathname.mockReturnValue("/dashboard");
    view.rerender(shell());
    expectOpen(false);
    expect(screen.getByRole("link", { name: "Dashboard" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });

  it("stays closed after leaving by the brand link and coming back", async () => {
    const user = userEvent.setup();
    pathname.mockReturnValue("/settings");
    const view = render(<SiteNav />);
    await user.click(menuButton());

    await user.click(screen.getByRole("link", { name: "AgentShield" }));
    pathname.mockReturnValue("/");
    view.rerender(<SiteNav />);
    expectOpen(false);

    pathname.mockReturnValue("/settings");
    view.rerender(<SiteNav />);
    expectOpen(false);
  });

  it("closes when the brand link is followed on the home page", async () => {
    const user = userEvent.setup();
    pathname.mockReturnValue("/");
    render(<SiteNav />);
    await user.click(menuButton());
    expectOpen(true);

    await user.click(screen.getByRole("link", { name: "AgentShield" }));

    expectOpen(false);
  });

  it("ignores Escape while the menu is closed", () => {
    render(<SiteNav />);
    const link = screen.getByRole("link", { name: "Settings" });
    link.focus();

    fireEvent.keyDown(link, { key: "Escape" });

    expectOpen(false);
    expect(link).toHaveFocus();
  });
});

describe("RootLayout", () => {
  it("puts the skip link first, then the navigation, then the page", () => {
    const html = renderToStaticMarkup(
      <RootLayout>
        <main id="main" tabIndex={-1}>
          Page content
        </main>
      </RootLayout>,
    );
    const page = new DOMParser().parseFromString(html, "text/html");
    const children = Array.from(page.body.children);

    expect(page.documentElement.lang).toBe("en");
    expect(children.map((child) => child.tagName)).toEqual([
      "A",
      "HEADER",
      "MAIN",
    ]);
    const [skip, header, main] = children;
    expect(skip.textContent).toBe("Skip to main content");
    expect(skip.getAttribute("href")).toBe("#main");
    expect(skip.getAttribute("class")).toBe("skip-link");
    expect(header.querySelector('nav[aria-label="Primary"]')).not.toBeNull();
    expect(main.id).toBe("main");
    expect(main.getAttribute("tabindex")).toBe("-1");
  });

  it("uses the client skip link, whose markup matches a plain anchor", () => {
    const html = RootLayout({ children: <main id="main" tabIndex={-1} /> });
    const [skip, nav] = html.props.children.props.children;

    expect(skip.type).toBe(SkipLink);
    expect(nav.type).toBe(SiteNav);
  });
});

describe("Document titles", () => {
  const routes = [
    ["/llm/arena", arenaMetadata, "LLM Arena"],
    ["/agent/session", sessionMetadata, "Agent Security"],
    ["/reports", reportsMetadata, "Recorded sample reports"],
    ["/dashboard", dashboardMetadata, "Dashboard"],
    ["/settings", settingsMetadata, "Settings"],
    ["an unknown address", notFoundMetadata, "Page not found"],
  ] as const;

  it("defaults to AgentShield and appends it to every route title", () => {
    expect(rootMetadata.title).toEqual({
      default: "AgentShield",
      template: "%s | AgentShield",
    });
  });

  it.each(routes)("sets the title of %s", (_route, metadata, title) => {
    expect(metadata.title).toBe(title);
  });

  it("gives every primary page its own title", () => {
    const titles = new Map<string, string>(
      routes.map(([route, , title]) => [route, title]),
    );
    const linked = primaryLinks.map(({ href }) => titles.get(href));

    expect(linked).not.toContain(undefined);
    expect(new Set([...linked, "AgentShield"]).size).toBe(
      primaryLinks.length + 1,
    );
  });

  it.each([
    ["LLM Arena", ArenaLayout],
    ["Agent Security", SessionLayout],
    ["Reports", ReportsLayout],
    ["Dashboard", DashboardLayout],
  ])("renders the %s page unchanged in its layout", (_name, Layout) => {
    expect(
      renderToStaticMarkup(
        <Layout>
          <main id="main">Page</main>
        </Layout>,
      ),
    ).toBe('<main id="main">Page</main>');
  });
});
