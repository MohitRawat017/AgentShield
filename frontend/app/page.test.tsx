import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import Page from "./page";

const modes = ["LLM Arena", "Agent Security"] as const;

type User = ReturnType<typeof userEvent.setup>;

afterEach(() => {
  cleanup();
});

function button(name: string): HTMLElement {
  return screen.getByRole("button", { name });
}

function previewHeading(name: string): HTMLElement | null {
  return screen.queryByRole("heading", { level: 2, name });
}

function expectNoPreview(): void {
  for (const mode of modes) {
    expect(previewHeading(mode)).not.toBeInTheDocument();
  }
}

function expectOnlyPreview(selected: (typeof modes)[number]): void {
  for (const mode of modes) {
    if (mode === selected) {
      expect(previewHeading(mode)).toBeInTheDocument();
    } else {
      expect(previewHeading(mode)).not.toBeInTheDocument();
    }
  }
}

async function tabTo(user: User, target: HTMLElement): Promise<void> {
  for (
    let step = 0;
    step < 20 && document.activeElement !== target;
    step += 1
  ) {
    await user.tab();
  }
  expect(target).toHaveFocus();
}

describe("Page", () => {
  it("shows the mode selector with no preview open", () => {
    render(<Page />);

    expect(
      screen.getByRole("heading", { level: 1, name: "Choose a testing mode" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Offline preview")).toBeInTheDocument();
    for (const mode of modes) {
      expect(button(mode).tagName).toBe("BUTTON");
    }
    expectNoPreview();
  });

  it("links to both live modes", () => {
    render(<Page />);

    expect(
      screen.getByRole("link", { name: "Open live LLM Arena" }),
    ).toHaveAttribute("href", "/llm/arena");
    expect(
      screen.getByRole("link", { name: "Open live Agent Security" }),
    ).toHaveAttribute("href", "/agent/session");
  });

  it("is the skip-link target and leaves the brand bar to the layout", () => {
    const { container } = render(<Page />);

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(container.firstElementChild).toBe(main);
    expect(main).toContainElement(screen.getByText("Offline preview"));
    expect(container.querySelector("header")).toBeNull();
    expect(screen.queryByText("AgentShield")).not.toBeInTheDocument();
  });

  it.each(modes)("opens and closes the %s preview by click", async (mode) => {
    const user = userEvent.setup();
    render(<Page />);

    await user.click(button(mode));
    expectOnlyPreview(mode);

    await user.click(button("Close preview"));
    expectNoPreview();
  });

  it.each(
    modes,
  )("opens and closes the %s preview by keyboard", async (mode) => {
    const user = userEvent.setup();
    render(<Page />);

    for (const key of ["{Enter}", " "]) {
      await tabTo(user, button(mode));
      await user.keyboard(key);
      expectOnlyPreview(mode);

      await tabTo(user, button("Close preview"));
      await user.keyboard(key);
      expectNoPreview();
    }
  });
});
