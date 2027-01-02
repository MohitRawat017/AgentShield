"use client";

import type { MouseEvent } from "react";

/** The id every page gives its `<main>`, which also has `tabIndex={-1}`. */
const MAIN_ID = "main";

/**
 * "Skip to main content". Without JavaScript it is a plain link to #main.
 * With JavaScript a click (or Enter) only moves focus to main. A fragment
 * navigation would add a history entry without router state, which the
 * Next.js router ignores on Back, so Back would change the address but
 * leave the wrong page on screen.
 */
export function SkipLink() {
  function skip(event: MouseEvent<HTMLAnchorElement>) {
    event.preventDefault();
    // focus() also scrolls main into view.
    document.getElementById(MAIN_ID)?.focus();
  }

  return (
    <a href={`#${MAIN_ID}`} className="skip-link" onClick={skip}>
      Skip to main content
    </a>
  );
}
