"use client";

import {
  Bot,
  FileText,
  LayoutDashboard,
  Menu,
  Settings,
  Swords,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { type KeyboardEvent, useId, useRef, useState } from "react";
import styles from "./nav.module.css";

export const primaryLinks = [
  { href: "/llm/arena", label: "LLM Arena", Icon: Swords },
  { href: "/agent/session", label: "Agent Security", Icon: Bot },
  { href: "/reports", label: "Reports", Icon: FileText },
  { href: "/dashboard", label: "Dashboard", Icon: LayoutDashboard },
  { href: "/settings", label: "Settings", Icon: Settings },
] as const;

function Logo() {
  return (
    <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">
      <path
        d="M12 2 21 5.5v6c0 5-3.800 8.700-9 10.500-5.200-1.800-9-5.500-9-10.500v-6Z"
        fill="#111"
      />
      <path
        d="m7.500 15 4.500-8 4.500 8M9.500 12.500h5"
        fill="none"
        stroke="#fff"
        strokeWidth="1.600"
      />
    </svg>
  );
}

/**
 * Site navigation. Below 680 px the links sit behind a Menu button; Escape
 * closes the menu and returns focus to the button, and following a link or
 * navigating elsewhere closes it. The links do not prefetch: prefetching
 * from every page preloaded the other routes' styles, which Chromium then
 * reported as unused preloads.
 */
export function SiteNav() {
  const pathname = usePathname() ?? "";
  const listId = useId();
  const toggle = useRef<HTMLButtonElement>(null);
  // The nav stays mounted across navigations. Any new path closes the menu
  // during render, so it is also closed when Back or Forward returns to the
  // page it was opened on.
  const [menu, setMenu] = useState({ path: pathname, open: false });
  if (menu.path !== pathname) {
    setMenu({ path: pathname, open: false });
  }
  const open = menu.path === pathname && menu.open;

  function setOpen(next: boolean) {
    setMenu({ path: pathname, open: next });
  }

  function closeOnEscape(event: KeyboardEvent<HTMLElement>) {
    if (event.key !== "Escape" || !open) return;
    setOpen(false);
    toggle.current?.focus();
  }

  return (
    <header className={styles.bar}>
      <nav aria-label="Primary" className={styles.nav}>
        <Link
          href="/"
          className={styles.brand}
          aria-current={pathname === "/" ? "page" : undefined}
          onClick={() => setOpen(false)}
          prefetch={false}
        >
          <Logo />
          AgentShield
        </Link>
        <button
          ref={toggle}
          type="button"
          className={styles.toggle}
          aria-expanded={open}
          aria-controls={listId}
          onClick={() => setOpen(!open)}
          onKeyDown={closeOnEscape}
        >
          {open ? (
            <X aria-hidden="true" size={18} />
          ) : (
            <Menu aria-hidden="true" size={18} />
          )}
          Menu
        </button>
        <ul
          id={listId}
          className={styles.list}
          data-open={open ? "true" : "false"}
        >
          {primaryLinks.map(({ href, label, Icon }) => (
            <li key={href} className={styles.item}>
              <Link
                href={href}
                className={styles.link}
                aria-current={pathname === href ? "page" : undefined}
                onClick={() => setOpen(false)}
                onKeyDown={closeOnEscape}
                prefetch={false}
              >
                <Icon aria-hidden="true" size={16} />
                {label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
    </header>
  );
}
