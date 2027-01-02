import type { Metadata } from "next";
import type { ReactNode } from "react";
import { SiteNav } from "./_shell/SiteNav";
import { SkipLink } from "./_shell/SkipLink";
import "./globals.css";

// Each route sets its own title, so the route announcer reads a new title
// on every navigation. The home page uses the default.
export const metadata: Metadata = {
  title: { default: "AgentShield", template: "%s | AgentShield" },
  description:
    "Run LLM Arena and Agent Security tests against your AgentShield API, review recorded sample assessments and check the API status.",
};

const systemFontStack =
  'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

export default function RootLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en">
      <body style={{ fontFamily: systemFontStack }}>
        <SkipLink />
        <SiteNav />
        {children}
      </body>
    </html>
  );
}
