import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "AgentShield | Testing Walkthroughs and Live LLM Arena",
  description:
    "Explore local walkthroughs of the two AgentShield testing modes, or open the live LLM Arena.",
};

const systemFontStack =
  'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

export default function RootLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en">
      <body style={{ fontFamily: systemFontStack }}>{children}</body>
    </html>
  );
}
