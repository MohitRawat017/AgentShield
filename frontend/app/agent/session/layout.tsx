import type { Metadata } from "next";
import type { ReactNode } from "react";

// The page is a client component, so its title is set here.
export const metadata: Metadata = { title: "Agent Security" };

export default function SessionLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return children;
}
