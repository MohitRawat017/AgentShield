import type { Metadata } from "next";
import type { ReactNode } from "react";

// The page is a client component, so its title is set here.
export const metadata: Metadata = { title: "Recorded sample reports" };

export default function ReportsLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return children;
}
