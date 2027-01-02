import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = { title: "Page not found" };

/**
 * Shown for unknown addresses inside the root layout, so the navigation
 * works and the skip link has a target.
 */
export default function NotFound() {
  return (
    <main id="main" tabIndex={-1}>
      <h1>Page not found</h1>
      <p className="intro">
        There is no page at this address. Check the address or use the
        navigation above.
      </p>
      <Link href="/" className="home-link" prefetch={false}>
        Go to the home page
      </Link>
    </main>
  );
}
