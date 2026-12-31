import type { NextConfig } from "next";
import { PHASE_PRODUCTION_BUILD } from "next/constants";
import { originSchema } from "./app/api/client";

// originSchema accepts some hosts that a policy source cannot express. Browsers
// ignore an IPv6 literal, which would block the API, and `*`, `;` or `,` would
// widen or corrupt the policy.
// The host follows the CSP host-source grammar: labels of letters, digits and
// hyphens separated by single dots, with an optional trailing dot.
const policySource = /^https?:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?(?::\d+)?$/;

// Next inlines the same variable into the client bundle, so the policy and the
// app name the same API.
function apiOrigin(): string {
  const parsed = originSchema.safeParse(
    process.env.NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN ?? "http://localhost:8000",
  );
  if (!parsed.success || !policySource.test(parsed.data)) {
    throw new Error(
      "NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN must be an HTTPS origin, or an HTTP origin on a loopback host, with no path. The host may contain only letters, digits, dots and hyphens: use localhost or 127.0.0.1, not [::1].",
    );
  }
  return parsed.data;
}

// There is no script-src or style-src: Next emits inline scripts and styles,
// and restricting them needs per-request nonces.
function securityHeaders() {
  const policy = [
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "form-action 'self'",
    `connect-src 'self' ${apiOrigin()}`,
  ].join("; ");
  return [
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "no-referrer" },
    { key: "X-Frame-Options", value: "DENY" },
    {
      key: "Permissions-Policy",
      value: "camera=(), microphone=(), geolocation=()",
    },
    { key: "Content-Security-Policy", value: policy },
  ];
}

export default function nextConfig(phase: string): NextConfig {
  const config: NextConfig = { output: "standalone", poweredByHeader: false };
  // The build writes headers into the routes manifest, which the production
  // server reads. The development server gets none.
  if (phase !== PHASE_PRODUCTION_BUILD) return config;
  const headers = securityHeaders();
  return { ...config, headers: async () => [{ source: "/:path*", headers }] };
}
