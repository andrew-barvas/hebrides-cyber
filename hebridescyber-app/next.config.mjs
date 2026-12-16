import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { withSentryConfig } from "@sentry/nextjs/config";

const __dirname = dirname(fileURLToPath(import.meta.url));

// Same header set as staticwebapp.config.json's globalHeaders, duplicated
// here deliberately. Azure SWA's globalHeaders only decorate responses
// served directly from its static-file/CDN layer — confirmed by curling
// production and finding CSP/X-Frame-Options/etc entirely absent (even on
// a 404) while HSTS came through from Azure's own platform-level
// enforcement. Every route in this app (App Router pages, the pages/api
// Stripe webhook) runs through the managed Next.js server (Oryx Functions)
// in SWA's "hybrid" mode, which bypasses that header layer. Next's own
// headers() runs inside the server response path itself, so it's the one
// mechanism that reliably applies here. Keep both files in sync if the
// policy changes — staticwebapp.config.json still matters for any file
// served as a pure static asset without hitting the Next server.
const SECURITY_HEADERS = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains; preload" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  // Content-Security-Policy is deliberately NOT here: pages get a per-request
  // nonce policy from src/proxy.ts (src/lib/csp.ts), which is what lets
  // script-src drop 'unsafe-inline'. API routes get API_CSP below.
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
  // require-corp is the strict setting our own headers.ts check wants —
  // every cross-origin subresource must opt in via its own
  // Cross-Origin-Resource-Policy header (or be loaded with `crossorigin`
  // under real CORS) or the browser blocks it outright. Re-check after
  // deploy: Google Analytics/Tag Manager's scripts and Stripe's checkout/js
  // iframes (both already CSP-allowlisted above) are the two genuinely
  // cross-origin things this app loads today and are the ones actually at
  // risk of silently breaking under this — both are commonly reported as
  // COEP-safe by their own vendors, but "commonly" isn't "verified against
  // this app," so confirm with a real browser load, not just curl -I.
  { key: "Cross-Origin-Embedder-Policy", value: "require-corp" },
];

// API responses are JSON/redirects, never documents: nothing may load or frame.
const API_CSP = "default-src 'none'; frame-ancestors 'none'";

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Drops the X-Powered-By: Next.js response header — free information
  // disclosure otherwise (flagged by our own scanner's headers.ts check).
  poweredByHeader: false,
  // Pins Turbopack's project root to this folder explicitly. Without this,
  // Turbopack (the Next.js 16 default bundler) walks up looking for a
  // workspace root and can land on a parent directory that happens to
  // contain another lockfile (e.g. a bun.lock in a home directory) —
  // harmless but noisy, and worth pinning down rather than relying on
  // inference once there's more than one JS project on the machine.
  turbopack: {
    root: __dirname,
  },
  async headers() {
    return [
      { source: "/:path*", headers: SECURITY_HEADERS },
      { source: "/api/:path*", headers: [{ key: "Content-Security-Policy", value: API_CSP }] },
      // Both badges are meant to be embedded on customers' own sites: the score
      // badge (src/pages/api/badge) and the security-profile badge
      // (src/pages/api/profile-badge). Under the catch-all's same-origin value,
      // browsers refused to load the score badge on any other site. Listed
      // after the catch-all so this value wins for these paths; everything
      // else stays same-origin.
      { source: "/api/badge/:path*", headers: [{ key: "Cross-Origin-Resource-Policy", value: "cross-origin" }] },
      { source: "/api/profile-badge/:path*", headers: [{ key: "Cross-Origin-Resource-Policy", value: "cross-origin" }] },
    ];
  },
  // `standalone` packs only the files the server really uses, instead of the
  // whole production node_modules. Both deploys set NEXT_OUTPUT_MODE=standalone:
  // Azure Static Web Apps (deploy.yml), which refuses a site over 250 MB, and
  // the container build (Dockerfile). `npm run build` then runs
  // src/scripts/finish-standalone.mjs to copy the static assets in. Off for
  // local builds, so `next start` keeps working.
  output: process.env.NEXT_OUTPUT_MODE === "standalone" ? "standalone" : undefined,
  // Playwright reads this file by a path Next's tracing can't see. Without it
  // every route that imports Playwright fails to load in the standalone package.
  outputFileTracingIncludes: { "/**": ["./node_modules/playwright-core/browsers.json"] },
};

// E-03 (docs/ENHANCEMENTS.md): wraps the build with Sentry's webpack plugin
// for source-map upload — needs SENTRY_ORG/SENTRY_PROJECT/SENTRY_AUTH_TOKEN
// to actually upload anything; all three are optional and the plugin skips
// the upload step (silently, since `silent: true` below) rather than
// failing the build when they're unset. Safe to leave wrapped unconditionally.
export default withSentryConfig(nextConfig, {
  org: process.env.SENTRY_ORG,
  project: process.env.SENTRY_PROJECT,
  authToken: process.env.SENTRY_AUTH_TOKEN,
  silent: true,
  // No tunnel route — this app's CSP already allowlists Sentry's ingest
  // domain directly (see connect-src above) rather than proxying error
  // reports through a first-party route to dodge ad-blockers, which isn't
  // a problem this product has.
  widenClientFileUpload: true,
  // disableLogger/automaticVercelMonitors deliberately omitted, not just
  // set to their old defaults — both are deprecated in favour of nested
  // webpack.* options that only apply under webpack, and this project
  // builds with Turbopack (next.config.mjs's own comment above), where
  // neither the old nor new option does anything.
});
