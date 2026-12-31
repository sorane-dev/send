import { appendFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";

const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/i;

export const DEFAULT_HTML_ROUTES = [
  "/",
  "/ja/",
  "/app/",
  "/developers/",
  "/ja/developers/",
];

export const DEFAULT_JSON_CHECKS = [
  {
    path: "/healthz",
    validate: (data) => data?.status === "ok",
  },
  {
    path: "/api/delivery/v1/receipt-issuer",
    validate: (data) => typeof data?.issuer === "string" && data.issuer.startsWith("did:"),
  },
  {
    path: "/.well-known/api-catalog",
    validate: (data) => Array.isArray(data?.linkset) && data.linkset.length > 0,
  },
  {
    path: "/developers/spec/delivery-relay-v1.openapi.json",
    validate: (data) => typeof data?.openapi === "string" && data.openapi.startsWith("3."),
  },
  {
    path: "/developers/spec/delivery-protocol-v2.schema.json",
    validate: (data) => typeof data?.$schema === "string" && data.$schema.includes("json-schema.org"),
  },
];

export const DEFAULT_TEXT_CHECKS = [
  {
    path: "/.well-known/security.txt",
    validate: (text) => /^Contact:\s+/m.test(text) && /^Expires:\s+/m.test(text),
  },
];

export function validateStrictCspHeader(csp) {
  if (typeof csp !== "string" || !csp.trim()) {
    return { ok: false, reason: "missing Content-Security-Policy header" };
  }
  const directives = new Map();
  for (const part of csp.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    directives.set(name.toLowerCase(), values);
  }
  const scriptSrc = directives.get("script-src") ?? directives.get("default-src");
  if (!scriptSrc) {
    return { ok: false, reason: "CSP missing script-src and default-src" };
  }
  if (scriptSrc.includes("'unsafe-inline'")) {
    return { ok: false, reason: "CSP script-src permits 'unsafe-inline'" };
  }
  if (scriptSrc.includes("'unsafe-eval'")) {
    return { ok: false, reason: "CSP script-src permits 'unsafe-eval'" };
  }
  return { ok: true };
}

async function fetchWithRetries(url, { headers, fetchImpl, maxAttempts, retryDelayMs, check }) {
  let lastError = "unknown_error";
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetchImpl(url, { headers, redirect: "follow" });
      const verdict = await check(res);
      if (verdict.ok) return { ok: true, attempts: attempt, status: res.status };
      lastError = verdict.reason;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    if (attempt < maxAttempts && retryDelayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
    }
  }
  return { ok: false, attempts: maxAttempts, reason: lastError };
}

export async function runSendPostDeploySmoke({
  host = "send.sorane.dev",
  protocol = "https",
  htmlRoutes = DEFAULT_HTML_ROUTES,
  jsonChecks = DEFAULT_JSON_CHECKS,
  textChecks = DEFAULT_TEXT_CHECKS,
  maxAttempts = 6,
  retryDelayMs = 5000,
  fetchImpl = fetch,
} = {}) {
  if (protocol !== "https" && protocol !== "http") {
    throw new Error(`Unsupported protocol: ${protocol}`);
  }
  if (!SAFE_HOST_RE.test(host)) {
    throw new Error(`Invalid smoke host: ${host}`);
  }
  const base = `${protocol}://${host}`;
  const headers = { "User-Agent": "sorane-send-post-deploy-smoke" };
  const failures = [];
  let passed = 0;

  for (const route of htmlRoutes) {
    const result = await fetchWithRetries(`${base}${route}`, {
      headers,
      fetchImpl,
      maxAttempts,
      retryDelayMs,
      check: async (res) => {
        if (res.status !== 200) return { ok: false, reason: `HTTP ${res.status}` };
        const csp = validateStrictCspHeader(res.headers.get("content-security-policy"));
        if (!csp.ok) return csp;
        const nosniff = res.headers.get("x-content-type-options");
        if (nosniff?.toLowerCase() !== "nosniff") {
          return { ok: false, reason: `missing X-Content-Type-Options: nosniff (got ${nosniff ?? "none"})` };
        }
        const body = await res.text();
        if (!body || !/<html[\s>]|<!doctype html>/i.test(body)) {
          return { ok: false, reason: "response body is not HTML" };
        }
        return { ok: true };
      },
    });
    if (result.ok) passed++;
    else failures.push({ host, path: route, kind: "html", reason: result.reason });
  }

  for (const spec of jsonChecks) {
    const result = await fetchWithRetries(`${base}${spec.path}`, {
      headers,
      fetchImpl,
      maxAttempts,
      retryDelayMs,
      check: async (res) => {
        if (res.status !== 200) return { ok: false, reason: `HTTP ${res.status}` };
        let parsed;
        try {
          parsed = await res.json();
        } catch {
          return { ok: false, reason: "invalid JSON body" };
        }
        if (spec.validate && !spec.validate(parsed)) {
          return { ok: false, reason: "JSON structural check failed" };
        }
        return { ok: true };
      },
    });
    if (result.ok) passed++;
    else failures.push({ host, path: spec.path, kind: "json", reason: result.reason });
  }

  for (const spec of textChecks) {
    const result = await fetchWithRetries(`${base}${spec.path}`, {
      headers,
      fetchImpl,
      maxAttempts,
      retryDelayMs,
      check: async (res) => {
        if (res.status !== 200) return { ok: false, reason: `HTTP ${res.status}` };
        const text = await res.text();
        if (spec.validate && !spec.validate(text)) {
          return { ok: false, reason: "text structural check failed" };
        }
        return { ok: true };
      },
    });
    if (result.ok) passed++;
    else failures.push({ host, path: spec.path, kind: "text", reason: result.reason });
  }

  return {
    ok: failures.length === 0,
    host,
    passed,
    failed: failures.length,
    failures,
  };
}

function writeStepSummary(report) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  const lines = [
    "### soraneSend Post-Deploy Synthetic E2E Smoke (`SEC-REM-07` / `OPS-IR-06`)",
    "",
    `- **Host**: \`${report.host}\``,
    `- **Result**: \`${report.ok ? "PASS" : "FAIL"}\` (${report.passed} passed, ${report.failed} failed)`,
  ];
  if (report.failures.length > 0) {
    lines.push("", "| Path | Kind | Reason |", "| --- | --- | --- |");
    for (const f of report.failures) {
      lines.push(`| \`${f.path}\` | ${f.kind} | ${f.reason} |`);
    }
  }
  appendFileSync(summaryPath, lines.join("\n") + "\n", "utf8");
}

async function main() {
  const { values } = parseArgs({
    options: {
      host: { type: "string", default: "send.sorane.dev" },
      "max-attempts": { type: "string", default: "6" },
      "retry-delay-ms": { type: "string", default: "5000" },
    },
  });
  const maxAttempts = Number.parseInt(values["max-attempts"], 10);
  const retryDelayMs = Number.parseInt(values["retry-delay-ms"], 10);
  const report = await runSendPostDeploySmoke({
    host: values.host,
    maxAttempts: Number.isFinite(maxAttempts) && maxAttempts > 0 ? maxAttempts : 6,
    retryDelayMs: Number.isFinite(retryDelayMs) && retryDelayMs >= 0 ? retryDelayMs : 5000,
  });
  writeStepSummary(report);
  console.log(JSON.stringify(report, null, 2));
  if (!report.ok) {
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
