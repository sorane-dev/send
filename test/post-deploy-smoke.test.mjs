import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { runSendPostDeploySmoke, validateStrictCspHeader } from "../scripts/post-deploy-smoke.mjs";

const STRICT_CSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; base-uri 'none'; frame-ancestors 'none'";

test("validateStrictCspHeader enforces Strict-CSP without unsafe-inline or unsafe-eval", () => {
  assert.equal(validateStrictCspHeader(STRICT_CSP).ok, true);
  assert.equal(validateStrictCspHeader("default-src 'none'; style-src 'self'").ok, true);
  assert.equal(validateStrictCspHeader(null).ok, false);
  assert.equal(validateStrictCspHeader("default-src 'self'; script-src 'self' 'unsafe-inline'").ok, false);
  assert.equal(validateStrictCspHeader("default-src 'self'; script-src 'self' 'unsafe-eval'").ok, false);
});

test("runSendPostDeploySmoke verifies HTML, healthz, receipt-issuer, api-catalog, schemas, and security.txt with retry", async () => {
  let firstHealthz = true;
  const server = http.createServer((req, res) => {
    if (req.url === "/healthz") {
      if (firstHealthz) {
        firstHealthz = false;
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "starting" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }
    if (req.url === "/api/delivery/v1/receipt-issuer") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ issuer: "did:jwk:eyJrdHkiOiJFQyJ9" }));
      return;
    }
    if (req.url === "/.well-known/api-catalog") {
      res.writeHead(200, { "Content-Type": "application/linkset+json" });
      res.end(JSON.stringify({ linkset: [{ anchor: "https://send.sorane.dev/api/delivery/v1" }] }));
      return;
    }
    if (req.url === "/developers/spec/delivery-relay-v1.openapi.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ openapi: "3.1.0" }));
      return;
    }
    if (req.url === "/developers/spec/delivery-protocol-v2.schema.json") {
      res.writeHead(200, { "Content-Type": "application/schema+json" });
      res.end(JSON.stringify({ $schema: "https://json-schema.org/draft/2020-12/schema" }));
      return;
    }
    if (req.url === "/.well-known/security.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("Contact: mailto:security@sorane.dev\nExpires: 2027-12-31T23:59:59.000Z\n");
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": STRICT_CSP,
      "X-Content-Type-Options": "nosniff",
    });
    res.end("<!doctype html><html><body>ok</body></html>");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const report = await runSendPostDeploySmoke({
      host: `127.0.0.1:${port}`,
      protocol: "http",
      maxAttempts: 3,
      retryDelayMs: 10,
    });
    assert.equal(report.ok, true);
    assert.equal(report.passed, 11);
    assert.equal(report.failed, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("runSendPostDeploySmoke fails on unsafe CSP, missing nosniff, or invalid receipt issuer", async () => {
  const report = await runSendPostDeploySmoke({
    host: "send.sorane.dev",
    htmlRoutes: ["/"],
    jsonChecks: [
      {
        path: "/api/delivery/v1/receipt-issuer",
        validate: (d) => typeof d?.issuer === "string" && d.issuer.startsWith("did:"),
      },
    ],
    textChecks: [],
    maxAttempts: 1,
    retryDelayMs: 0,
    fetchImpl: async (url) => {
      if (url.endsWith("/")) {
        return new Response("<!doctype html><html></html>", {
          status: 200,
          headers: { "content-security-policy": "default-src 'self' 'unsafe-inline'" },
        });
      }
      return new Response(JSON.stringify({ issuer: "not-a-did" }), { status: 200 });
    },
  });
  assert.equal(report.ok, false);
  assert.equal(report.failed, 2);
  assert.match(report.failures[0].reason, /unsafe-inline/);
  assert.match(report.failures[1].reason, /JSON structural check failed/);
});
