import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { test } from "node:test";

const configSource = readFileSync(
  fileURLToPath(new URL("../js/config.js", import.meta.url)),
  "utf8"
);

function apiBaseUrl(hostname, search = "", origin = `https://${hostname}`) {
  const window = { location: { hostname, search, origin } };
  runInNewContext(configSource, { window, URLSearchParams });
  return window.SCAMSHIELD_CONFIG.apiBaseUrl;
}

test("local development uses the Node API server", () => {
  assert.equal(apiBaseUrl("localhost", "", "http://localhost:5500"), "http://127.0.0.1:3000");
  assert.equal(apiBaseUrl("127.0.0.1", "", "http://127.0.0.1:3000"), "http://127.0.0.1:3000");
});

test("frontend can explicitly select local or remote API overrides", () => {
  assert.equal(apiBaseUrl("localhost", "?api=remote"), "https://scamshield-ai-api.vercel.app");
  assert.equal(apiBaseUrl("scamshield.example", "?api=local"), "http://127.0.0.1:3000");
});

test("hosted frontend uses the separate production API by default", () => {
  assert.equal(
    apiBaseUrl("scamshield-ai-web.vercel.app"),
    "https://scamshield-ai-api.vercel.app"
  );
});

test("opaque and preview origins still use the production API unless explicitly overridden", () => {
  assert.equal(apiBaseUrl("localhost", "", "null"), "http://127.0.0.1:3000");
  assert.equal(apiBaseUrl("preview.example"), "https://scamshield-ai-api.vercel.app");
});
