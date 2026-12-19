import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { test } from "node:test";

const configSource = readFileSync(
  fileURLToPath(new URL("../js/config.js", import.meta.url)),
  "utf8"
);

function apiBaseUrl(hostname, search = "") {
  const window = { location: { hostname, search } };
  runInNewContext(configSource, { window, URLSearchParams });
  return window.SCAMSHIELD_CONFIG.apiBaseUrl;
}

test("Live Server on localhost or loopback defaults to the local Flask API", () => {
  assert.equal(apiBaseUrl("localhost"), "http://127.0.0.1:5000");
  assert.equal(apiBaseUrl("127.0.0.1"), "http://127.0.0.1:5000");
});

test("local frontend can explicitly select either API target", () => {
  assert.equal(apiBaseUrl("localhost", "?api=remote"), "https://scamshield-ai-api.vercel.app");
  assert.equal(apiBaseUrl("scamshield.example", "?api=local"), "http://127.0.0.1:5000");
});

test("deployed frontend continues using the deployed API by default", () => {
  assert.equal(apiBaseUrl("scamshield-ai-web.vercel.app"), "https://scamshield-ai-api.vercel.app");
});
