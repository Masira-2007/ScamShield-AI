import assert from "node:assert/strict";
import { test } from "node:test";
import { translate } from "../js/translations.js";

test("analysis method labels do not misidentify the configured provider", () => {
  for (const language of ["en", "hi", "gu", "bn", "mr", "te", "ta", "ur", "kn", "ml"]) {
    assert.doesNotMatch(translate("methodAi", language), /OpenAI/i);
    assert.doesNotMatch(translate("methodVlm", language), /OpenAI/i);
    assert.ok(translate("methodGemini", language).includes("Gemini"));
    assert.ok(translate("methodGeminiVlm", language).includes("Gemini"));
    assert.ok(translate("geminiDataDisclosure", language).length > 40);
  }
});

test("language selection supports native scripts, persists, and applies Urdu RTL", async () => {
  const stored = new Map([["scamshield-language", "ur"]]);
  const html = { lang: "en", dir: "ltr" };
  const selector = {
    value: "en",
    listener: null,
    addEventListener(type, listener) {
      if (type === "change") this.listener = listener;
    }
  };
  globalThis.document = {
    documentElement: html,
    title: "",
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById: (id) => id === "language-selector" ? selector : null
  };
  globalThis.window = {
    localStorage: {
      getItem: (key) => stored.get(key) ?? null,
      setItem: (key, value) => stored.set(key, value)
    },
    dispatchEvent() {}
  };
  globalThis.CustomEvent = class CustomEvent {
    constructor(type, options) { this.type = type; this.detail = options?.detail; }
  };

  const module = await import(`../js/language.js?test=${Date.now()}`);
  assert.deepEqual(module.SUPPORTED_LANGUAGES.map(({ value }) => value), ["en", "hi", "gu", "bn", "mr", "te", "ta", "ur", "kn", "ml"]);
  module.initializeLanguage();
  assert.equal(html.lang, "ur");
  assert.equal(html.dir, "rtl");
  assert.equal(selector.value, "ur");

  selector.value = "gu";
  selector.listener();
  assert.equal(html.lang, "gu");
  assert.equal(html.dir, "ltr");
  assert.equal(stored.get("scamshield-language"), "gu");

  stored.set("scamshield-language", "ml");
  module.initializeLanguage();
  assert.equal(html.lang, "ml");
  assert.equal(selector.value, "ml");
});
