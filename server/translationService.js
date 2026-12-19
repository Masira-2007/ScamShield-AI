/** On-demand English-to-supported-language translation via the configured AI provider. */

import { SUPPORTED_LANGUAGE_CODES } from "./languages.js";
import { RequestValidationError } from "./validators.js";
import { AIProviderError, providerRequestError } from "./aiProviders.js";

export const MAX_TRANSLATION_LENGTH = 10_000;

export class TranslationService {
  constructor(provider) {
    this.provider = provider;
  }

  async translate(text, targetLanguage) {
    if (typeof text !== "string" || !text.trim()) {
      throw new RequestValidationError("empty_field", "text must not be empty.");
    }
    if (text.length > MAX_TRANSLATION_LENGTH) {
      throw new RequestValidationError(
        "input_too_large",
        `text must be ${MAX_TRANSLATION_LENGTH} characters or fewer.`,
        413
      );
    }
    if (!SUPPORTED_LANGUAGE_CODES.has(targetLanguage)) {
      throw new RequestValidationError(
        "unsupported_language",
        "Choose a supported target language."
      );
    }
    if (targetLanguage === "en") {
      return { sourceLanguage: "en", targetLanguage: "en", translatedText: text };
    }
    if (!this.provider || !this.provider.isConfigured) {
      throw new RequestValidationError(
        "translation_not_configured",
        "AI translation is not configured on the backend.",
        503
      );
    }
    let translated;
    try {
      translated = await this.provider.translateText(text, targetLanguage);
    } catch (error) {
      if (error instanceof AIProviderError) {
        throw providerRequestError(error);
      }
      throw error;
    }
    if (typeof translated !== "string" || !translated.trim()) {
      throw new RequestValidationError(
        "provider_unavailable",
        "The translation provider returned no usable translation.",
        502
      );
    }
    return {
      sourceLanguage: "en",
      targetLanguage,
      translatedText: translated,
    };
  }
}
