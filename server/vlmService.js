/** In-memory screenshot validation and vision-language assessment service. */

import { RequestValidationError } from "./validators.js";
import { AIProviderError, providerRequestError } from "./aiProviders.js";
import { MAX_SCREENSHOT_BYTES, validateScreenshotUpload } from "./imageValidator.js";

export class ScreenshotVLMService {
  constructor(provider, maxBytes = MAX_SCREENSHOT_BYTES) {
    this.provider = provider;
    this.maxBytes = maxBytes;
  }

  async analyze(file, language) {
    if (!this.provider || !this.provider.isConfigured) {
      throw new RequestValidationError(
        "vlm_not_configured",
        "Screenshot VLM is unavailable. Configure the backend AI provider.",
        503
      );
    }
    const { imageBytes, mimeType } = validateScreenshotUpload(file, this.maxBytes);
    let assessment;
    try {
      assessment = await this.provider.analyzeImage(imageBytes, mimeType, language);
    } catch (error) {
      if (error instanceof AIProviderError) {
        throw providerRequestError(error);
      }
      throw error;
    }

    return {
      success: true,
      language,
      analysisMethod: this.provider.providerName === "gemini" ? "gemini_vlm" : "openai_vlm",
      ...assessment,
    };
  }
}
