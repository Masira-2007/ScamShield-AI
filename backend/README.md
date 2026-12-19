# ScamShield AI Backend

Flask REST API for ScamShield AI, the Code Duo project for PU Digital Hackathon 2.0. It analyzes suspicious SMS, WhatsApp messages, email text, phishing URLs, and—when configured—screenshots through a vision-language model.

## Run locally

Python 3.10 or newer is required. From the repository root:

    cd backend
    python -m venv .venv
    .venv\Scripts\activate
    python -m pip install -r requirements.txt
    python run.py

The local API listens on http://127.0.0.1:5000. The development server is not intended as a production WSGI server.

## API contract

All requests use JSON. Successful analysis responses share the same fields:

    {
      "success": true,
      "requestId": "unique-request-id",
      "language": "en",
      "analysisMethod": "rule_based_baseline",
      "riskLevel": "HIGH",
      "riskScore": 82,
      "summary": "Multiple serious indicators were found; this may be a scam.",
      "reasons": ["Requests a one-time code, password, or sensitive information"],
      "suspiciousPhrases": ["OTP"],
      "warningSigns": [
        {
          "code": "credential_request",
          "severity": "HIGH",
          "message": "Requests a one-time code, password, or sensitive information"
        }
      ],
      "recommendations": ["Do not open the link or send money."]
    }

Scores are assessment scores, not probabilities or guarantees that content is fraudulent.

### Health

    GET /api/health

Response:

    {
      "success": true,
      "status": "ok",
      "capabilities": {
        "aiMessageAnalysis": false,
        "aiTranslation": false,
        "screenshotVLMEndpoint": true,
        "screenshotVLM": false,
        "screenshotImageValidation": true
      }
    }

Capability flags reflect the deployment configuration. Local message rules and URL analysis remain available when optional AI is not configured.

### Message analysis

    POST /api/analyze/message

Request:

    {
      "message": "Urgent: verify your account and send your OTP.",
      "language": "en"
    }

The language field accepts `en`, `hi`, `gu`, `bn`, `mr`, `te`, `ta`, `ur`, `kn`, or `ml`, and defaults to `en`. The message field must contain 1 to 10,000 characters. The frontend sends the original message and requests an English report; backend callers may request localized baseline output directly. The optional OpenAI message analysis is instructed to understand the supported scripts and return the requested language, but broad semantic accuracy has not been established with a labeled multilingual evaluation set.

### URL analysis

    POST /api/analyze/url

Request:

    {
      "url": "https://example.com",
      "language": "en"
    }

The URL field must contain 1 to 4,096 characters and use an http or https scheme. The optional language field accepts the same ten codes. URL parsing is local; submitted links are never opened, resolved, or fetched. The frontend passes URL text unchanged and requests an English report.

### Optional AI message analysis

When `GEMINI_API_KEY` is configured, message analysis uses Gemini `generateContent` alongside local rules. Gemini is preferred when both provider keys exist. Responses identify `analysisMethod` as `ai_assisted_gemini`; the final score is the higher of the AI and local assessments, and the response explains when local checks raised it. If Gemini is not configured, the optional OpenAI Responses integration remains available as a fallback. Provider outages return an explicitly identified local fallback; no provider response is fabricated. Provider requests are not automatically retried. Without a configured provider, the existing rule-based analysis remains the default. This is an explainable assessment, not a trained ScamShield model, probability, or guarantee.

### Optional screenshot VLM analysis

    POST /api/analyze/screenshot

Send `multipart/form-data` with an image in `file` and an optional `language` field (one of the ten supported codes). The endpoint accepts single-frame JPG/JPEG, PNG, or WEBP images up to `SCAMSHIELD_SCREENSHOT_MAX_BYTES` (4,200,000 bytes by default). The API checks extension, MIME type, actual image format, dimensions, and frame count before sending the actual image pixels to the configured vision-language model. The application does not save uploads as application data. Werkzeug may temporarily buffer multipart files in an OS-managed temporary file while parsing; Flask closes the upload stream when the request ends. The frontend requests an English report. The response follows the common analysis shape and adds `visualContext`, `suspiciousIndicators`, `inconsistencies`, `possibleEditingIndicators`, `scamPatterns`, `uncertainty`, and `uncertaintyReasons`. The provider is prompted to interpret the supported scripts, but no live multilingual VLM request has been verified without valid provider credentials.

This route returns a controlled error if the provider is not configured or image validation is unavailable. Pillow is required for image validation and is declared in `requirements.txt`. Screenshot analysis is only available when both Pillow and a usable configured provider key are present. Gemini receives the uploaded image bytes as inline image data; the backend does not persist the screenshot. A screenshot cannot prove that a payment succeeded or that an image was edited. The default screenshot file limit is 4,200,000 bytes and can be changed with `SCAMSHIELD_SCREENSHOT_MAX_BYTES` (maximum 4,300,000 bytes). Keep at least 100,000 bytes of multipart overhead in `SCAMSHIELD_MAX_CONTENT_LENGTH`; the default 4,500,000-byte request limit is chosen to stay below the standard Vercel function body limit.

### Errors

Errors use one JSON shape:

    {
      "success": false,
      "error": {
        "code": "invalid_url",
        "message": "URL must use http or https and include a host."
      }
    }

Malformed or invalid fields return HTTP 400. Non-JSON requests return HTTP 415. Oversized content returns HTTP 413. Provider failures use distinct safe codes: `provider_auth_failed` (HTTP 502 for an upstream 401), `provider_credits_exhausted` or `provider_rate_limited` (HTTP 429), `provider_timeout` (HTTP 504), `provider_network_error` (HTTP 503), and `provider_model_unavailable` (HTTP 502). Provider diagnostics log status, a sanitized provider error code, and exception type only; requests are not automatically retried. Unexpected failures return a generic HTTP 500 response without echoing submitted content.

The initial hackathon endpoint, POST /api/v1/analyze, and GET /health remain as compatibility routes. New frontend work should use the endpoints above.

### On-demand translation

    POST /api/translate

Request:

    {
      "text": "Verify through the official channel.",
      "targetLanguage": "hi"
    }

This endpoint translates English report text to one of the supported language codes and returns `sourceLanguage`, `targetLanguage`, and `translatedText`. It accepts up to 10,000 characters, does not persist submitted text, and does not accept or modify a scanner verdict. English-to-English returns the source unchanged. Other target languages require a configured AI provider; Gemini is preferred when `GEMINI_API_KEY` is present, otherwise the optional OpenAI provider may be used. Missing configuration returns HTTP 503 and provider failures return a classified error rather than fabricated translation.

## Architecture

    app/routes/       Flask health, message, screenshot, and URL endpoints
    app/services/     NLP, message/URL analysis, Gemini/OpenAI and VLM adapters
    app/models/        Optional replaceable classifier interface
    app/utils/         Request validation and shared risk scoring
    app/url_analyzer.py Offline URL structure checks
    scripts/           Optional CSV-based model training utility
    tests/             API and analysis tests

## Detection method and limitations

The default message runtime uses a documented, explainable rules baseline. It normalizes Unicode and whitespace, tokenizes English and Devanagari text for NLP features, checks scam indicators, and scores URL structure. If a provider is configured, its message assessment is combined with local indicators and identified as AI-assisted. URL analysis remains local structural analysis. Screenshot analysis sends actual image inputs to the configured vision-language API; it is not an OCR-only feature. All modules use score bands LOW (0–30), MEDIUM (31–65), and HIGH (66–100).

Sample ordinary and suspicious messages in English, Hindi, Gujarati, Bengali, Marathi, Telugu, Tamil, Urdu, Kannada, and Malayalam are covered by unit tests. These examples do not represent a comprehensive language evaluation; romanized language variants, paraphrases outside listed indicators, and evolving scam tactics remain limitations. The URL checker does not use domain reputation, DNS, or live threat feeds and cannot prove that a URL is safe.

No verified training corpus or trained model is bundled. The historical synthetic examples in app/data/training_samples.json are retained for reference but are not loaded by the runtime or training utility. The default response reports analysisMethod as rule_based_baseline.

An optional scikit-learn training pipeline is provided for a reviewed, licensed CSV dataset with text and label columns and labels safe or scam. It requires at least 20 examples in each class and does not claim an accuracy score:

    cd backend
    python -m scripts.train_classifier --data path/to/reviewed_messages.csv --output models/scamshield_pipeline.joblib

Configure SCAMSHIELD_MODEL_PATH to load the resulting artifact. Only load an artifact produced or reviewed by a trusted operator because joblib model files use Python pickle internally. With an artifact loaded, analysisMethod reports nlp_rules_and_ml.

## Configuration and privacy

For local development, place settings in `backend/.env` (use `.env.example` as a reference) or configure them in the process/deployment environment. The Flask application loads `backend/.env` with `python-dotenv` before provider initialization; process environment values take precedence. `SCAMSHIELD_ALLOWED_ORIGINS` controls CORS; set it to exact frontend origins. `SCAMSHIELD_MAX_CONTENT_LENGTH` controls the total request-body limit. `SCAMSHIELD_SCREENSHOT_MAX_BYTES` controls the screenshot file-size limit. `SCAMSHIELD_MODEL_PATH` is optional. `GEMINI_API_KEY` enables the preferred Gemini integration; `SCAMSHIELD_GEMINI_MODEL` selects the Gemini model (default `gemini-3.8-flash`); `SCAMSHIELD_GEMINI_TIMEOUT_SECONDS` accepts values from 1 to 50 seconds. The optional OpenAI fallback uses `OPENAI_API_KEY`, `SCAMSHIELD_OPENAI_MODEL`, and `SCAMSHIELD_OPENAI_TIMEOUT_SECONDS` only when Gemini is not configured.

The application does not write submitted messages, URLs, or screenshots to persistent storage, and does not include message, URL, image contents, or credentials in application logs. When AI analysis is enabled, submitted message text, screenshot bytes, or translation text is sent to the configured provider for processing; review that provider's data controls. Gemini API keys are sent only in the `x-goog-api-key` HTTPS request header and never placed in a URL or log. Keep API keys in backend environment variables, and keep `.env` and model artifacts out of Git.

## Tests

From the backend directory:

    python -m pip install -r requirements-dev.txt
    python -m pytest -p no:cacheprovider tests/
