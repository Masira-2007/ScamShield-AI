# ScamShield AI Frontend

Responsive, dependency-free HTML, CSS, and vanilla JavaScript interface for ScamShield AI message and URL analysis with optional screenshot vision-language analysis.

## Run locally

Start the Flask backend in one terminal:

    cd backend
    python run.py

In another terminal, serve this directory over HTTP (or use VS Code Live Server on port 5500):

    cd frontend
    python -m http.server 5173

Open http://127.0.0.1:5173 or http://127.0.0.1:5500. On `localhost` and `127.0.0.1`, the frontend uses the local Flask API on port 5000 automatically. On a non-local host, it uses the deployed API by default.

Use `?api=local` to explicitly select the local API from another host, or `?api=remote` to use the deployed API while previewing locally. The default backend CORS allowlist includes local development origins on ports 3000, 5173, and 5500. For other frontend origins, add the exact origin to `SCAMSHIELD_ALLOWED_ORIGINS`. Do not put credentials or secrets in frontend configuration.

## Logo asset

The provided shield artwork is used as the brand mark in the header, footer, and favicon. Its proportions are preserved; only the surrounding image-preview frame was cropped. The ScamShield AI wordmark remains live text for readability.

Asset: `assets/images/scamshield-logo.png`.

## API integration

- GET /api/health checks service availability and optional capabilities.
- POST /api/analyze/message sends the original `message` and requests an English report (`language: "en"`).
- POST /api/analyze/url sends the URL exactly as entered and requests an English report (`language: "en"`).
- POST /api/analyze/screenshot sends `multipart/form-data` with the original image in `file` and requests an English report. The frontend accepts JPG/JPEG, PNG, and WEBP images up to the backend-configured `screenshotMaxBytes` limit (4,200,000 bytes by default); backend health capabilities supply this limit and determine whether scanning is enabled.
- POST /api/translate sends `{ "text": "English analysis text", "targetLanguage": "hi" }` and returns `translatedText`. Non-English translation requires the backend's configured AI provider. English-to-English returns the unchanged input.

The navigation language selector localizes the interface into ten languages and persists the choice in browser storage. It does not change submitted message or URL text. Urdu switches the page to right-to-left direction. Scanner reports are requested in English. Translation controls are currently hidden because the latest provider diagnostic reported `credit_balance_exhausted`; the app does not display fabricated translations. The backend translation endpoint remains available and returns a controlled credits error until provider credits are available.

Successful analysis must include success=true, a LOW/MEDIUM/HIGH riskLevel, a numeric riskScore from 0 to 100, and a summary. Reasons, suspiciousPhrases, warningSigns, recommendations, analysis method, and applicable screenshot details are rendered when returned. Failed, malformed, or incomplete responses are shown as unavailable; the frontend never invents a result. The Risk Guide uses the backend's actual score bands: LOW 0–30, MEDIUM 31–65, HIGH 66–100.

Submitted URLs are treated as text and sent only to the configured ScamShield API. They are never opened or navigated to by the frontend. User-submitted content is not written to local storage or cookies. When OpenAI analysis is configured, messages and images are sent from the backend to the provider for processing; do not submit unnecessary personal or financial information.

## Validation

The message form enforces the backend limit of 10,000 characters. The URL form accepts complete HTTP or HTTPS addresses up to 4,096 characters and does not rewrite the submitted URL. Interface locales are English, Hindi, Gujarati, Bengali, Marathi, Telugu, Tamil, Urdu, Kannada, and Malayalam. The backend has sample-based rule tests in those scripts; this does not establish complete semantic scam-detection coverage for every language.

Run the dependency-free API client checks with:

    node tests/api.test.mjs

The message scanner uses the local rule-based baseline when `OPENAI_API_KEY` is not configured; when configured, its result identifies OpenAI-assisted analysis and local checks. Translation and screenshot vision analysis require usable provider credentials. The screenshot scanner is enabled only when the backend reports both provider and image-validation capability. Screenshot analysis examines actual image inputs and is not an OCR-only implementation. Review the backend README for deployment variables and limitations.
