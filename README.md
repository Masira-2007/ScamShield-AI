# ScamShield AI

### Detect Smart. Stay Safe.

ScamShield AI provides explainable assessments of suspicious messages, URLs, and screenshots. The project uses a vanilla HTML/CSS/JavaScript frontend and a Node.js + Express backend.

## Features

- Message Scanner: a clearly labeled local rule-based baseline with optional Gemini-assisted analysis.
- Phishing URL Scanner: offline URL-structure analysis; submitted links are never fetched.
- Screenshot Analyzer: sends the actual uploaded image to the configured vision-language provider when available; this is not OCR-only analysis.
- Translation API for the supported interface languages: English, Hindi, Gujarati, Bengali, Marathi, Telugu, Tamil, Urdu, Kannada, and Malayalam.
- Risk levels use LOW (0–30), MEDIUM (31–65), and HIGH (66–100). Scores are guidance, not fraud probabilities or safety guarantees.

## Run locally

From the repository root:

```powershell
npm install
npm start
```

Open `http://127.0.0.1:3000/`. The Express server serves the frontend and API from the same local origin. For a separately served frontend, `?api=local` targets `http://127.0.0.1:3000`; `?api=remote` targets the production API.

## API

- `GET /api/health`
- `POST /api/analyze/message` — JSON `{ "message": "...", "language": "en" }`
- `POST /api/analyze/url` — JSON `{ "url": "https://example.com", "language": "en" }`; analysis is local and does not visit the URL.
- `POST /api/analyze/screenshot` — multipart form data with image field `file` and optional `language`.
- `POST /api/translate` — JSON `{ "text": "...", "targetLanguage": "hi" }`.

The backend validates requests and returns structured errors. AI-dependent results are not fabricated when a provider request fails.

## Vercel project layout

The projects deploy separately from this repository:

- `scamshield-ai-web`: Root Directory `frontend`, static site, Production Branch `main`.
- `scamshield-ai-api`: Root Directory repository root (`.`), Node.js/Express entry point `server.js`, Production Branch `main`.

Add `GEMINI_API_KEY` (or the compatibility name `SCAMSHIELD_GEMINI_KEY`) to the API project's server-side Vercel environment (Production, and Preview if needed). Optionally set `GEMINI_MODEL` to a model enabled for the project; the default is `gemini-3.5-flash-lite`, and the legacy `SCAMSHIELD_GEMINI_MODEL` name remains supported. `SCAMSHIELD_GEMINI_TIMEOUT_SECONDS` defaults to 20. Never add provider credentials to the frontend project. The static frontend points at `https://scamshield-ai-api.vercel.app`.

See [frontend/README.md](frontend/README.md) for frontend and integration details. The API health route reports `geminiConfigured` and `geminiReachable`; reachability is `null` until a request has checked it, so health checks do not consume provider quota.

## Team

Code Duo
