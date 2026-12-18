# ScamShield AI Frontend

Responsive, dependency-free HTML, CSS, and vanilla JavaScript interface for the ScamShield AI message and URL analysis APIs.

## Run locally

Start the Flask backend in one terminal:

    cd backend
    python run.py

In another terminal, serve this directory over HTTP:

    cd frontend
    python -m http.server 5173

Open http://127.0.0.1:5173. The frontend uses the deployed ScamShield API by default so local previews can scan without a local backend process.

To use a local Flask backend at http://127.0.0.1:5000, open http://127.0.0.1:5173/?api=local. The backend CORS configuration must allow the frontend origin. Do not put credentials or secrets in this public frontend configuration.

## Logo asset

The provided shield artwork is used as the brand mark in the header, footer, and favicon. Its proportions are preserved; only the surrounding image-preview frame was cropped. The ScamShield AI wordmark remains live text for readability.

Asset: `assets/images/scamshield-logo.png`.

## API integration

- GET /api/health checks service availability.
- POST /api/analyze/message sends message and language fields.
- POST /api/analyze/url sends url and language fields.

Successful analysis must include success=true, a LOW/MEDIUM/HIGH riskLevel, a numeric riskScore from 0 to 100, and a summary. Reasons, suspiciousPhrases, warningSigns, and recommendations are rendered when returned. Failed, malformed, or incomplete responses are shown as unavailable; the frontend never invents a result.

Submitted URLs are treated as text and sent only to the configured ScamShield API. They are never opened or navigated to by the frontend. User-submitted messages and URLs are not written to local storage or cookies.

## Validation

The message form enforces the backend limit of 10,000 characters. The URL form accepts complete HTTP or HTTPS addresses up to 4,096 characters. The language options match the backend's tested English and Hindi support.

Run the dependency-free API client checks with:

    node tests/api.test.mjs
