# ScamShield AI Frontend

Responsive, dependency-free HTML, CSS, and vanilla JavaScript interface for the ScamShield AI message and URL analysis APIs.

## Run locally

Start the Flask backend in one terminal:

    cd backend
    python run.py

In another terminal, serve this directory over HTTP:

    cd frontend
    python -m http.server 5173

Open http://127.0.0.1:5173. The backend defaults to http://127.0.0.1:5000, and its CORS defaults allow the local port 5173.

Change the API base URL in js/config.js if the backend is hosted elsewhere. Do not put credentials or secrets in this public frontend configuration.

## Logo asset

The original ScamShield AI logo was not available in the repository or task files when this frontend was built. Place the original, unmodified image at:

    frontend/assets/images/scamshield-logo.png

Then set logoAssetAvailable to true in js/config.js. The frontend will display that image in the header and footer without stretching it. Until the original is supplied, the page uses the official brand name as text and does not create a replacement logo.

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
