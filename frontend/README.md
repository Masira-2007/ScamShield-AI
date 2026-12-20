# ScamShield AI Frontend

Responsive HTML, CSS, and vanilla JavaScript frontend for ScamShield AI. It retains the existing brand and provides the Message Scanner, offline URL Scanner, screenshot analysis, and ten-language interface.

## Run locally

The root Express server serves both the frontend and API:

```powershell
cd "C:\path\to\ScamShield AI"
npm install
npm start
```

Open `http://127.0.0.1:3000/`. In a separately served frontend, `?api=local` selects `http://127.0.0.1:3000`; `?api=remote` selects `https://scamshield-ai-api.vercel.app`. The hosted frontend uses the separate production API by default.

## API integration

- `GET /api/health` reports service availability and capabilities.
- `POST /api/analyze/message` sends JSON with the original `message` and selected `language`.
- `POST /api/analyze/url` sends the URL exactly as entered. The backend analyzes its structure locally and does not fetch it.
- `POST /api/analyze/screenshot` sends `multipart/form-data` with the image in field `file` and the selected `language`.
- `POST /api/translate` sends `{ "text": "English analysis text", "targetLanguage": "hi" }`.

All ten interface languages are available: English, Hindi, Gujarati, Bengali, Marathi, Telugu, Tamil, Urdu, Kannada, and Malayalam. Urdu uses right-to-left layout. The language selector does not change submitted message or URL content.

The screenshot scanner is enabled only when health capabilities report that the backend endpoint and configured vision provider are available. It sends the actual image bytes to the backend. It does not substitute OCR or fabricated analysis. Translation and AI-assisted message analysis also require a usable backend provider; failures are shown as unavailable and do not change the original scan verdict or score.

The backend prefers Gemini when `GEMINI_API_KEY` or `SCAMSHIELD_GEMINI_KEY` is configured. The model can be selected with the server-only `GEMINI_MODEL` variable (the older `SCAMSHIELD_GEMINI_MODEL` name remains supported). When Gemini is active, the interface explains that submitted content may be processed by Google under the Gemini API terms. Never put API credentials in frontend code or frontend environment variables.

The health response reports whether Gemini is configured and the last observed provider reachability for that server instance. `geminiReachable: null` means no provider request has yet confirmed reachability; health checks do not send paid provider requests.

The response renderer accepts a risk level (`LOW`, `MEDIUM`, or `HIGH`), a numeric score from 0–100, and a summary; available reasons, suspicious phrases, warning signs, recommendations, and screenshot details are rendered from the actual response. Scores use LOW 0–30, MEDIUM 31–65, and HIGH 66–100. These are assessments, not probabilities or guarantees of safety.

## Validation

Messages are limited to 10,000 characters and URLs to 4,096 characters. Screenshot file types and size are validated on both sides. Submitted URLs are not opened, and user-submitted content is not stored by the frontend.

Run the frontend checks from the repository root with `npm test`; this also runs the backend Node tests. `npm run build` performs JavaScript syntax checks.
