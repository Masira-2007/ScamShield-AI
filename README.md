# ScamShield AI

### Detect Smart. Stay Safe.

An explainable scam and phishing assessment application for suspicious messages and URLs, with optional OpenAI-assisted message analysis and screenshot vision-language analysis.

## Features
- Message Scanner: local rules by default, optional OpenAI Responses API assistance.
- Phishing URL Scanner: offline URL-structure analysis; submitted links are not fetched.
- Screenshot VLM Analyzer: optional actual-image analysis when OpenAI and Pillow are configured.
- How It Works and Risk Levels & Scoring Guide.
- Interface available in English, Hindi, Gujarati, Bengali, Marathi, Telugu, Tamil, Urdu, Kannada, and Malayalam.
- The backend retains an on-demand translation endpoint, but translation controls are hidden in the website while live translation is unavailable. The latest provider diagnostic reported `credit_balance_exhausted`; no translated result is displayed unless provider credits are available.

The backend's shared score ranges are LOW (0–30), MEDIUM (31–65), and HIGH (66–100). Analysis scores are guidance, not fraud probabilities or safety guarantees. The frontend and backend READMEs document setup, endpoints, optional provider configuration, and limitations.

## Team
Code Duo
