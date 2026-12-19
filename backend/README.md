# ScamShield AI Backend

Flask REST API for ScamShield AI, the Code Duo project for PU Digital Hackathon 2.0. It analyzes suspicious SMS, WhatsApp messages, email text, and phishing URLs.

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

    {"success": true, "status": "ok"}

### Message analysis

    POST /api/analyze/message

Request:

    {
      "message": "Urgent: verify your account and send your OTP.",
      "language": "en"
    }

The language field accepts en or hi and defaults to en. The message field must contain 1 to 10,000 characters.

### URL analysis

    POST /api/analyze/url

Request:

    {
      "url": "https://example.com",
      "language": "en"
    }

The URL field must contain 1 to 4,096 characters and use an http or https scheme. The language field is optional and accepts en or hi. URL parsing is local; submitted links are never opened, resolved, or fetched.

### Errors

Errors use one JSON shape:

    {
      "success": false,
      "error": {
        "code": "invalid_url",
        "message": "URL must use http or https and include a host."
      }
    }

Malformed or invalid fields return HTTP 400. Non-JSON requests return HTTP 415. Oversized content returns HTTP 413. Unexpected failures return a generic HTTP 500 response without echoing submitted content.

The initial hackathon endpoint, POST /api/v1/analyze, and GET /health remain as compatibility routes. New frontend work should use the endpoints above.

## Architecture

    app/routes/       Flask health, message, and URL endpoints
    app/services/     NLP normalization and message/URL analysis
    app/models/        Optional replaceable classifier interface
    app/utils/         Request validation and shared risk scoring
    app/url_analyzer.py Offline URL structure checks
    scripts/           Optional CSV-based model training utility
    tests/             API and analysis tests

## Detection method and limitations

The default runtime uses a documented, explainable rules baseline. It normalizes Unicode and whitespace, tokenizes English and Devanagari text for NLP features, checks scam indicators, and scores URL structure. The score bands are LOW (0–30), MEDIUM (31–65), and HIGH (66–100).

English and Hindi Devanagari patterns are covered by tests. Romanized Hindi, other languages, paraphrases outside the listed indicators, and evolving scam tactics have not been validated. The URL checker does not use domain reputation, DNS, or live threat feeds and cannot prove that a URL is safe.

No verified training corpus or trained model is bundled. The historical synthetic examples in app/data/training_samples.json are retained for reference but are not loaded by the runtime or training utility. The default response reports analysisMethod as rule_based_baseline.

An optional scikit-learn training pipeline is provided for a reviewed, licensed CSV dataset with text and label columns and labels safe or scam. It requires at least 20 examples in each class and does not claim an accuracy score:

    cd backend
    python -m scripts.train_classifier --data path/to/reviewed_messages.csv --output models/scamshield_pipeline.joblib

Configure SCAMSHIELD_MODEL_PATH to load the resulting artifact. Only load an artifact produced or reviewed by a trusted operator because joblib model files use Python pickle internally. With an artifact loaded, analysisMethod reports nlp_rules_and_ml.

## Configuration and privacy

Copy .env.example as a reference and set environment variables in the shell or deployment environment. The Flask app does not load a .env file automatically. SCAMSHIELD_ALLOWED_ORIGINS controls CORS; set it to the exact frontend origins. SCAMSHIELD_MAX_CONTENT_LENGTH controls the request-body limit. SCAMSHIELD_MODEL_PATH is optional.

The service does not store or log submitted message text or URLs. It does not require API keys or credentials. Keep .env and model artifacts out of Git.

## Tests

From the backend directory:

    python -m pip install -r requirements-dev.txt
    python -m pytest -p no:cacheprovider tests/
