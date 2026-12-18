# ScamShield AI Backend

Flask API for the ScamShield AI project. It analyzes SMS, WhatsApp messages, email text, and phishing URLs with a local TF-IDF/logistic-regression model and explainable indicator rules.

## Run locally

Python 3.10 or newer is required.

From the repository root:

    cd backend
    python -m venv .venv
    .venv\Scripts\activate
    python -m pip install -r requirements.txt
    python run.py

The API listens on http://127.0.0.1:5000.

## API contract

### Health

    GET /health

Response:

    {"status": "ok"}

### Analyze a message or URL

    POST /api/v1/analyze
    Content-Type: application/json

Request:

    {
      "content_type": "sms",
      "text": "Your message or URL goes here"
    }

content_type accepts sms, whatsapp, email, or url. text must contain 1 to 10,000 characters.

Response:

    {
      "request_id": "unique-request-id",
      "content_type": "sms",
      "risk_score": 87,
      "risk_level": "high",
      "prediction": "scam",
      "confidence": 0.87,
      "signals": [
        {
          "code": "high_pressure",
          "label": "Uses urgent or high-pressure language",
          "severity": "medium"
        }
      ],
      "recommendation": "Do not click the link or send money. Contact the organization through a known official channel."
    }

risk_score is an integer from 0 to 100. risk_level is low, medium, or high. prediction is safe, suspicious, or scam. confidence is an uncalibrated 0 to 1 score indicator.

Errors return a stable JSON body:

    {
      "error": {
        "code": "invalid_text",
        "message": "text must be a string."
      }
    }

Invalid requests return HTTP 400, text exceeding 10,000 characters returns HTTP 413. The request body is also limited to 64 KiB.

## Detection notes

The text model is trained in memory from the bundled synthetic examples in app/data/training_samples.json. URL checks parse host, scheme, and path locally and never request the submitted URL. This is a hackathon baseline, not a measured production detector; its score is a screening aid and should not be treated as proof that a message is safe.

## API checks

From the backend directory, install the runtime and test dependencies, then run:

    python -m pip install -r requirements-dev.txt
    python -m pytest
