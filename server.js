import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import express from "express";
import cors from "cors";
import multer from "multer";

import { createAiProviderFromEnvironment } from "./server/aiProviders.js";
import { MessageService } from "./server/messageService.js";
import { URLService } from "./server/urlService.js";
import { ScreenshotVLMService } from "./server/vlmService.js";
import { TranslationService, MAX_TRANSLATION_LENGTH } from "./server/translationService.js";
import { RequestValidationError, requestedLanguage, requiredText } from "./server/validators.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_DIR = path.join(__dirname, "frontend");

// Local development may keep private provider settings in backend/.env; Vercel
// supplies the same values directly as environment variables. Existing process
// variables take precedence because dotenv's default is override: false.
dotenv.config({
  path: [path.join(__dirname, ".env"), path.join(__dirname, "backend", ".env")],
  quiet: true,
});

const MAX_MESSAGE_LENGTH = 10_000;
const MAX_URL_LENGTH = 4_096;
const ALLOWED_LEGACY_CONTENT_TYPES = new Set(["sms", "whatsapp", "email", "url"]);

function parsePositiveInt(envName, fallback) {
  const raw = process.env[envName];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`${envName} must be a positive integer.`);
  }
  return parsed;
}

const maxContentLength = parsePositiveInt("SCAMSHIELD_MAX_CONTENT_LENGTH", 4_500_000);
const screenshotMaxBytes = parsePositiveInt("SCAMSHIELD_SCREENSHOT_MAX_BYTES", 4_200_000);
if (screenshotMaxBytes > 4_300_000) {
  throw new Error("SCAMSHIELD_SCREENSHOT_MAX_BYTES must be between 1 and 4300000.");
}
if (maxContentLength < screenshotMaxBytes + 100_000) {
  throw new Error(
    "SCAMSHIELD_MAX_CONTENT_LENGTH must allow the screenshot size plus multipart overhead."
  );
}

const rawOrigins =
  process.env.SCAMSHIELD_ALLOWED_ORIGINS ||
  "https://scamshield-ai-web.vercel.app,http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173,http://localhost:5500,http://127.0.0.1:5500";
const corsOrigin =
  rawOrigins.trim() === "*"
    ? "*"
    : rawOrigins
        .split(",")
        .map((origin) => origin.trim())
        .filter(Boolean);

const aiProvider = createAiProviderFromEnvironment();
const messageService = new MessageService(aiProvider);
const urlService = new URLService();
const screenshotVLMService = new ScreenshotVLMService(aiProvider, screenshotMaxBytes);
const translationService = new TranslationService(aiProvider);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: screenshotMaxBytes,
    files: 1,
    fields: 5,
  },
});

const app = express();
app.disable("x-powered-by");

app.use(["/api", "/health"], (req, res, next) => {
  const host = (req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
  const proto = (req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const requestOrigin = host ? `${proto}://${host}` : "";

  cors({
    origin: (origin, callback) => {
      if (
        !origin ||
        corsOrigin === "*" ||
        origin === requestOrigin ||
        corsOrigin.includes(origin)
      ) {
        return callback(null, true);
      }
      return callback(null, false);
    },
    credentials: false,
  })(req, res, next);
});

function requireJsonObject(req) {
  const contentType = req.headers["content-type"] || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new RequestValidationError(
      "unsupported_media_type",
      "Send the request as application/json.",
      415
    );
  }
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    throw new RequestValidationError("invalid_payload", "The JSON body must be an object.");
  }
  return req.body;
}

const jsonParser = express.json({ limit: maxContentLength });

app.get(["/api/health", "/health"], (_req, res) => {
  const providerConfigured = Boolean(aiProvider?.isConfigured);
  const geminiConfigured = aiProvider?.providerName === "gemini" && providerConfigured;
  const providerIssue = aiProvider?.creditsExhausted ? "provider_credits_exhausted" : null;
  const providerEnabled = providerConfigured && providerIssue === null;
  res.json({
    success: true,
    status: "ok",
    capabilities: {
      aiMessageAnalysis: providerEnabled,
      aiTranslation: providerEnabled,
      aiProviderIssue: providerIssue,
      aiProvider: providerConfigured ? aiProvider.providerName : null,
      aiModel: providerConfigured ? aiProvider.model : null,
      geminiConfigured,
      // null means this server instance has not made a request that can confirm reachability.
      geminiReachable: geminiConfigured ? aiProvider.lastReachable : null,
      screenshotVLMEndpoint: true,
      screenshotVLM: providerEnabled,
      screenshotImageValidation: true,
      screenshotMaxBytes,
    },
  });
});

app.post("/api/analyze/message", jsonParser, async (req, res, next) => {
  try {
    const payload = requireJsonObject(req);
    const message = requiredText(payload, "message", MAX_MESSAGE_LENGTH, {
      preserveWhitespace: true,
    });
    const language = requestedLanguage(payload);
    const result = await messageService.analyze(message, language);
    res.json({ ...result, requestId: crypto.randomUUID() });
  } catch (error) {
    next(error);
  }
});

app.post("/api/analyze/url", jsonParser, (req, res, next) => {
  try {
    const payload = requireJsonObject(req);
    const url = requiredText(payload, "url", MAX_URL_LENGTH, { preserveWhitespace: true });
    const language = requestedLanguage(payload);
    const result = urlService.analyze(url, language);
    res.json({ ...result, requestId: crypto.randomUUID() });
  } catch (error) {
    next(error);
  }
});

app.post("/api/analyze/screenshot", upload.single("file"), async (req, res, next) => {
  try {
    if (!req.file) {
      throw new RequestValidationError(
        "missing_file",
        "Attach an image in the multipart field named file."
      );
    }
    const language = requestedLanguage(req.body);
    const result = await screenshotVLMService.analyze(req.file, language);
    res.json({ ...result, requestId: crypto.randomUUID() });
  } catch (error) {
    next(error);
  }
});

app.post("/api/translate", jsonParser, async (req, res, next) => {
  try {
    const payload = requireJsonObject(req);
    const text = requiredText(payload, "text", MAX_TRANSLATION_LENGTH, {
      preserveWhitespace: true,
    });
    const targetLanguage = requestedLanguage(payload, "targetLanguage", { required: true });
    const result = await translationService.translate(text, targetLanguage);
    res.json({ success: true, ...result, requestId: crypto.randomUUID() });
  } catch (error) {
    next(error);
  }
});

app.post("/api/v1/analyze", jsonParser, async (req, res, next) => {
  try {
    const payload = requireJsonObject(req);
    const rawType = payload.content_type;
    if (typeof rawType !== "string") {
      throw new RequestValidationError(
        "invalid_content_type",
        "content_type must be sms, whatsapp, email, or url."
      );
    }
    const contentType = rawType.trim().toLowerCase();
    if (!ALLOWED_LEGACY_CONTENT_TYPES.has(contentType)) {
      throw new RequestValidationError(
        "invalid_content_type",
        "content_type must be sms, whatsapp, email, or url."
      );
    }
    const text = requiredText(payload, "text", MAX_MESSAGE_LENGTH);
    const language = requestedLanguage(payload);
    const result =
      contentType === "url"
        ? urlService.analyze(text, language)
        : await messageService.analyze(text, language);
    res.json({ ...result, contentType, requestId: crypto.randomUUID() });
  } catch (error) {
    next(error);
  }
});

app.use("/api", (_req, res) => {
  res.status(404).json({
    success: false,
    error: { code: "not_found", message: "The requested endpoint was not found." },
  });
});

app.use(express.static(FRONTEND_DIR));

app.use((err, _req, res, _next) => {
  if (err instanceof RequestValidationError) {
    return res.status(err.status).json({
      success: false,
      error: { code: err.code, message: err.message },
    });
  }
  if (err instanceof multer.MulterError) {
    if (err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({
        success: false,
        error: {
          code: "file_too_large",
          message: "The image exceeds the configured upload limit.",
        },
      });
    }
    return res.status(400).json({
      success: false,
      error: { code: "invalid_upload", message: "The uploaded screenshot could not be parsed." },
    });
  }
  if (err?.type === "entity.too.large") {
    return res.status(413).json({
      success: false,
      error: {
        code: "request_too_large",
        message: "The request body exceeds the allowed size.",
      },
    });
  }
  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    return res.status(400).json({
      success: false,
      error: { code: "invalid_json", message: "The request body must contain valid JSON." },
    });
  }
  console.error("Unhandled backend error:", err?.name || "Error");
  return res.status(500).json({
    success: false,
    error: { code: "internal_error", message: "The analysis could not be completed." },
  });
});

const port = Number.parseInt(process.env.PORT || "3000", 10);
const host = process.env.SCAMSHIELD_HOST || "0.0.0.0";
app.listen(port, host, () => {
  const providerSummary = aiProvider?.isConfigured
    ? `provider=${aiProvider.providerName} model=${aiProvider.model} key_source=${aiProvider.keySource || "set"} timeout_s=${aiProvider.timeoutSeconds}`
    : "provider=none key_source=none";
  console.log(
    `ScamShield AI server listening on http://${host}:${port} (${providerSummary} screenshot_max_bytes=${screenshotMaxBytes})`
  );
});
