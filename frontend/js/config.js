const requestedApi = new URLSearchParams(window.location.search).get("api");
const PRODUCTION_API_BASE_URL = "https://scamshield-ai-api.vercel.app";
const LOCAL_API_BASE_URL = "http://127.0.0.1:3000";
const localHost = ["localhost", "127.0.0.1"].includes(window.location.hostname);
const apiBaseUrl = requestedApi === "local"
  ? LOCAL_API_BASE_URL
  : requestedApi === "remote"
    ? PRODUCTION_API_BASE_URL
    : localHost
      ? LOCAL_API_BASE_URL
      : PRODUCTION_API_BASE_URL;

window.SCAMSHIELD_CONFIG = {
  apiBaseUrl,
  logoAssetAvailable: true,
  logoPath: "assets/images/scamshield-logo.png"
};
