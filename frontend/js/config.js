const requestedApi = new URLSearchParams(window.location.search).get("api");
const pageOrigin = window.location.origin && window.location.origin !== "null"
  ? window.location.origin
  : "";
let apiBaseUrl = pageOrigin;
if (requestedApi === "local") {
  apiBaseUrl = "http://127.0.0.1:5000";
} else if (requestedApi === "remote") {
  apiBaseUrl = "https://scamshield-ai-api.vercel.app";
}

window.SCAMSHIELD_CONFIG = {
  apiBaseUrl,
  logoAssetAvailable: true,
  logoPath: "assets/images/scamshield-logo.png"
};
